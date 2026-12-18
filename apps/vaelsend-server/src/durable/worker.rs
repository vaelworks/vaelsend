//! Background worker: startup/periodic lease recovery plus due
//! encrypted scheduled-job processing.
//!
//! Each sweep: recover expired leases to `unknown` (never resent),
//! then process due async deliveries in due-time order. Per delivery,
//! the worker revalidates **current** actor permissions (the
//! application's actor must still exist in the current auth config,
//! still hold `send`, and still allow the effective destination),
//! current destination configuration (kind + preflighted format must
//! match the admitted plan), and only then decrypts the payload —
//! never before permission checks pass. Config/permission failures are
//! recorded as definitive 422 rejections with no network send. Sends
//! go through [`DurableRuntime::dispatch_single`], which leases,
//! re-validates the lease immediately pre-send, and records the
//! outcome; no database transaction is held across the network call.
//! Failover rows created during a sweep are picked up on the next
//! sweep (their reactions are due immediately).

use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinHandle;
use vaelsend_core::{Notification, parse_notification};
use vaelsend_ledger::{DueDelivery, LedgerError};

use crate::durable::coordinator::is_config_validation;
use crate::durable::runtime::{DurableRuntime, WORKER_ID};

/// Spawns the worker loop for `runtime`.
#[must_use]
pub fn spawn(runtime: Arc<DurableRuntime>) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Err(error) = runtime.worker_sweep().await {
                tracing::warn!(
                    error_code = error.code(),
                    "durable worker sweep failed; continuing"
                );
            }
            tokio::time::sleep(Duration::from_millis(
                runtime.storage.worker_poll_ms.max(1).cast_unsigned(),
            ))
            .await;
        }
    })
}

impl DurableRuntime {
    /// One worker sweep: lease recovery, then due-job processing.
    /// Returns the first error worth logging; per-delivery failures are
    /// contained so one bad job never blocks the queue.
    pub(crate) async fn worker_sweep(&self) -> Result<(), LedgerError> {
        let recovered = self
            .ledger
            .recover_expired_leases(self.storage.worker_batch)
            .await?;
        if recovered.len() >= self.storage.worker_batch {
            tracing::info!(
                recovered = recovered.len(),
                "durable worker recovered a full batch of expired leases"
            );
        }
        if !self.storage.async_enabled {
            return Ok(());
        }
        let due = self
            .ledger
            .list_due_deliveries(self.storage.worker_batch)
            .await?;
        for entry in &due {
            self.process_due(entry).await;
        }
        Ok(())
    }

    /// Processes one due encrypted delivery end to end.
    async fn process_due(&self, due: &DueDelivery) {
        let row = &due.delivery;
        let notification_record = &due.notification;

        // Current actor permissions first (before any decryption):
        // the owning application must still exist as a named
        // application, still hold send, and still allow the effective
        // destination (failover targets included — unauthorized
        // reroutes are refused here even if admitted earlier).
        let actor = match self.auth.actor_for_application(&notification_record.app_id) {
            Some(actor) if actor.can(crate::auth::Scope::Send) => actor,
            _ => {
                self.record_config_rejection(row, WORKER_ID).await;
                return;
            }
        };
        if !actor.allows_destination(&row.destination) {
            self.record_config_rejection(row, WORKER_ID).await;
            return;
        }
        if row.source_delivery_id.is_some() {
            // A failover row is only dispatchable while its primary
            // stands superseded; anything else is stale queue state.
            let primary_ok = self
                .ledger
                .get_delivery(&row.source_delivery_id.clone().unwrap_or_default())
                .await
                .is_ok_and(|primary| primary.status == vaelsend_ledger::DeliveryStatus::FailedOver);
            if !primary_ok {
                tracing::warn!("durable worker skipped a stale failover delivery");
                return;
            }
        }

        // Decrypt + strictly re-parse the stored content, then let the
        // shared single-dispatch path revalidate kind/format against
        // current config before leasing and sending.
        let Some(key) = self.storage.payload_key.as_ref() else {
            tracing::warn!("durable worker has no payload key; skipping due delivery");
            return;
        };
        let Some(key_id) = self.storage.payload_key_id.as_deref() else {
            tracing::warn!("durable worker has no payload key id; skipping due delivery");
            return;
        };
        let plaintext = match self
            .ledger
            .decrypt_payload(&notification_record.id, key, key_id, WORKER_ID)
            .await
        {
            Ok(plaintext) => plaintext,
            Err(error) => {
                tracing::warn!(
                    error_code = error.code(),
                    "durable worker could not decrypt a due payload; skipping"
                );
                return;
            }
        };
        let Ok(notification) = parse_notification(&plaintext, &self.dispatcher.destination_names())
        else {
            self.record_config_rejection(row, WORKER_ID).await;
            return;
        };
        self.dispatch_parsed_single(&actor, &notification, row)
            .await;
    }

    /// Runs the shared guarded single dispatch for a worker job,
    /// converting pre-send configuration validation failures into a
    /// recorded 422 rejection (no send occurred).
    async fn dispatch_parsed_single(
        &self,
        actor: &crate::auth::Actor,
        notification: &Notification,
        row: &vaelsend_ledger::DeliveryRecord,
    ) {
        match self
            .dispatch_single(actor, notification, row, WORKER_ID)
            .await
        {
            Ok(_) => {}
            Err(error) if is_config_validation(&error) => {
                self.record_config_rejection(row, WORKER_ID).await;
            }
            Err(error) => {
                tracing::warn!(
                    error_code = error.code(),
                    "durable worker could not dispatch a due delivery; will retry on a later sweep"
                );
            }
        }
    }
}
