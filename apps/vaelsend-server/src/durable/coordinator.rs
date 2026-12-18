//! Sync coordinator: transactional admission, then guarded dispatch.
//!
//! Flow for one HTTP sync request (all ledger transactions are short;
//! **no transaction is ever held across network I/O**):
//!
//! 1. Build planned deliveries from the caller's preflight plan plus
//!    the operator failover map (only when failover is enabled, only
//!    to destinations the actor may use and that do not collide with
//!    the batch).
//! 2. [`Ledger::admit_sync`] atomically stores the batch, its
//!    idempotency record, rate charges, and audit event — or rejects
//!    (`429`/`409`/`503`) before anything is sent.
//! 3. Lease every pending primary delivery (circuit precheck first;
//!    an abort before any send reconciles the held leases back to
//!    `pending` with evidence). Re-preflight the pending subset
//!    against the *current* dispatcher and verify the selected formats
//!    still match the stored ones; abort (reconcile-back) on drift.
//! 4. Send the leased subset with one bounded `send_batch`, record
//!    each result against its fencing lease, then dispatch any
//!    failover deliveries the ledger created (per-destination:
//!    lease → `validate_lease` → single send → record).
//! 5. Assemble the wire results from the final stored outcome, in the
//!    caller's destination order. A replayed admission whose
//!    deliveries are all terminal dispatches nothing and returns the
//!    stored results — accepted siblings are never re-sent.

use std::collections::{BTreeMap, VecDeque};

use vaelsend_core::{DeliveryStatus as CoreStatus, DestinationResult, DispatchPlan, Notification};
use vaelsend_ledger::{
    AdmissionOutcome, AdmissionRequest, AsyncAdmission, AttemptLease, AttemptOutcome, CircuitState,
    DeliveryRecord, DeliveryStatus, FailoverPlan, LedgerError, LedgerResult, PlannedDelivery,
    ReconciliationEvidence, UnknownErrorCode, UnknownResolution, parse_format, system_now_ms,
};

use crate::auth::Actor;
use crate::durable::runtime::{COORDINATOR_ID, DurableRuntime};

fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}

/// Returns whether `error` is a pre-send configuration/permission
/// validation failure (the worker turns these into a recorded 422
/// rejection without any network I/O).
#[must_use]
pub(crate) fn is_config_validation(error: &LedgerError) -> bool {
    matches!(
        error,
        LedgerError::Validation { code, .. }
            if matches!(
                *code,
                "destination_not_allowed"
                    | "destination_disabled"
                    | "destination_not_configured"
                    | "driver_kind_drift"
                    | "format_drift"
                    | "incompatible_destination"
            )
    )
}

/// Parameters for [`DurableRuntime::schedule_async`].
pub struct ScheduleAsyncRequest<'a> {
    /// Authenticated named-application actor.
    pub actor: &'a Actor,
    /// Strictly parsed notification.
    pub notification: &'a Notification,
    /// Caller's preflight plan for the notification.
    pub plan: &'a DispatchPlan,
    /// Canonical request bytes for fingerprinting.
    pub canonical_request: &'a [u8],
    /// Caller idempotency key (required for async).
    pub idempotency_key: String,
    /// Raw notification JSON bytes (encrypted at rest).
    pub notification_raw: &'a [u8],
    /// Optional scheduled time (Unix ms).
    pub scheduled_at_ms: Option<i64>,
    /// Optional payload expiry (Unix ms).
    pub expires_at_ms: Option<i64>,
    /// Optional per-request failover overrides (primary -> fallback).
    pub failover_overrides: Option<&'a BTreeMap<String, String>>,
}

impl DurableRuntime {
    /// Applies one explicit per-request failover mapping: rejects when
    /// unusable (disabled failover, collision, unauthorized or disabled
    /// target, unconfigured, or incompatible format) instead of silently
    /// dropping it. The target's persisted destination/provider enabled
    /// state is checked here, before admission.
    async fn apply_explicit_failover(
        &self,
        actor: &Actor,
        notification: &Notification,
        mut delivery: PlannedDelivery,
        to: String,
    ) -> LedgerResult<PlannedDelivery> {
        if !self.storage.failover_enabled {
            return Err(validation("invalid_failover", "failover is not enabled"));
        }
        if to == delivery.destination || notification.destinations.contains(&to) {
            return Err(validation(
                "invalid_failover",
                "failover destination collides with a requested destination",
            ));
        }
        if !actor.allows_destination(&to) {
            return Err(validation(
                "destination_not_allowed",
                "actor may not fail over to this destination",
            ));
        }
        // Persisted destination/provider enabled state gates the
        // explicit fallback too: a disabled target is rejected
        // before admission (never silently dropped, never stored).
        self.check_destinations_enabled(std::slice::from_ref(&to))
            .await?;
        let follow_kind = self.destinations.get(&to).ok_or_else(|| {
            validation(
                "destination_not_configured",
                "destination is not configured",
            )
        })?;
        let mut clone = notification.clone();
        clone.destinations = vec![to.clone()];
        let follow_plan = self.dispatcher.preflight(&clone).map_err(|_| {
            validation(
                "invalid_failover",
                "failover destination cannot represent any supplied format",
            )
        })?;
        let follow_format = follow_plan.selected_format(&to).ok_or_else(|| {
            validation(
                "invalid_failover",
                "failover destination cannot represent any supplied format",
            )
        })?;
        let failover = FailoverPlan::new(
            to,
            follow_kind.as_str(),
            follow_format.as_str(),
            actor.application_id().to_owned(),
        )?;
        delivery = delivery.with_failover(failover);
        Ok(delivery)
    }

    /// Builds planned deliveries for `notification` from the preflight
    /// `plan`, applying failover mappings (per-request overrides first,
    /// then the static operator map) only when failover is enabled and
    /// the fallback is configured, non-colliding, and actor-allowed.
    pub async fn build_planned(
        &self,
        actor: &Actor,
        notification: &Notification,
        plan: &DispatchPlan,
        failover_overrides: Option<&BTreeMap<String, String>>,
    ) -> LedgerResult<Vec<PlannedDelivery>> {
        // Persisted enabled state gates admission itself: a disabled
        // destination/provider is refused before anything is stored,
        // for both sync dispatch and async enqueue.
        self.check_destinations_enabled(&notification.destinations)
            .await?;
        let mut planned = Vec::with_capacity(notification.destinations.len());
        for destination in &notification.destinations {
            let kind = self.destinations.get(destination).ok_or_else(|| {
                validation(
                    "destination_not_configured",
                    "destination is not configured",
                )
            })?;
            let format = plan.selected_format(destination).ok_or_else(|| {
                validation(
                    "incompatible_destination",
                    "destination cannot represent any supplied format",
                )
            })?;
            let mut delivery =
                PlannedDelivery::new(destination.clone(), kind.as_str(), format.as_str())?;
            // Explicit per-request failover mappings are rejected when
            // unusable (collision, unauthorized target, unconfigured, or
            // incompatible format) — never silently dropped. The static
            // operator map, by contrast, applies opportunistically per
            // actor/batch and is skipped when unusable for this request.
            let explicit_target = failover_overrides
                .and_then(|overrides| overrides.get(destination))
                .cloned();
            if let Some(to) = explicit_target {
                delivery = self
                    .apply_explicit_failover(actor, notification, delivery, to)
                    .await?;
            } else if self.storage.failover_enabled {
                let target = self
                    .storage
                    .failover_target(destination)
                    .map(ToOwned::to_owned);
                if let Some(to) = target
                    && to != *destination
                    && !notification.destinations.contains(&to)
                    && actor.allows_destination(&to)
                    && self
                        .check_destinations_enabled(std::slice::from_ref(&to))
                        .await
                        .is_ok()
                    && let Some(follow_kind) = self.destinations.get(&to)
                {
                    let mut clone = notification.clone();
                    clone.destinations = vec![to.clone()];
                    if let Ok(follow_plan) = self.dispatcher.preflight(&clone)
                        && let Some(follow_format) = follow_plan.selected_format(&to)
                    {
                        let failover = FailoverPlan::new(
                            to,
                            follow_kind.as_str(),
                            follow_format.as_str(),
                            "operator-config",
                        )?;
                        delivery = delivery.with_failover(failover);
                    }
                }
            }
            planned.push(delivery);
        }
        Ok(planned)
    }

    /// Admits a sync batch transactionally and dispatches it under
    /// lease, returning ordered per-destination results in the
    /// caller's destination order (the historical sync wire shape).
    pub async fn dispatch_sync(
        &self,
        actor: &Actor,
        notification: &Notification,
        plan: &DispatchPlan,
        canonical_request: &[u8],
        idempotency_key: Option<String>,
    ) -> LedgerResult<Vec<DestinationResult>> {
        let planned = self.build_planned(actor, notification, plan, None).await?;
        let mut request = AdmissionRequest::new(
            actor.application_id().to_owned(),
            idempotency_key,
            canonical_request,
            self.storage.fingerprint_key.as_deref(),
            planned,
        )?;
        request.severity = Some(notification.severity.as_str().to_owned());
        let outcome = self.ledger.admit_sync(request).await?;
        self.dispatch_outcome(actor, notification, &outcome).await
    }

    /// Schedules an async job: transactional admission with the
    /// notification bytes encrypted at rest. The caller has already
    /// authenticated the named application, authorized destinations
    /// (including any failover targets), and preflighted formats.
    pub async fn schedule_async(
        &self,
        request: ScheduleAsyncRequest<'_>,
    ) -> LedgerResult<AdmissionOutcome> {
        let actor = request.actor;
        let notification = request.notification;
        let plan = request.plan;
        let canonical_request = request.canonical_request;
        let idempotency_key = request.idempotency_key;
        let notification_raw = request.notification_raw;
        let scheduled_at_ms = request.scheduled_at_ms;
        let expires_at_ms = request.expires_at_ms;
        let failover_overrides = request.failover_overrides;
        let planned = self
            .build_planned(actor, notification, plan, failover_overrides)
            .await?;
        let mut request = AdmissionRequest::new(
            actor.application_id().to_owned(),
            Some(idempotency_key),
            canonical_request,
            self.storage.fingerprint_key.as_deref(),
            planned,
        )?;
        request.severity = Some(notification.severity.as_str().to_owned());
        let key = self.storage.payload_key.as_ref().ok_or_else(|| {
            validation("payload_key_missing", "async payload key is not configured")
        })?;
        let key_id = self.storage.payload_key_id.clone().ok_or_else(|| {
            validation(
                "payload_key_missing",
                "async payload key id is not configured",
            )
        })?;
        let mut admission = AsyncAdmission::new(request, notification_raw.to_vec(), key_id)?;
        if let Some(at) = scheduled_at_ms {
            admission = admission.scheduled_at(at);
        }
        if let Some(at) = expires_at_ms {
            admission = admission.expires_at(at);
        }
        self.ledger.admit_async(admission, key).await
    }

    /// Dispatches every pending delivery in `outcome` (batch group
    /// first, then singles/failovers), then assembles ordered results
    /// from the final stored outcome.
    pub async fn dispatch_outcome(
        &self,
        actor: &Actor,
        notification: &Notification,
        outcome: &AdmissionOutcome,
    ) -> LedgerResult<Vec<DestinationResult>> {
        let mut singles: VecDeque<DeliveryRecord> = VecDeque::new();
        let mut batch_rows: Vec<DeliveryRecord> = Vec::new();
        for delivery in &outcome.deliveries {
            if delivery.status != DeliveryStatus::Pending {
                continue;
            }
            if delivery.source_delivery_id.is_some()
                || delivery.destination != delivery.planned_destination
            {
                singles.push_back(delivery.clone());
            } else {
                batch_rows.push(delivery.clone());
            }
        }

        if !batch_rows.is_empty() {
            let leased = self.lease_batch_or_abort(actor, &batch_rows).await?;
            match self.batch_send_plan(notification, &leased) {
                Ok((clone, clone_plan)) => {
                    // Revalidate EVERY batch lease immediately before
                    // sending: a lease lost here (expired while leasing/
                    // preflighting, or superseded) aborts the whole batch
                    // before any network I/O, returning the held leases
                    // to pending via abort_leases.
                    let mut leases_valid = true;
                    for lease in leased.iter().map(|(_, lease)| lease) {
                        if self
                            .ledger
                            .validate_lease(&lease.attempt_id, &lease.lease_id)
                            .await
                            .is_err()
                        {
                            leases_valid = false;
                            break;
                        }
                    }
                    if !leases_valid {
                        self.abort_leases(actor, &leased).await;
                        return Err(LedgerError::LeaseLost);
                    }
                    let outcomes = self
                        .dispatcher
                        .send_batch_detailed(&clone, &clone_plan)
                        .await;
                    for ((row, lease), outcome) in leased.into_iter().zip(outcomes) {
                        let result = outcome.result;
                        let recorded = self
                            .ledger
                            .record_attempt_result(
                                &lease.attempt_id,
                                &lease.lease_id,
                                AttemptOutcome::from_destination_result(
                                    &result,
                                    outcome.retry_after_ms,
                                ),
                            )
                            .await?;
                        if let Some(failover_id) = recorded.failover_delivery_id
                            && let Ok(follow) = self.ledger.get_delivery(&failover_id).await
                        {
                            singles.push_back(follow);
                        }
                        let _ = row;
                    }
                }
                Err(error) => {
                    self.abort_leases(actor, &leased).await;
                    return Err(error);
                }
            }
        }

        while let Some(row) = singles.pop_front() {
            if let Some(follow) = self
                .dispatch_single(actor, notification, &row, COORDINATOR_ID)
                .await?
            {
                singles.push_back(follow);
            }
        }

        let final_outcome = self
            .ledger
            .get_outcome_by_id(&outcome.notification_id)
            .await?
            .ok_or(LedgerError::NotFound {
                entity: "notification",
            })?;
        assemble_results(notification, &final_outcome)
    }

    /// Builds the subset notification+plan for the leased batch rows,
    /// verifying stored formats still match a fresh preflight against
    /// the current dispatcher configuration.
    fn batch_send_plan(
        &self,
        notification: &Notification,
        leased: &[(DeliveryRecord, AttemptLease)],
    ) -> LedgerResult<(Notification, DispatchPlan)> {
        let mut clone = notification.clone();
        clone.destinations = leased
            .iter()
            .map(|(row, _)| row.planned_destination.clone())
            .collect();
        let plan = self.dispatcher.preflight(&clone).map_err(|_| {
            validation(
                "incompatible_destination",
                "destination cannot represent any supplied format",
            )
        })?;
        for (row, _) in leased {
            let selected = plan.selected_format(&row.planned_destination);
            if selected != parse_format(&row.selected_format) {
                return Err(validation(
                    "format_drift",
                    "selected format no longer matches the admitted plan",
                ));
            }
        }
        Ok((clone, plan))
    }

    /// Leases every row (circuit precheck first); on any failure,
    /// reconciles already-held leases back to pending (nothing was
    /// sent) and returns the error.
    async fn lease_batch_or_abort(
        &self,
        actor: &Actor,
        rows: &[DeliveryRecord],
    ) -> LedgerResult<Vec<(DeliveryRecord, AttemptLease)>> {
        let mut leased = Vec::with_capacity(rows.len());
        for row in rows {
            if let Ok(circuit) = self.ledger.get_circuit(&row.destination).await
                && circuit.state == CircuitState::Open
                && let Some(until) = circuit.open_until_ms
            {
                let now = system_now_ms();
                if until > now {
                    let error = LedgerError::CircuitOpen {
                        destination: row.destination.clone(),
                        retry_after_ms: (until - now).max(1),
                    };
                    self.abort_leases(actor, &leased).await;
                    return Err(error);
                }
            }
            match self
                .ledger
                .begin_attempt(&row.id, COORDINATOR_ID, Some(self.storage.lease_ttl_ms))
                .await
            {
                Ok(lease) => leased.push((row.clone(), lease)),
                Err(error) => {
                    self.abort_leases(actor, &leased).await;
                    return Err(error);
                }
            }
        }
        Ok(leased)
    }

    /// Rolls held leases back to `pending` after a pre-send abort:
    /// records the attempt unknown (conservative ledger view), then
    /// reconciles it as confirmed-not-delivered with quiescence
    /// evidence — the coordinator holds these leases in-process and no
    /// send has occurred, which is the positive quiescence control.
    async fn abort_leases(&self, actor: &Actor, leased: &[(DeliveryRecord, AttemptLease)]) {
        for (row, lease) in leased {
            let _ = self
                .ledger
                .record_attempt_result(
                    &lease.attempt_id,
                    &lease.lease_id,
                    AttemptOutcome::Unknown {
                        error_code: UnknownErrorCode::Transport,
                    },
                )
                .await;
            let _ = self
                .ledger
                .reconcile_unknown(
                    &row.id,
                    UnknownResolution::ConfirmedNotDelivered,
                    actor.application_id(),
                    "dispatch aborted before send",
                    &ReconciliationEvidence::new(true, "pre-send-abort"),
                )
                .await;
        }
    }

    /// Dispatches one delivery singly: revalidates actor permission,
    /// current destination kind, and selected format *before* leasing;
    /// leases; re-validates the lease immediately before sending;
    /// sends with no transaction held; records the outcome. Returns a
    /// newly created failover delivery, when any.
    pub(crate) async fn dispatch_single(
        &self,
        actor: &Actor,
        notification: &Notification,
        row: &DeliveryRecord,
        worker_id: &str,
    ) -> LedgerResult<Option<DeliveryRecord>> {
        if !actor.allows_destination(&row.destination) {
            return Err(validation(
                "destination_not_allowed",
                "actor may not send to this destination",
            ));
        }
        // Persisted enabled state is rechecked at dispatch time (the
        // destination may have been disabled after admission/enqueue):
        // a disabled destination/provider is never sent to.
        self.check_destinations_enabled(std::slice::from_ref(&row.destination))
            .await?;
        match self.destinations.get(&row.destination) {
            Some(kind) if kind.as_str() == row.driver_kind => {}
            Some(_) => {
                return Err(validation(
                    "driver_kind_drift",
                    "destination driver kind no longer matches the admitted plan",
                ));
            }
            None => {
                return Err(validation(
                    "destination_not_configured",
                    "destination is not configured",
                ));
            }
        }
        let mut clone = notification.clone();
        clone.destinations = vec![row.destination.clone()];
        let plan = self.dispatcher.preflight(&clone).map_err(|_| {
            validation(
                "incompatible_destination",
                "destination cannot represent any supplied format",
            )
        })?;
        if plan.selected_format(&row.destination) != parse_format(&row.selected_format) {
            return Err(validation(
                "format_drift",
                "selected format no longer matches the admitted plan",
            ));
        }
        let lease = self
            .ledger
            .begin_attempt(&row.id, worker_id, Some(self.storage.lease_ttl_ms))
            .await?;
        // Immediately pre-send fence revalidation (see validate_lease
        // docs for the residual check-to-send window).
        self.ledger
            .validate_lease(&lease.attempt_id, &lease.lease_id)
            .await?;
        let outcomes = self.dispatcher.send_batch_detailed(&clone, &plan).await;
        let outcome = outcomes
            .into_iter()
            .next()
            .ok_or_else(|| validation("transport", "delivery produced no result"))?;
        let recorded = self
            .ledger
            .record_attempt_result(
                &lease.attempt_id,
                &lease.lease_id,
                AttemptOutcome::from_destination_result(&outcome.result, outcome.retry_after_ms),
            )
            .await?;
        match recorded.failover_delivery_id {
            Some(failover_id) => Ok(Some(self.ledger.get_delivery(&failover_id).await?)),
            None => Ok(None),
        }
    }

    /// Records a definitive 422 rejection for a delivery whose current
    /// actor/config validation failed, without any network send. Used
    /// by the worker when `dispatch_single` pre-validation fails.
    pub(crate) async fn record_config_rejection(&self, row: &DeliveryRecord, worker_id: &str) {
        let lease = match self
            .ledger
            .begin_attempt(&row.id, worker_id, Some(self.storage.lease_ttl_ms))
            .await
        {
            Ok(lease) => lease,
            Err(error) => {
                tracing::warn!(
                    error_code = error.code(),
                    "could not lease delivery to record config rejection"
                );
                return;
            }
        };
        if let Err(error) = self
            .ledger
            .record_attempt_result(
                &lease.attempt_id,
                &lease.lease_id,
                AttemptOutcome::Rejected {
                    http_status: 422,
                    retry_after_ms: None,
                    // Synthetic permission/config rejection: never a
                    // failover trigger.
                    suppress_failover: true,
                },
            )
            .await
        {
            tracing::warn!(
                error_code = error.code(),
                "could not record config rejection outcome"
            );
        }
    }
}

/// Assembles ordered wire results from the final stored outcome: one
/// result per requested destination (ordinal order), taken from the
/// lineage's last delivery (the failover row when one superseded the
/// primary). Ambiguous 5xx deliveries (unknown with a 5xx status
/// preserved) map back to `rejected` for sync wire compatibility.
pub(crate) fn assemble_results(
    notification: &Notification,
    outcome: &AdmissionOutcome,
) -> LedgerResult<Vec<DestinationResult>> {
    let mut results = Vec::with_capacity(notification.destinations.len());
    for (ordinal, destination) in notification.destinations.iter().enumerate() {
        // Choose the effective delivery by source_delivery_id lineage,
        // never by timestamp/id ordering: start at the primary row
        // (no source) and follow failover links (a row whose
        // source_delivery_id points at the current row) to the end of
        // the chain. Equal timestamps therefore cannot resurrect a
        // superseded primary.
        let mut effective = outcome
            .deliveries
            .iter()
            .filter(|delivery| delivery.ordinal == ordinal && delivery.source_delivery_id.is_none())
            .min_by(|left, right| left.id.cmp(&right.id))
            .ok_or(LedgerError::NotFound { entity: "delivery" })?;
        for _ in 0..outcome.deliveries.len() {
            let Some(next) = outcome
                .deliveries
                .iter()
                .filter(|delivery| {
                    delivery.source_delivery_id.as_deref() == Some(effective.id.as_str())
                })
                .min_by(|left, right| left.id.cmp(&right.id))
            else {
                break;
            };
            effective = next;
        }
        let (status, error_code) = wire_status(effective);
        if matches!(
            effective.status,
            DeliveryStatus::Pending | DeliveryStatus::Leased
        ) {
            return Err(LedgerError::invalid_transition(
                "dispatch_incomplete",
                "delivery has not reached a terminal outcome",
            ));
        }
        results.push(DestinationResult {
            destination: destination.clone(),
            kind: effective.driver_kind.clone(),
            status,
            selected_format: effective.selected_format.clone(),
            http_status: effective.last_http_status,
            error_code,
        });
    }
    Ok(results)
}

fn wire_status(delivery: &DeliveryRecord) -> (CoreStatus, Option<&'static str>) {
    match delivery.status {
        DeliveryStatus::Accepted => (CoreStatus::Accepted, None),
        DeliveryStatus::Rejected => (CoreStatus::Rejected, Some(stored_error_code(delivery))),
        DeliveryStatus::DeadLetter => (CoreStatus::Rejected, Some("dead_letter")),
        DeliveryStatus::Unknown => {
            let is_5xx = delivery
                .last_http_status
                .is_some_and(|status| (500..600).contains(&status));
            if is_5xx {
                (CoreStatus::Rejected, Some(stored_error_code(delivery)))
            } else {
                (CoreStatus::Unknown, Some(stored_error_code(delivery)))
            }
        }
        DeliveryStatus::FailedOver => (CoreStatus::Unknown, Some("transport")),
        DeliveryStatus::Pending | DeliveryStatus::Leased => {
            (CoreStatus::Unknown, Some("transport"))
        }
    }
}

fn stored_error_code(delivery: &DeliveryRecord) -> &'static str {
    match delivery.last_error_code.as_deref() {
        Some("timeout") => "timeout",
        Some("http_429") => "http_429",
        Some("http_5xx") => "http_5xx",
        Some("http_4xx") => "http_4xx",
        Some("http_3xx") => "http_3xx",
        Some("incompatible") => "incompatible",
        Some("dead_letter" | "retry_exhausted") => "dead_letter",
        Some("payload_expired") => "payload_expired",
        _ => "transport",
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use serde_json::json;
    use vaelsend_core::{
        DeliveryConfig, DestinationConfig, Dispatcher, DriverKind, NotificationDriver,
        NotificationFormat, Severity,
    };
    use vaelsend_ledger::{
        AdmissionOutcome, DeliveryStatus, Ledger, LedgerConfig, NotificationMode,
        NotificationStatus,
    };

    use super::*;
    use crate::audit::AuditSinkHandle;
    use crate::auth::{AuthConfig, DestinationAllowlist, Role, Scope};
    use crate::durable::audit_sink::DurableAuditSink;
    use crate::durable::config::StorageConfig;

    fn test_delivery(
        id: &str,
        destination: &str,
        kind: &str,
        format: &str,
        status: DeliveryStatus,
        source: Option<&str>,
    ) -> DeliveryRecord {
        DeliveryRecord {
            id: id.to_owned(),
            notification_id: "vsn_test".to_owned(),
            ordinal: 0,
            planned_destination: "primary".to_owned(),
            destination: destination.to_owned(),
            driver_kind: kind.to_owned(),
            selected_format: format.to_owned(),
            status,
            attempt_count: 1,
            cycle_attempt_count: 1,
            manual_replays: 0,
            failover_destination: None,
            failover_kind: None,
            failover_format: None,
            failover_approved_by: None,
            source_delivery_id: source.map(ToOwned::to_owned),
            lease_expires_at_ms: None,
            next_attempt_at_ms: None,
            last_attempt_at_ms: Some(100),
            last_http_status: Some(200),
            last_error_code: None,
            provider_id: None,
            created_at_ms: 100,
            updated_at_ms: 100,
        }
    }

    #[test]
    fn assemble_results_follows_failover_lineage_not_timestamps() {
        // Equal timestamps and adversarial ids: timestamp/id ordering
        // would pick the primary ("zzz-...") over the failover
        // ("aaa-..."); lineage (source_delivery_id) must win.
        let primary = test_delivery(
            "zzz-primary",
            "primary",
            "webhook",
            "webhook",
            DeliveryStatus::FailedOver,
            None,
        );
        let failover = test_delivery(
            "aaa-failover",
            "backup",
            "slack",
            "message",
            DeliveryStatus::Accepted,
            Some("zzz-primary"),
        );
        let notification = Notification {
            title: None,
            body: None,
            severity: Severity::Info,
            tags: vec![],
            destinations: vec!["primary".to_owned()],
            markdown: None,
            html: None,
            card: None,
            message: None,
            email: None,
            push: None,
            webhook_payload: Some(json!({"a": 1})),
        };
        let outcome = AdmissionOutcome {
            notification_id: "vsn_test".to_owned(),
            app_id: "app".to_owned(),
            idempotency_key: Some("k".to_owned()),
            request_fingerprint: "0".repeat(64),
            mode: NotificationMode::Sync,
            status: NotificationStatus::Completed,
            created_at_ms: 100,
            scheduled_at_ms: None,
            expires_at_ms: None,
            replayed: false,
            deliveries: vec![primary, failover],
        };
        let results = assemble_results(&notification, &outcome).unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].status, CoreStatus::Accepted);
        assert_eq!(results[0].destination, "primary");
        assert_eq!(results[0].kind, "slack");
        assert_eq!(results[0].selected_format, "message");
    }

    /// A driver whose preflight `can_represent` sleeps, used to expire
    /// batch leases deterministically between leasing and sending.
    struct SlowDriver {
        payload_called: Arc<AtomicBool>,
    }

    impl NotificationDriver for SlowDriver {
        fn kind(&self) -> DriverKind {
            DriverKind::Webhook
        }

        fn supported_formats(&self) -> &'static [NotificationFormat] {
            &[NotificationFormat::Webhook, NotificationFormat::Text]
        }

        fn can_represent(&self, notification: &Notification, format: NotificationFormat) -> bool {
            std::thread::sleep(std::time::Duration::from_millis(300));
            self.supported_formats().contains(&format) && notification.has_format(format)
        }

        fn payload(
            &self,
            _notification: &Notification,
            _format: NotificationFormat,
        ) -> serde_json::Value {
            self.payload_called.store(true, Ordering::SeqCst);
            json!({"slow": true})
        }
    }

    #[tokio::test]
    async fn batch_lease_expiry_before_send_aborts_without_dispatch() {
        let payload_called = Arc::new(AtomicBool::new(false));
        let driver: Arc<dyn NotificationDriver> = Arc::new(SlowDriver {
            payload_called: Arc::clone(&payload_called),
        });
        let destination = DestinationConfig::new(
            "slow-dest",
            "webhook",
            "http://127.0.0.1:9/hook",
            BTreeMap::new(),
        )
        .unwrap();
        let dispatcher = Dispatcher::with_drivers(
            vec![destination.clone()],
            &DeliveryConfig::default(),
            vec![(DriverKind::Webhook, driver)],
        )
        .unwrap();
        let ledger = Arc::new(
            Ledger::open_sqlite(
                ":memory:",
                LedgerConfig {
                    default_lease_ttl_ms: 100,
                    ..LedgerConfig::default()
                },
            )
            .await
            .unwrap(),
        );
        let runtime = Arc::new(DurableRuntime {
            ledger: Arc::clone(&ledger),
            dispatcher: dispatcher.clone(),
            auth: AuthConfig::local_trust(),
            destinations: BTreeMap::from([("slow-dest".to_owned(), DriverKind::Webhook)]),
            storage: StorageConfig {
                lease_ttl_ms: 100,
                ..StorageConfig::default()
            },
            audit: AuditSinkHandle::noop(),
            audit_sink: Arc::new(DurableAuditSink::new(Arc::clone(&ledger))),
            admin_store: crate::admin_store::AdminStoreHandle::absent(),
        });
        let actor = Actor::new(
            "app-test",
            Role::Sender,
            vec![Scope::Send],
            DestinationAllowlist::AllConfigured,
        );
        let notification = Notification {
            title: None,
            body: None,
            severity: Severity::Info,
            tags: vec![],
            destinations: vec!["slow-dest".to_owned()],
            markdown: None,
            html: None,
            card: None,
            message: None,
            email: None,
            push: None,
            webhook_payload: Some(json!({"a": 1})),
        };
        let plan = dispatcher.preflight(&notification).unwrap();
        let error = runtime
            .dispatch_sync(&actor, &notification, &plan, b"{}", Some("k1".to_owned()))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "lease_lost", "{error:?}");
        assert!(
            !payload_called.load(Ordering::SeqCst),
            "no send may occur after every batch lease failed revalidation"
        );
        // After the lease TTL elapses, recovery settles it as unknown.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        ledger.recover_expired_leases(10).await.unwrap();
        let stored = ledger
            .get_by_idempotency("app-test", "k1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(stored.deliveries[0].status, DeliveryStatus::Unknown);
    }
}
