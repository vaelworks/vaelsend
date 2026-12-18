//! Admin read/replay helpers for the server's durable `AdminStore`
//! adapter.
//!
//! The core ledger API lists *notifications* (the delivery-runtime
//! view). The admin console instead reads per-destination delivery
//!      *queue* views (pending/leased/dead-letter deliveries) and the
//! operational audit trail, and its manual replay must be atomic with
//! the admin audit record the console shows. Those three operations
//! live here, next to — but not editing — the existing modules, reusing
//! their crate-internal row/tx helpers. Replay semantics are exactly
//! [`crate::Ledger::manual_replay`]'s (dead-letter async deliveries
//! only; `unknown` deliveries must be reconciled, never replayed; sync
//! metadata-only deliveries have nothing to replay), with the caller's
//! admin audit event written in the same transaction as the replay.

use std::fmt::Write as _;

use neotales_dbapi::QueryOptions;
use serde_json::Value as JsonValue;

use crate::LedgerResult;
use crate::error::LedgerError;
use crate::ledger::{
    AUDIT_SELECT, AuditDraft, commit_tx, delivery_from_row, load_delivery, load_notification,
    recompute_notification, tx_all, tx_exec, validate_limit, validate_record_id, write_audit,
};
use crate::model::{
    DeliveryRecord, DeliveryStatus, NotificationMode, NotificationRecord, validate_actor,
    validate_reason,
};

fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}

fn validate_event_type(value: &str) -> LedgerResult<()> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_');
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_event_type",
            "event type must be 1-64 lowercase letters, digits, or '_'",
        ))
    }
}

fn placeholders(count: usize) -> String {
    (0..count).map(|_| "?").collect::<Vec<_>>().join(", ")
}

/// Filter for [`crate::Ledger::list_deliveries_admin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminDeliveryListQuery {
    /// Delivery statuses to include (empty returns nothing).
    pub statuses: Vec<DeliveryStatus>,
    /// Destination confinement (`None` = all destinations; `Some(empty)`
    /// = none).
    pub destinations: Option<Vec<String>>,
    /// Page size (1–1000).
    pub limit: usize,
    /// Rows to skip (at most 100,000).
    pub offset: usize,
}

/// Filter for [`crate::Ledger::list_audit_events_admin`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuditListQuery {
    /// Event types to include (empty returns nothing).
    pub event_types: Vec<String>,
    /// Destination confinement (`None` = all; `Some(empty)` = only the
    /// `own_actor` side below can match).
    pub destinations: Option<Vec<String>>,
    /// Actor confinement (`None` = all; `Some(empty)` = none). Applied
    /// as an ordinary AND filter after the own/destination group.
    pub actors: Option<Vec<String>>,
    /// When `destinations` is `Some`, rows whose actor equals this id
    /// also match regardless of destination (including destinationless
    /// rows) — the actor-OR-destination scope is applied in SQL before
    /// pagination. Ignored when `destinations` is `None` (unrestricted).
    pub own_actor: Option<String>,
    /// Page size (1–1000).
    pub limit: usize,
    /// Rows to skip (at most 100,000).
    pub offset: usize,
}

/// An additional audit event written atomically with a manual replay.
/// The notification/delivery/destination are derived from the replayed
/// delivery; `metadata` must be a bounded secret-free object (the
/// caller supplies fixed safe keys such as `admin_action`, `target`,
/// `role`, `detail`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuditInsert {
    /// Audit event type (lowercase snake, e.g. `queue_replay`).
    pub event_type: String,
    /// Acting principal.
    pub actor: String,
    /// Optional stable detail code.
    pub detail_code: Option<String>,
    /// Bounded secret-free metadata object.
    pub metadata: JsonValue,
}

const DELIVERY_ADMIN_SELECT: &str = "SELECT d.id, d.notification_id, d.ordinal, d.planned_destination, d.destination, d.driver_kind, d.selected_format, d.status, d.attempt_count, d.cycle_attempt_count, d.manual_replays, d.failover_destination, d.failover_kind, d.failover_format, d.failover_approved_by, d.source_delivery_id, d.lease_expires_at_ms, d.next_attempt_at_ms, d.last_attempt_at_ms, d.last_http_status, d.last_error_code, d.provider_id, d.created_at_ms, d.updated_at_ms FROM vs_deliveries d JOIN vs_notifications n ON n.id = d.notification_id";

impl crate::Ledger {
    /// Lists deliveries in the given statuses (optionally confined to
    /// destinations), newest notification first, each paired with its
    /// notification row. This is the admin history/queue read path;
    /// the delivery-runtime path is [`crate::Ledger::list_due_deliveries`].
    pub async fn list_deliveries_admin(
        &self,
        query: &AdminDeliveryListQuery,
    ) -> LedgerResult<Vec<(NotificationRecord, DeliveryRecord)>> {
        if query.statuses.is_empty() {
            return Ok(Vec::new());
        }
        if let Some(destinations) = &query.destinations
            && destinations.is_empty()
        {
            return Ok(Vec::new());
        }
        let limit = validate_limit(query.limit)?;
        if query.offset > 100_000 {
            return Err(validation("invalid_offset", "offset is too large"));
        }
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result: LedgerResult<Vec<(NotificationRecord, DeliveryRecord)>> = async {
            let mut sql = format!(
                "{DELIVERY_ADMIN_SELECT} WHERE d.status IN ({})",
                placeholders(query.statuses.len())
            );
            let mut options = QueryOptions::new();
            for status in &query.statuses {
                options = options.bind_text(status.as_str());
            }
            if let Some(destinations) = &query.destinations {
                let _ = write!(
                    sql,
                    " AND d.destination IN ({})",
                    placeholders(destinations.len())
                );
                for destination in destinations {
                    options = options.bind_text(destination.clone());
                }
            }
            sql.push_str(
                " ORDER BY n.created_at_ms DESC, d.ordinal ASC, d.id ASC LIMIT ? OFFSET ?",
            );
            options = options
                .bind_i64(i64::try_from(limit).unwrap_or(i64::MAX))
                .bind_i64(i64::try_from(query.offset).unwrap_or(i64::MAX));
            let rows = tx_all(&mut *tx, &sql, options, limit).await?;
            let mut out = Vec::with_capacity(rows.len());
            for row in &rows {
                let delivery = delivery_from_row(row)?;
                let notification = load_notification(&mut *tx, &delivery.notification_id).await?;
                out.push((notification, delivery));
            }
            Ok(out)
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Lists audit events of the given types (optionally confined by
    /// destination/actor), newest first by global sequence. This is the
    /// admin audit-trail read path over the append-only audit log.
    pub async fn list_audit_events_admin(
        &self,
        query: &AdminAuditListQuery,
    ) -> LedgerResult<Vec<crate::model::AuditRecord>> {
        if query.event_types.is_empty() {
            return Ok(Vec::new());
        }
        if matches!(query.actors, Some(ref a) if a.is_empty())
            || (matches!(&query.destinations, Some(d) if d.is_empty()) && query.own_actor.is_none())
        {
            return Ok(Vec::new());
        }
        let limit = validate_limit(query.limit)?;
        if query.offset > 100_000 {
            return Err(validation("invalid_offset", "offset is too large"));
        }
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result: LedgerResult<Vec<crate::model::AuditRecord>> = async {
            let mut sql = format!(
                "{AUDIT_SELECT} WHERE event_type IN ({})",
                placeholders(query.event_types.len())
            );
            let mut options = QueryOptions::new();
            for event_type in &query.event_types {
                options = options.bind_text(event_type.clone());
            }
            // Actor-OR-destination scope in SQL (before LIMIT/OFFSET):
            // own rows match even with an empty destination list or a
            // NULL destination; other rows must be in the destination
            // confinement. With unrestricted destinations there is no
            // own-actor narrowing.
            match (&query.destinations, &query.own_actor) {
                (Some(destinations), Some(actor)) => {
                    if destinations.is_empty() {
                        let _ = write!(sql, " AND actor = ?");
                        options = options.bind_text(actor.clone());
                    } else {
                        let _ = write!(
                            sql,
                            " AND (actor = ? OR destination IN ({}))",
                            placeholders(destinations.len())
                        );
                        options = options.bind_text(actor.clone());
                        for destination in destinations {
                            options = options.bind_text(destination.clone());
                        }
                    }
                }
                (Some(destinations), None) => {
                    let _ = write!(
                        sql,
                        " AND destination IN ({})",
                        placeholders(destinations.len())
                    );
                    for destination in destinations {
                        options = options.bind_text(destination.clone());
                    }
                }
                (None, _) => {}
            }
            if let Some(actors) = &query.actors {
                let _ = write!(sql, " AND actor IN ({})", placeholders(actors.len()));
                for actor in actors {
                    options = options.bind_text(actor.clone());
                }
            }
            sql.push_str(" ORDER BY seq DESC LIMIT ? OFFSET ?");
            options = options
                .bind_i64(i64::try_from(limit).unwrap_or(i64::MAX))
                .bind_i64(i64::try_from(query.offset).unwrap_or(i64::MAX));
            let rows = tx_all(&mut *tx, &sql, options, limit).await?;
            rows.iter().map(crate::ledger::audit_from_row).collect()
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Manually replays a dead-letter delivery exactly like
    /// [`crate::Ledger::manual_replay`], additionally writing
    /// `extra_audit` (when supplied) in the same transaction, so the
    /// replay and its admin audit record commit or roll back together.
    pub async fn manual_replay_audited(
        &self,
        delivery_id: &str,
        actor: &str,
        reason: &str,
        extra_audit: Option<&AdminAuditInsert>,
    ) -> LedgerResult<DeliveryRecord> {
        validate_record_id(delivery_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        if let Some(extra) = extra_audit {
            validate_actor(&extra.actor)?;
            validate_event_type(&extra.event_type)?;
        }
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result: LedgerResult<DeliveryRecord> = async {
            let now_ms = self.now_ms();
            let delivery = load_delivery(&mut *tx, delivery_id).await?;
            let notification = load_notification(&mut *tx, &delivery.notification_id).await?;
            if delivery.status == DeliveryStatus::Unknown {
                return Err(LedgerError::AmbiguousOutcome);
            }
            if delivery.status != DeliveryStatus::DeadLetter {
                return Err(LedgerError::invalid_transition(
                    "not_dead_letter",
                    "only dead-letter deliveries can be replayed",
                ));
            }
            if notification.mode == NotificationMode::Sync {
                return Err(LedgerError::PayloadUnavailable);
            }
            if !notification.has_payload
                || notification.expires_at_ms.is_some_and(|at| at <= now_ms)
            {
                return Err(LedgerError::PayloadExpired);
            }
            tx_exec(
                &mut *tx,
                "UPDATE vs_deliveries SET status = 'pending', cycle_attempt_count = 0, manual_replays = manual_replays + 1, next_attempt_at_ms = ?, last_error_code = NULL, updated_at_ms = ? WHERE id = ? AND status = 'dead_letter'",
                QueryOptions::new()
                    .bind_i64(now_ms)
                    .bind_i64(now_ms)
                    .bind_text(delivery.id.clone()),
            )
            .await?;
            write_audit(
                &mut *tx,
                AuditDraft::new("manual_replay", actor.to_owned())
                    .notification(delivery.notification_id.clone())
                    .delivery(delivery.id.clone())
                    .destination(delivery.destination.clone())
                    .metadata(serde_json::json!({
                        "reason": reason,
                        "prior_attempt_count": delivery.attempt_count,
                        "prior_error_code": delivery.last_error_code,
                    })),
                now_ms,
            )
            .await?;
            if let Some(extra) = extra_audit {
                let mut draft = AuditDraft::new(extra.event_type.clone(), extra.actor.clone())
                    .notification(delivery.notification_id.clone())
                    .delivery(delivery.id.clone())
                    .destination(delivery.destination.clone())
                    .metadata(extra.metadata.clone());
                if let Some(code) = &extra.detail_code {
                    draft = draft.detail(code.clone());
                }
                write_audit(&mut *tx, draft, now_ms).await?;
            }
            recompute_notification(&mut *tx, &delivery.notification_id, now_ms).await?;
            load_delivery(&mut *tx, delivery_id).await
        }
        .await;
        match result {
            Ok(delivery) => {
                commit_tx(tx).await?;
                Ok(delivery)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

    use super::*;
    use crate::crypto::PayloadKey;
    use crate::model::{
        AdmissionRequest, AsyncAdmission, AttemptOutcome, DeliveryStatus, PlannedDelivery,
    };
    use crate::{Ledger, LedgerConfig, RetryPolicy};

    #[derive(Clone)]
    struct TestClock {
        now: Arc<AtomicI64>,
        random: Arc<AtomicU64>,
    }

    impl TestClock {
        fn new(start_ms: i64) -> Self {
            Self {
                now: Arc::new(AtomicI64::new(start_ms)),
                random: Arc::new(AtomicU64::new(0x1234_5678_9abc_def0)),
            }
        }

        fn config(&self) -> LedgerConfig {
            let now = Arc::clone(&self.now);
            let random = Arc::clone(&self.random);
            LedgerConfig {
                now_fn: Arc::new(move || now.load(Ordering::SeqCst)),
                random_fn: Arc::new(move || {
                    random
                        .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst)
                        .wrapping_mul(0xa076_1d64_78bd_642f)
                }),
                ..LedgerConfig::default()
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)] // one seed -> query -> replay scenario
    async fn admin_delivery_and_audit_queries_and_atomic_replay() {
        let clock = TestClock::new(1_700_000_000_000);
        let mut config = clock.config();
        config.budgets = crate::config::RateBudgets {
            global: crate::config::RateBudget::disabled(),
            per_app: crate::config::RateBudget::disabled(),
            per_destination: crate::config::RateBudget::disabled(),
        };
        config.circuit_policy = crate::config::CircuitPolicy::new(0, 30_000);
        let ledger = Ledger::open_sqlite(":memory:", config).await.unwrap();

        let mut request = AdmissionRequest::new(
            "app",
            Some("k1".to_owned()),
            b"canonical-one",
            None,
            vec![
                PlannedDelivery::new("dest-a", "webhook", "webhook").unwrap(),
                PlannedDelivery::new("dest-b", "slack", "card").unwrap(),
            ],
        )
        .unwrap();
        request.retry_policy = Some(RetryPolicy::new(1, 1_000, 8_000));
        let outcome = ledger
            .admit_async(
                AsyncAdmission::new(request, b"body".to_vec(), "k1").unwrap(),
                &PayloadKey::from_bytes([7u8; 32]),
            )
            .await
            .unwrap();

        // Reject the dest-a delivery once (max_attempts=1 -> dead letter).
        let lease = ledger
            .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
            .await
            .unwrap();
        ledger
            .record_attempt_result(
                &lease.attempt_id,
                &lease.lease_id,
                AttemptOutcome::Rejected {
                    http_status: 429,
                    retry_after_ms: None,
                    suppress_failover: false,
                },
            )
            .await
            .unwrap();

        let dead = ledger
            .list_deliveries_admin(&AdminDeliveryListQuery {
                statuses: vec![DeliveryStatus::DeadLetter],
                destinations: None,
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(dead.len(), 1);
        assert_eq!(dead[0].1.destination, "dest-a");

        let scoped = ledger
            .list_deliveries_admin(&AdminDeliveryListQuery {
                statuses: vec![DeliveryStatus::Pending, DeliveryStatus::DeadLetter],
                destinations: Some(vec!["dest-b".to_owned()]),
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].1.destination, "dest-b");

        // Atomic replay: delivery reset + both audit events in one tx.
        let replayed = ledger
            .manual_replay_audited(
                &outcome.deliveries[0].id,
                "operator-app",
                "Manual replay confirmed by operator",
                Some(&AdminAuditInsert {
                    event_type: "queue_replay".to_owned(),
                    actor: "operator-app".to_owned(),
                    detail_code: Some("queue.replay".to_owned()),
                    metadata: serde_json::json!({
                        "admin_action": "queue.replay",
                        "target": outcome.deliveries[0].id,
                        "role": "operator",
                        "detail": "Manual replay confirmed by operator",
                    }),
                }),
            )
            .await
            .unwrap();
        assert_eq!(replayed.status, DeliveryStatus::Pending);
        assert_eq!(replayed.manual_replays, 1);

        let admin_audits = ledger
            .list_audit_events_admin(&AdminAuditListQuery {
                event_types: vec!["queue_replay".to_owned()],
                destinations: None,
                actors: None,
                own_actor: None,
                limit: 10,
                offset: 0,
            })
            .await
            .unwrap();
        assert_eq!(admin_audits.len(), 1);
        assert_eq!(admin_audits[0].actor, "operator-app");
        assert_eq!(admin_audits[0].destination.as_deref(), Some("dest-a"));

        let timeline = ledger.timeline(&outcome.notification_id, 50).await.unwrap();
        let kinds: Vec<&str> = timeline.iter().map(|e| e.event_type.as_str()).collect();
        assert!(kinds.contains(&"manual_replay"), "{kinds:?}");
        assert!(kinds.contains(&"queue_replay"), "{kinds:?}");

        // A second replay now conflicts (no longer a dead letter).
        let again = ledger
            .manual_replay_audited(
                &outcome.deliveries[0].id,
                "operator-app",
                "Manual replay confirmed by operator",
                None,
            )
            .await;
        assert!(again.is_err());
    }
}
