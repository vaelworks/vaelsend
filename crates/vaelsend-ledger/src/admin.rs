//! Operator/admin operations: crash recovery, unknown-outcome
//! reconciliation, dead-letter replay, the public audit writer, and
//! retention (payload pruning, verified archive export/prune, counter
//! pruning).
//!
//! Every operation here is audited. Manual transitions require an
//! explicit actor (and, where judgment is involved, a reason); ambiguous
//! `unknown` deliveries can never be replayed — they must first be
//! reconciled with evidence via [`crate::Ledger::reconcile_unknown`].

use std::collections::BTreeSet;

use neotales_dbapi::{QueryOptions, Transaction};
use serde_json::Value as JsonValue;

use crate::LedgerResult;
use crate::error::LedgerError;
use crate::ledger::{
    ATTEMPT_SELECT, AuditDraft, DELIVERY_SELECT, load_attempts_for_notification,
    load_audits_for_notification, load_deliveries, load_delivery, load_notification,
    recompute_notification, req_i64, tx_all, tx_exec, tx_first, validate_limit, validate_record_id,
    write_audit,
};
use crate::model::{
    ArchiveBatch, DeliveryStatus, NotificationMode, NotificationStatus, PayloadPruneReport,
    PruneReport, ReconciliationEvidence, RecoveredLease, UnknownResolution, validate_actor,
    validate_reason,
};

fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}

const FORBIDDEN_METADATA_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "payload",
    "ciphertext",
    "plaintext",
    "nonce",
    "authorization",
    "credential",
    "cookie",
    "api_key",
    "apikey",
    "private_key",
    "header",
    "body",
    "url",
];

fn validate_audit_metadata(value: &JsonValue) -> LedgerResult<()> {
    fn walk(value: &JsonValue, depth: usize, budget: &mut usize) -> LedgerResult<()> {
        *budget = budget.saturating_sub(1);
        if *budget == 0 || depth > 4 {
            return Err(validation(
                "invalid_audit_metadata",
                "audit metadata is too large or too deeply nested",
            ));
        }
        match value {
            JsonValue::Object(map) => {
                for (key, nested) in map {
                    let lowered = key.to_ascii_lowercase();
                    if FORBIDDEN_METADATA_KEYS
                        .iter()
                        .any(|needle| lowered.contains(needle))
                    {
                        return Err(validation(
                            "invalid_audit_metadata",
                            "audit metadata keys must not carry secrets, URLs, headers, or payloads",
                        ));
                    }
                    if key.len() > 64 || key.chars().any(char::is_control) {
                        return Err(validation(
                            "invalid_audit_metadata",
                            "audit metadata keys are invalid",
                        ));
                    }
                    walk(nested, depth + 1, budget)?;
                }
            }
            JsonValue::Array(items) => {
                for item in items {
                    walk(item, depth + 1, budget)?;
                }
            }
            JsonValue::String(text) => {
                if text.len() > 512 || text.chars().any(char::is_control) {
                    return Err(validation(
                        "invalid_audit_metadata",
                        "audit metadata values are invalid",
                    ));
                }
            }
            JsonValue::Null | JsonValue::Bool(_) | JsonValue::Number(_) => {}
        }
        Ok(())
    }
    if !value.is_object() {
        return Err(validation(
            "invalid_audit_metadata",
            "audit metadata must be a JSON object",
        ));
    }
    if serde_json::to_string(value).map_or(usize::MAX, |s| s.len())
        > crate::model::MAX_AUDIT_METADATA_BYTES
    {
        return Err(validation(
            "invalid_audit_metadata",
            "audit metadata exceeds the size limit",
        ));
    }
    walk(value, 0, &mut 64)
}

fn validate_event_type(value: &str) -> LedgerResult<()> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_event_type",
            "event type must be 1-64 lowercase letters, digits, or '_'",
        ))
    }
}

impl crate::Ledger {
    /// Recovers expired leases after a crash: leased attempts whose
    /// lease has expired become `unknown` attempts/deliveries (the send
    /// may or may not have happened), with audit events. Expiry recovery
    /// does **not** count toward circuit breakers — a crashed worker is
    /// not evidence about the destination. Returns recovered leases.
    ///
    /// Call this at worker/server startup and periodically thereafter.
    pub async fn recover_expired_leases(&self, limit: usize) -> LedgerResult<Vec<RecoveredLease>> {
        let limit = validate_limit(limit)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = self.recover_inner(&mut *tx, limit).await;
        match result {
            Ok(recovered) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(recovered)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn recover_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        limit: usize,
    ) -> LedgerResult<Vec<RecoveredLease>> {
        let now_ms = self.now_ms();
        let rows = tx_all(
            tx,
            &format!("{DELIVERY_SELECT} WHERE status = 'leased' AND lease_expires_at_ms IS NOT NULL AND lease_expires_at_ms <= ? ORDER BY lease_expires_at_ms ASC, id ASC"),
            QueryOptions::new().bind_i64(now_ms),
            limit,
        )
        .await?;
        let mut recovered = Vec::with_capacity(rows.len());
        let mut notifications = BTreeSet::new();
        for row in &rows {
            let delivery = crate::ledger::delivery_from_row(row)?;
            let attempt_row = tx_first(
                tx,
                &format!("{ATTEMPT_SELECT} WHERE delivery_id = ? AND state = 'leased' ORDER BY attempt_number DESC"),
                QueryOptions::new().bind_text(delivery.id.clone()),
            )
            .await?;
            let attempt_id = match &attempt_row {
                Some(attempt_row) => {
                    let attempt = crate::ledger::attempt_from_row(attempt_row)?;
                    tx_exec(
                        tx,
                        "UPDATE vs_attempts SET state = 'unknown', finished_at_ms = ?, error_code = 'lease_expired' WHERE id = ? AND state = 'leased'",
                        QueryOptions::new()
                            .bind_i64(now_ms)
                            .bind_text(attempt.id.clone()),
                    )
                    .await?;
                    attempt.id
                }
                None => String::new(),
            };
            tx_exec(
                tx,
                "UPDATE vs_deliveries SET status = 'unknown', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_error_code = 'lease_expired', updated_at_ms = ? WHERE id = ? AND status = 'leased'",
                QueryOptions::new()
                    .bind_i64(now_ms)
                    .bind_text(delivery.id.clone()),
            )
            .await?;
            let mut draft = AuditDraft::new("lease_recovered_unknown", "system")
                .notification(delivery.notification_id.clone())
                .delivery(delivery.id.clone())
                .destination(delivery.destination.clone())
                .detail("lease_expired");
            if !attempt_id.is_empty() {
                draft = draft.attempt(attempt_id.clone());
            }
            write_audit(tx, draft, now_ms).await?;
            notifications.insert(delivery.notification_id.clone());
            recovered.push(RecoveredLease {
                notification_id: delivery.notification_id,
                delivery_id: delivery.id,
                attempt_id,
            });
        }
        for notification_id in &notifications {
            recompute_notification(tx, notification_id, now_ms).await?;
        }
        Ok(recovered)
    }

    /// Reconciles an ambiguous (`unknown`) delivery with operator
    /// evidence. `ConfirmedAccepted` marks it accepted;
    /// `ConfirmedNotDelivered` returns it to `pending` for one safe,
    /// explicitly reconciled attempt. The attempt row keeps its
    /// ambiguous history; the decision is recorded in audit metadata
    /// with the actor, reason, and evidence reference.
    ///
    /// There is no evidence-free path: `evidence` must attest that the
    /// original worker is quiescent (positively prevented from sending)
    /// — lease expiry alone is not quiescence, because a paused worker
    /// can resume after expiry and its in-flight or later request
    /// cannot be fenced by the database. Reconciliation without that
    /// attestation is refused with `worker_not_quiesced`.
    pub async fn reconcile_unknown(
        &self,
        delivery_id: &str,
        resolution: UnknownResolution,
        actor: &str,
        reason: &str,
        evidence: &ReconciliationEvidence,
    ) -> LedgerResult<crate::model::DeliveryRecord> {
        validate_record_id(delivery_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        evidence.validate()?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = self
            .reconcile_inner(&mut *tx, delivery_id, resolution, actor, reason, evidence)
            .await;
        match result {
            Ok(delivery) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(delivery)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn reconcile_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        delivery_id: &str,
        resolution: UnknownResolution,
        actor: &str,
        reason: &str,
        evidence: &ReconciliationEvidence,
    ) -> LedgerResult<crate::model::DeliveryRecord> {
        let now_ms = self.now_ms();
        let delivery = load_delivery(tx, delivery_id).await?;
        if delivery.status != DeliveryStatus::Unknown {
            return Err(LedgerError::invalid_transition(
                "not_unknown",
                "only unknown deliveries can be reconciled",
            ));
        }
        let (new_status, error_code) = match resolution {
            UnknownResolution::ConfirmedAccepted => {
                (DeliveryStatus::Accepted, "reconciled_accepted")
            }
            UnknownResolution::ConfirmedNotDelivered => {
                (DeliveryStatus::Pending, "reconciled_not_delivered")
            }
        };
        tx_exec(
            tx,
            "UPDATE vs_deliveries SET status = ?, lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ? AND status = 'unknown'",
            QueryOptions::new()
                .bind_text(new_status.as_str())
                .bind_i64(now_ms)
                .bind_text(error_code)
                .bind_i64(now_ms)
                .bind_text(delivery.id.clone()),
        )
        .await?;
        write_audit(
            tx,
            AuditDraft::new("unknown_reconciled", actor.to_owned())
                .notification(delivery.notification_id.clone())
                .delivery(delivery.id.clone())
                .destination(delivery.destination.clone())
                .detail(resolution.as_str())
                .metadata(serde_json::json!({
                    "reason": reason,
                    "worker_quiesced": true,
                    "evidence_ref": evidence.evidence_ref,
                    "provider_receipt_id": evidence.provider_receipt_id,
                })),
            now_ms,
        )
        .await?;
        recompute_notification(tx, &delivery.notification_id, now_ms).await?;
        load_delivery(tx, delivery_id).await
    }

    /// Manually replays a dead-letter delivery under an explicit
    /// operator actor and reason (both audited).
    ///
    /// Only async dead letters with a retained, unexpired encrypted
    /// payload can replay: the attempt budget resets for a new cycle
    /// while the lifetime attempt numbering continues. Sync
    /// (metadata-only) deliveries have no stored content to replay —
    /// submit a fresh notification instead. `unknown` deliveries are
    /// ambiguous and must be reconciled, never replayed.
    pub async fn manual_replay(
        &self,
        delivery_id: &str,
        actor: &str,
        reason: &str,
    ) -> LedgerResult<crate::model::DeliveryRecord> {
        validate_record_id(delivery_id)?;
        validate_actor(actor)?;
        validate_reason(reason)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = self
            .replay_inner(&mut *tx, delivery_id, actor, reason)
            .await;
        match result {
            Ok(delivery) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(delivery)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn replay_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        delivery_id: &str,
        actor: &str,
        reason: &str,
    ) -> LedgerResult<crate::model::DeliveryRecord> {
        let now_ms = self.now_ms();
        let delivery = load_delivery(tx, delivery_id).await?;
        let notification = load_notification(tx, &delivery.notification_id).await?;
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
        if !notification.has_payload || notification.expires_at_ms.is_some_and(|at| at <= now_ms) {
            return Err(LedgerError::PayloadExpired);
        }
        tx_exec(
            tx,
            "UPDATE vs_deliveries SET status = 'pending', cycle_attempt_count = 0, manual_replays = manual_replays + 1, next_attempt_at_ms = ?, last_error_code = NULL, updated_at_ms = ? WHERE id = ? AND status = 'dead_letter'",
            QueryOptions::new()
                .bind_i64(now_ms)
                .bind_i64(now_ms)
                .bind_text(delivery.id.clone()),
        )
        .await?;
        write_audit(
            tx,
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
        recompute_notification(tx, &delivery.notification_id, now_ms).await?;
        load_delivery(tx, delivery_id).await
    }

    /// Appends a caller/operator audit event and returns its sequence.
    ///
    /// Metadata must be a bounded JSON object whose keys/values cannot
    /// carry secrets, URLs, headers, tokens, or payload material (such
    /// keys are rejected). Internal lifecycle events written by the
    /// ledger itself bypass this guardrail only with fixed safe keys.
    pub async fn append_audit_event(
        &self,
        actor: &str,
        event_type: &str,
        notification_id: Option<&str>,
        metadata: JsonValue,
    ) -> LedgerResult<i64> {
        validate_actor(actor)?;
        validate_event_type(event_type)?;
        if let Some(id) = notification_id {
            validate_record_id(id)?;
        }
        validate_audit_metadata(&metadata)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result: LedgerResult<i64> = async {
            if let Some(id) = notification_id {
                let _ = load_notification(&mut *tx, id).await?;
            }
            let mut draft =
                AuditDraft::new(event_type.to_owned(), actor.to_owned()).metadata(metadata);
            if let Some(id) = notification_id {
                draft = draft.notification(id.to_owned());
            }
            write_audit(&mut *tx, draft, self.now_ms()).await?;
            let row = tx_first(
                &mut *tx,
                "SELECT last_insert_rowid() AS seq",
                QueryOptions::new(),
            )
            .await?
            .ok_or(LedgerError::Database { kind: None })?;
            req_i64(&row, "seq")
        }
        .await;
        match result {
            Ok(seq) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(seq)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    /// Exports a metadata-only archive batch of terminal notifications
    /// completed at or before `eligible_before_ms`, further capped by
    /// the metadata retention floor (`now - metadata_retention_ms`):
    /// the caller's cutoff can only narrow eligibility, never widen it
    /// past the retention window that protects idempotency replay.
    ///
    /// Eligibility (rechecked at prune time): all deliveries terminal,
    /// notification status one of `completed/partial/failed/dead_letter`
    /// (never `unknown`), and `completed_at_ms` at or before both the
    /// batch cutoff and the retention floor.
    /// The batch contains no payload plaintext or ciphertext and carries
    /// a SHA-256 digest thieves/tampering cannot silently alter.
    pub async fn export_archive(
        &self,
        eligible_before_ms: i64,
        limit: usize,
    ) -> LedgerResult<ArchiveBatch> {
        let limit = validate_limit(limit)?;
        if eligible_before_ms <= 0 {
            return Err(validation(
                "invalid_cutoff",
                "archive cutoff must be positive",
            ));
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
        // The metadata retention floor is enforced independently of the
        // caller's cutoff: nothing completed within
        // `retention.metadata_retention_ms` of now is exportable (and the
        // prune re-checks the same floor), protecting the idempotency
        // replay window even if a caller passes a far-future cutoff.
        let retention_cutoff = self
            .now_ms()
            .saturating_sub(self.config.retention.metadata_retention_ms);
        let eligible_before_ms = eligible_before_ms.min(retention_cutoff);
        let result: LedgerResult<ArchiveBatch> = async {
            let rows = tx_all(
                &mut *tx,
                "SELECT id FROM vs_notifications WHERE completed_at_ms IS NOT NULL AND completed_at_ms <= ? AND status IN ('completed','partial','failed','dead_letter') AND NOT EXISTS (SELECT 1 FROM vs_deliveries d WHERE d.notification_id = vs_notifications.id AND d.status IN ('pending','leased')) ORDER BY completed_at_ms ASC, id ASC",
                QueryOptions::new().bind_i64(eligible_before_ms),
                limit,
            )
            .await?;
            let mut batch = ArchiveBatch {
                eligible_before_ms,
                exported_at_ms: self.now_ms(),
                digest: String::new(),
                notifications: Vec::new(),
                deliveries: Vec::new(),
                attempts: Vec::new(),
                audits: Vec::new(),
            };
            for row in &rows {
                let id = crate::ledger::req_text(row, "id")?;
                let notification = load_notification(&mut *tx, &id).await?;
                let deliveries = load_deliveries(&mut *tx, &id).await?;
                let attempts = load_attempts_for_notification(&mut *tx, &id).await?;
                let audits = load_audits_for_notification(&mut *tx, &id, 1_000).await?;
                batch.notifications.push(notification);
                batch.deliveries.extend(deliveries);
                batch.attempts.extend(attempts);
                batch.audits.extend(audits);
            }
            batch.digest = batch.compute_digest();
            Ok(batch)
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Deletes an exported archive's rows after re-verifying the digest,
    /// re-checking every notification's eligibility (including the
    /// metadata retention floor, independently of the batch cutoff) in
    /// the prune transaction, and rebuilding + comparing the exact
    /// current notification/delivery/attempt/audit records against the
    /// exported ones. Any mismatch (stale archive — e.g. a replay
    /// completed again after export) or newly ineligible row aborts the
    /// whole prune (no partial deletion). Writes one `retention_pruned`
    /// audit event (not itself counted in the report).
    pub async fn prune_archived(
        &self,
        batch: &ArchiveBatch,
        expected_digest: &str,
        actor: &str,
    ) -> LedgerResult<PruneReport> {
        validate_actor(actor)?;
        if batch.notifications.is_empty() {
            return Err(validation("empty_archive", "archive batch is empty"));
        }
        if !batch.verify_digest()
            || !crate::crypto::fingerprints_equal(expected_digest, &batch.digest)
            || !crate::crypto::fingerprints_equal(expected_digest, &batch.compute_digest())
        {
            return Err(LedgerError::ArchiveDigestMismatch);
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
        let result = self.prune_inner(&mut *tx, batch, actor).await;
        match result {
            Ok(report) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(report)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    /// Eligibility + exact-record verification for one archived
    /// notification, inside the prune transaction (see
    /// [`Self::prune_archived`]).
    async fn verify_archived_notification_tx(
        tx: &mut (dyn Transaction<'_> + '_),
        batch: &ArchiveBatch,
        archived: &crate::model::NotificationRecord,
        notification: &crate::model::NotificationRecord,
        now_ms: i64,
        retention_ms: i64,
    ) -> LedgerResult<()> {
        let eligible_status = matches!(
            notification.status,
            NotificationStatus::Completed
                | NotificationStatus::Partial
                | NotificationStatus::Failed
                | NotificationStatus::DeadLetter
        );
        // Retention floor enforced independently of the batch cutoff:
        // even a hand-built batch with a future cutoff cannot prune
        // inside the metadata retention window.
        let retention_cutoff = now_ms.saturating_sub(retention_ms);
        let eligible_time = notification
            .completed_at_ms
            .is_some_and(|at| at <= batch.eligible_before_ms && at <= retention_cutoff);
        let deliveries = load_deliveries(tx, &notification.id).await?;
        let eligible_deliveries = deliveries.iter().all(|d| d.status.is_terminal());
        if !(eligible_status && eligible_time && eligible_deliveries) {
            return Err(LedgerError::invalid_transition(
                "archive_ineligible",
                "notification is no longer eligible for pruning",
            ));
        }
        // Exact rebuild-and-compare: the current notification,
        // deliveries, attempts, and audits must equal the exported
        // records byte-for-value. Anything that happened after export
        // — a replay that completed again, a later attempt, a new
        // audit event, a payload prune — makes the archive stale and
        // refuses the whole prune, even if the notification is
        // terminal again.
        let archived_deliveries: Vec<crate::model::DeliveryRecord> = batch
            .deliveries
            .iter()
            .filter(|d| d.notification_id == archived.id)
            .cloned()
            .collect();
        let archived_attempts: Vec<crate::model::AttemptRecord> = batch
            .attempts
            .iter()
            .filter(|a| a.notification_id == archived.id)
            .cloned()
            .collect();
        let archived_audits: Vec<crate::model::AuditRecord> = batch
            .audits
            .iter()
            .filter(|a| a.notification_id.as_deref() == Some(archived.id.as_str()))
            .cloned()
            .collect();
        let current_attempts = load_attempts_for_notification(tx, &notification.id).await?;
        let audit_count_row = tx_first(
            tx,
            "SELECT COUNT(*) AS audit_count FROM vs_audit_events WHERE notification_id = ?",
            QueryOptions::new().bind_text(notification.id.clone()),
        )
        .await?
        .ok_or(LedgerError::Database { kind: None })?;
        let audit_count = req_i64(&audit_count_row, "audit_count")?;
        // Only load the audit slice when the count still matches:
        // loading with an exact row limit would overflow-error when
        // the log grew, masking the stale verdict as a DB error.
        let current_audits =
            if audit_count == i64::try_from(archived_audits.len()).unwrap_or(i64::MIN) {
                load_audits_for_notification(tx, &notification.id, archived_audits.len()).await?
            } else {
                Vec::new()
            };
        let audits_match = audit_count == i64::try_from(archived_audits.len()).unwrap_or(i64::MAX)
            && current_audits == archived_audits;
        if *notification != *archived
            || deliveries != archived_deliveries
            || current_attempts != archived_attempts
            || !audits_match
        {
            return Err(LedgerError::invalid_transition(
                "archive_stale",
                "archived records no longer match current records",
            ));
        }
        Ok(())
    }

    async fn prune_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        batch: &ArchiveBatch,
        actor: &str,
    ) -> LedgerResult<PruneReport> {
        let now_ms = self.now_ms();
        let mut report = PruneReport::default();
        for archived in &batch.notifications {
            let notification = load_notification(tx, &archived.id).await.map_err(|_| {
                LedgerError::invalid_transition(
                    "archive_stale",
                    "archived notification is no longer present",
                )
            })?;
            Self::verify_archived_notification_tx(
                tx,
                batch,
                archived,
                &notification,
                now_ms,
                self.config.retention.metadata_retention_ms,
            )
            .await?;
            report.attempts += usize::try_from(
                tx_exec(
                    tx,
                    "DELETE FROM vs_attempts WHERE notification_id = ?",
                    QueryOptions::new().bind_text(notification.id.clone()),
                )
                .await?,
            )
            .unwrap_or(usize::MAX);
            report.deliveries += usize::try_from(
                tx_exec(
                    tx,
                    "DELETE FROM vs_deliveries WHERE notification_id = ?",
                    QueryOptions::new().bind_text(notification.id.clone()),
                )
                .await?,
            )
            .unwrap_or(usize::MAX);
            report.audits += usize::try_from(
                tx_exec(
                    tx,
                    "DELETE FROM vs_audit_events WHERE notification_id = ?",
                    QueryOptions::new().bind_text(notification.id.clone()),
                )
                .await?,
            )
            .unwrap_or(usize::MAX);
            report.notifications += usize::try_from(
                tx_exec(
                    tx,
                    "DELETE FROM vs_notifications WHERE id = ?",
                    QueryOptions::new().bind_text(notification.id.clone()),
                )
                .await?,
            )
            .unwrap_or(usize::MAX);
        }
        write_audit(
            tx,
            AuditDraft::new("retention_pruned", actor.to_owned()).metadata(serde_json::json!({
                "notifications": report.notifications,
                "deliveries": report.deliveries,
                "attempts": report.attempts,
                "audits": report.audits,
                "digest": batch.digest,
            })),
            now_ms,
        )
        .await?;
        Ok(report)
    }

    /// Prunes encrypted payloads, bounded per call:
    ///
    /// - expired unfinished async jobs: pending deliveries dead-letter
    ///   with `payload_expired`, then the ciphertext is cleared (leased
    ///   deliveries are skipped — recover their leases first);
    /// - terminal notifications past `payload_retention_ms`: ciphertext
    ///   is cleared while metadata is retained.
    ///
    /// Metadata rows themselves are only removed via
    /// [`Self::export_archive`] + [`Self::prune_archived`].
    pub async fn prune_expired_payloads(&self, limit: usize) -> LedgerResult<PayloadPruneReport> {
        let limit = validate_limit(limit)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = self.prune_payloads_inner(&mut *tx, limit).await;
        match result {
            Ok(report) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(report)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn prune_payloads_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        limit: usize,
    ) -> LedgerResult<PayloadPruneReport> {
        let now_ms = self.now_ms();
        let mut report = PayloadPruneReport::default();

        // (a) Expired, unfinished async jobs.
        let expired_rows = tx_all(
            tx,
            "SELECT id FROM vs_notifications WHERE mode = 'async' AND payload_ciphertext IS NOT NULL AND expires_at_ms IS NOT NULL AND expires_at_ms <= ? AND status IN ('scheduled','admitted','dispatching') ORDER BY expires_at_ms ASC, id ASC",
            QueryOptions::new().bind_i64(now_ms),
            limit,
        )
        .await?;
        for row in &expired_rows {
            let id = crate::ledger::req_text(row, "id")?;
            let deliveries = load_deliveries(tx, &id).await?;
            if deliveries
                .iter()
                .any(|d| d.status == DeliveryStatus::Leased)
            {
                continue;
            }
            for delivery in deliveries
                .iter()
                .filter(|d| d.status == DeliveryStatus::Pending)
            {
                tx_exec(
                    tx,
                    "UPDATE vs_deliveries SET status = 'dead_letter', next_attempt_at_ms = NULL, last_error_code = 'payload_expired', updated_at_ms = ? WHERE id = ?",
                    QueryOptions::new()
                        .bind_i64(now_ms)
                        .bind_text(delivery.id.clone()),
                )
                .await?;
                write_audit(
                    tx,
                    AuditDraft::new("dead_lettered", "system")
                        .notification(id.clone())
                        .delivery(delivery.id.clone())
                        .destination(delivery.destination.clone())
                        .detail("payload_expired"),
                    now_ms,
                )
                .await?;
                report.deliveries_dead_lettered += 1;
            }
            tx_exec(
                tx,
                "UPDATE vs_notifications SET payload_ciphertext = NULL, payload_nonce = NULL, payload_key_id = NULL, updated_at_ms = ? WHERE id = ?",
                QueryOptions::new()
                    .bind_i64(now_ms)
                    .bind_text(id.clone()),
            )
            .await?;
            write_audit(
                tx,
                AuditDraft::new("payload_pruned", "system")
                    .notification(id.clone())
                    .detail("payload_expired"),
                now_ms,
            )
            .await?;
            report.payloads_pruned += 1;
            recompute_notification(tx, &id, now_ms).await?;
        }

        // (b) Terminal notifications past payload retention.
        let cutoff = now_ms.saturating_sub(self.config.retention.payload_retention_ms);
        let terminal_rows = tx_all(
            tx,
            "SELECT id FROM vs_notifications WHERE mode = 'async' AND payload_ciphertext IS NOT NULL AND completed_at_ms IS NOT NULL AND completed_at_ms <= ? ORDER BY completed_at_ms ASC, id ASC",
            QueryOptions::new().bind_i64(cutoff),
            limit,
        )
        .await?;
        for row in &terminal_rows {
            let id = crate::ledger::req_text(row, "id")?;
            // Skip rows already handled in (a) this call (payload now NULL
            // is rechecked by the UPDATE's IS NOT NULL guard via rowcount).
            let affected = tx_exec(
                tx,
                "UPDATE vs_notifications SET payload_ciphertext = NULL, payload_nonce = NULL, payload_key_id = NULL, updated_at_ms = ? WHERE id = ? AND payload_ciphertext IS NOT NULL",
                QueryOptions::new()
                    .bind_i64(now_ms)
                    .bind_text(id.clone()),
            )
            .await?;
            if affected == 1 {
                write_audit(
                    tx,
                    AuditDraft::new("payload_pruned", "system")
                        .notification(id.clone())
                        .detail("payload_retention_expired"),
                    now_ms,
                )
                .await?;
                report.payloads_pruned += 1;
            }
        }
        Ok(report)
    }

    /// Deletes old rate-counter windows in bounded batches. The caller
    /// chooses the cutoff (for example `now - max_window`); counters for
    /// the current window are never targeted by a sane cutoff.
    pub async fn prune_rate_counters(
        &self,
        older_than_window_start_ms: i64,
        limit: usize,
    ) -> LedgerResult<usize> {
        let limit = validate_limit(limit)?;
        if older_than_window_start_ms <= 0 {
            return Err(validation(
                "invalid_cutoff",
                "rate counter cutoff must be positive",
            ));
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
        let result: LedgerResult<usize> = async {
            let rows = tx_all(
                &mut *tx,
                "SELECT scope_type, scope_id, window_start_ms, window_ms FROM vs_rate_counters WHERE window_start_ms < ? ORDER BY window_start_ms ASC LIMIT ?",
                QueryOptions::new()
                    .bind_i64(older_than_window_start_ms)
                    .bind_i64(i64::try_from(limit).unwrap_or(i64::MAX)),
                limit,
            )
            .await?;
            let mut pruned = 0usize;
            for row in &rows {
                let scope_type = crate::ledger::req_text(row, "scope_type")?;
                let scope_id = crate::ledger::req_text(row, "scope_id")?;
                let window_start = req_i64(row, "window_start_ms")?;
                let window_ms = req_i64(row, "window_ms")?;
                let affected = tx_exec(
                    &mut *tx,
                    "DELETE FROM vs_rate_counters WHERE scope_type = ? AND scope_id = ? AND window_start_ms = ? AND window_ms = ?",
                    QueryOptions::new()
                        .bind_text(scope_type)
                        .bind_text(scope_id)
                        .bind_i64(window_start)
                        .bind_i64(window_ms),
                )
                .await?;
                pruned += usize::try_from(affected).unwrap_or(usize::MAX);
            }
            if pruned > 0 {
                write_audit(
                    &mut *tx,
                    AuditDraft::new("retention_pruned", "system").metadata(
                        serde_json::json!({"rate_counters": pruned}),
                    ),
                    self.now_ms(),
                )
                .await?;
            }
            Ok(pruned)
        }
        .await;
        match result {
            Ok(count) => {
                crate::ledger::commit_tx(tx).await?;
                Ok(count)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }
}
