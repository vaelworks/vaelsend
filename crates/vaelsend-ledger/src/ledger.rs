//! The durable ledger: transactional admission, leased attempts, and
//! reads. Retention/replay/recovery operations live in [`crate::admin`].
//!
//! Concurrency model: every mutation runs in a single `BEGIN IMMEDIATE`
//! transaction on one pooled SQLite session. Admission checks
//! idempotency, circuits, and rate budgets and inserts the notification,
//! deliveries, counters, and audit event atomically — a batch either
//! lands whole or not at all. Network I/O never happens inside a
//! transaction: workers lease a delivery, release the transaction, send,
//! then record the outcome against the fencing lease id.
//!
//! Authentication is the caller's job: the server authenticates the app
//! and passes its validated `app_id`/`actor` here. This crate records
//! that identity in audit events but does not authenticate it.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use neotales_dbapi::{DbType, QueryOptions, Row, RowLimit, SqlitePool, Transaction};
use neotales_dbapi_sqlite::{SqliteConfig, SqliteDurability, SqlitePoolProvider};
use serde_json::{Value as JsonValue, json};

use crate::LedgerResult;
use crate::config::{LedgerConfig, RateBudget, RetryPolicy};
use crate::crypto::{EncryptedPayload, PayloadKey, encrypt_payload, fingerprints_equal};
use crate::error::LedgerError;
use crate::model::{
    AdmissionOutcome, AdmissionRequest, AsyncAdmission, AttemptLease, AttemptOutcome,
    AttemptRecord, AttemptState, AuditRecord, CircuitRecord, CircuitState, DeliveryRecord,
    DeliveryStatus, DueDelivery, ListNotificationsQuery, MAX_RETRY_AFTER_HOLD_MS, NotificationMode,
    NotificationRecord, NotificationStatus, PlannedDelivery, RecordedOutcome, TimelineEntry,
    validate_actor, validate_app_id, validate_idempotency_key, validate_key_id,
};

static ID_COUNTER: AtomicU64 = AtomicU64::new(0);

pub(crate) fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}
pub(crate) fn corrupt() -> LedgerError {
    LedgerError::Database {
        kind: Some(neotales_dbapi::ErrorKind::Decode),
    }
}
pub(crate) fn limit(rows: usize) -> LedgerResult<RowLimit> {
    RowLimit::new(rows.max(1), 4 * 1024 * 1024).map_err(LedgerError::from_db)
}
pub(crate) fn new_id(config: &LedgerConfig, prefix: &str) -> String {
    let counter = ID_COUNTER.fetch_add(1, Ordering::SeqCst);
    format!(
        "{prefix}_{:x}_{:016x}_{:016x}",
        config.now_ms(),
        config.random_u64(),
        counter
    )
}
pub(crate) fn validate_record_id(id: &str) -> LedgerResult<()> {
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(validation("invalid_id", "record id is invalid"));
    }
    Ok(())
}
pub(crate) fn validate_limit(limit: usize) -> LedgerResult<usize> {
    if limit == 0 || limit > crate::model::MAX_LIST_LIMIT {
        return Err(validation(
            "invalid_limit",
            "limit must be between 1 and 1000",
        ));
    }
    Ok(limit)
}

pub(crate) fn bind_opt_text(options: QueryOptions, value: Option<&str>) -> QueryOptions {
    match value {
        Some(text) => options.bind_text(text.to_owned()),
        None => options.bind_null(DbType::Text),
    }
}
pub(crate) fn bind_opt_i64(options: QueryOptions, value: Option<i64>) -> QueryOptions {
    match value {
        Some(number) => options.bind_i64(number),
        None => options.bind_null(DbType::I64),
    }
}
pub(crate) fn bind_opt_bytes(options: QueryOptions, value: Option<&[u8]>) -> QueryOptions {
    match value {
        Some(bytes) => options.bind_bytes(bytes.to_vec()),
        None => options.bind_null(DbType::Bytes),
    }
}

pub(crate) async fn tx_exec(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
) -> LedgerResult<u64> {
    tx.execute_async(sql, options)
        .await
        .map_err(LedgerError::from_db)
}
pub(crate) async fn tx_all(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
    rows: usize,
) -> LedgerResult<Vec<Row>> {
    tx.fetch_all_async(sql, options.limit(limit(rows)?))
        .await
        .map_err(LedgerError::from_db)
}
pub(crate) async fn tx_first(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
) -> LedgerResult<Option<Row>> {
    Ok(tx_all(tx, sql, options, 1).await?.into_iter().next())
}
pub(crate) async fn commit_tx(tx: Box<dyn Transaction<'_> + '_>) -> LedgerResult<()> {
    tx.commit_async().await.map_err(LedgerError::from_db)
}

pub(crate) fn req_text(row: &Row, name: &str) -> LedgerResult<String> {
    row.read::<String>(name).map_err(|_| corrupt())
}
pub(crate) fn opt_text(row: &Row, name: &str) -> LedgerResult<Option<String>> {
    row.read::<Option<String>>(name).map_err(|_| corrupt())
}
pub(crate) fn req_i64(row: &Row, name: &str) -> LedgerResult<i64> {
    row.read::<i64>(name).map_err(|_| corrupt())
}
pub(crate) fn opt_i64(row: &Row, name: &str) -> LedgerResult<Option<i64>> {
    row.read::<Option<i64>>(name).map_err(|_| corrupt())
}
pub(crate) fn opt_bytes(row: &Row, name: &str) -> LedgerResult<Option<Vec<u8>>> {
    row.read::<Option<Vec<u8>>>(name).map_err(|_| corrupt())
}
pub(crate) fn to_usize(value: i64) -> usize {
    usize::try_from(value.max(0)).unwrap_or(usize::MAX)
}
pub(crate) fn to_u32(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}
pub(crate) fn to_u16(value: i64) -> u16 {
    u16::try_from(value.max(0)).unwrap_or(u16::MAX)
}

pub(crate) const NOTIF_SELECT: &str = "SELECT id, app_id, idempotency_key, request_fingerprint, mode, status, severity, destination_count, created_at_ms, updated_at_ms, completed_at_ms, scheduled_at_ms, expires_at_ms, payload_key_id, (payload_ciphertext IS NOT NULL) AS has_payload FROM vs_notifications";
pub(crate) const DELIVERY_SELECT: &str = "SELECT id, notification_id, ordinal, planned_destination, destination, driver_kind, selected_format, status, attempt_count, cycle_attempt_count, manual_replays, failover_destination, failover_kind, failover_format, failover_approved_by, source_delivery_id, lease_expires_at_ms, next_attempt_at_ms, last_attempt_at_ms, last_http_status, last_error_code, provider_id, created_at_ms, updated_at_ms FROM vs_deliveries";
pub(crate) const ATTEMPT_SELECT: &str = "SELECT id, notification_id, delivery_id, attempt_number, state, worker_id, lease_id, started_at_ms, lease_expires_at_ms, finished_at_ms, http_status, error_code, provider_id, retry_after_ms FROM vs_attempts";
pub(crate) const CIRCUIT_SELECT: &str = "SELECT destination, state, consecutive_failures, opened_at_ms, open_until_ms, probe_delivery_id, probe_expires_at_ms, updated_at_ms FROM vs_circuits";
pub(crate) const AUDIT_SELECT: &str = "SELECT seq, event_type, actor, notification_id, delivery_id, attempt_id, destination, created_at_ms, detail_code, metadata_json FROM vs_audit_events";

pub(crate) fn notification_from_row(row: &Row) -> LedgerResult<NotificationRecord> {
    Ok(NotificationRecord {
        id: req_text(row, "id")?,
        app_id: req_text(row, "app_id")?,
        idempotency_key: opt_text(row, "idempotency_key")?,
        request_fingerprint: req_text(row, "request_fingerprint")?,
        mode: NotificationMode::parse(&req_text(row, "mode")?).ok_or_else(corrupt)?,
        status: NotificationStatus::parse(&req_text(row, "status")?).ok_or_else(corrupt)?,
        severity: opt_text(row, "severity")?,
        destination_count: to_usize(req_i64(row, "destination_count")?),
        created_at_ms: req_i64(row, "created_at_ms")?,
        updated_at_ms: req_i64(row, "updated_at_ms")?,
        completed_at_ms: opt_i64(row, "completed_at_ms")?,
        scheduled_at_ms: opt_i64(row, "scheduled_at_ms")?,
        expires_at_ms: opt_i64(row, "expires_at_ms")?,
        payload_key_id: opt_text(row, "payload_key_id")?,
        has_payload: req_i64(row, "has_payload")? != 0,
    })
}

pub(crate) fn delivery_from_row(row: &Row) -> LedgerResult<DeliveryRecord> {
    Ok(DeliveryRecord {
        id: req_text(row, "id")?,
        notification_id: req_text(row, "notification_id")?,
        ordinal: to_usize(req_i64(row, "ordinal")?),
        planned_destination: req_text(row, "planned_destination")?,
        destination: req_text(row, "destination")?,
        driver_kind: req_text(row, "driver_kind")?,
        selected_format: req_text(row, "selected_format")?,
        status: DeliveryStatus::parse(&req_text(row, "status")?).ok_or_else(corrupt)?,
        attempt_count: to_u32(req_i64(row, "attempt_count")?),
        cycle_attempt_count: to_u32(req_i64(row, "cycle_attempt_count")?),
        manual_replays: to_u32(req_i64(row, "manual_replays")?),
        failover_destination: opt_text(row, "failover_destination")?,
        failover_kind: opt_text(row, "failover_kind")?,
        failover_format: opt_text(row, "failover_format")?,
        failover_approved_by: opt_text(row, "failover_approved_by")?,
        source_delivery_id: opt_text(row, "source_delivery_id")?,
        lease_expires_at_ms: opt_i64(row, "lease_expires_at_ms")?,
        next_attempt_at_ms: opt_i64(row, "next_attempt_at_ms")?,
        last_attempt_at_ms: opt_i64(row, "last_attempt_at_ms")?,
        last_http_status: opt_i64(row, "last_http_status")?.map(to_u16),
        last_error_code: opt_text(row, "last_error_code")?,
        provider_id: opt_text(row, "provider_id")?,
        created_at_ms: req_i64(row, "created_at_ms")?,
        updated_at_ms: req_i64(row, "updated_at_ms")?,
    })
}

pub(crate) fn attempt_from_row(row: &Row) -> LedgerResult<AttemptRecord> {
    Ok(AttemptRecord {
        id: req_text(row, "id")?,
        notification_id: req_text(row, "notification_id")?,
        delivery_id: req_text(row, "delivery_id")?,
        attempt_number: to_u32(req_i64(row, "attempt_number")?),
        state: AttemptState::parse(&req_text(row, "state")?).ok_or_else(corrupt)?,
        worker_id: req_text(row, "worker_id")?,
        started_at_ms: req_i64(row, "started_at_ms")?,
        lease_expires_at_ms: req_i64(row, "lease_expires_at_ms")?,
        finished_at_ms: opt_i64(row, "finished_at_ms")?,
        http_status: opt_i64(row, "http_status")?.map(to_u16),
        error_code: opt_text(row, "error_code")?,
        provider_id: opt_text(row, "provider_id")?,
        retry_after_ms: opt_i64(row, "retry_after_ms")?,
    })
}

pub(crate) fn circuit_from_row(row: &Row) -> LedgerResult<CircuitRecord> {
    Ok(CircuitRecord {
        destination: req_text(row, "destination")?,
        state: CircuitState::parse(&req_text(row, "state")?).ok_or_else(corrupt)?,
        consecutive_failures: to_u32(req_i64(row, "consecutive_failures")?),
        opened_at_ms: opt_i64(row, "opened_at_ms")?,
        open_until_ms: opt_i64(row, "open_until_ms")?,
        probe_delivery_id: opt_text(row, "probe_delivery_id")?,
        probe_expires_at_ms: opt_i64(row, "probe_expires_at_ms")?,
        updated_at_ms: req_i64(row, "updated_at_ms")?,
    })
}

pub(crate) fn audit_from_row(row: &Row) -> LedgerResult<AuditRecord> {
    let metadata_raw = req_text(row, "metadata_json")?;
    let metadata: JsonValue = serde_json::from_str(&metadata_raw).unwrap_or_else(|_| json!({}));
    Ok(AuditRecord {
        seq: req_i64(row, "seq")?,
        event_type: req_text(row, "event_type")?,
        actor: req_text(row, "actor")?,
        notification_id: opt_text(row, "notification_id")?,
        delivery_id: opt_text(row, "delivery_id")?,
        attempt_id: opt_text(row, "attempt_id")?,
        destination: opt_text(row, "destination")?,
        created_at_ms: req_i64(row, "created_at_ms")?,
        detail_code: opt_text(row, "detail_code")?,
        metadata,
    })
}

/// Internal audit draft (bypasses the public metadata key guardrails;
/// internal callers only pass fixed safe keys/values).
pub(crate) struct AuditDraft {
    pub event_type: String,
    pub actor: String,
    pub notification_id: Option<String>,
    pub delivery_id: Option<String>,
    pub attempt_id: Option<String>,
    pub destination: Option<String>,
    pub detail_code: Option<String>,
    pub metadata: JsonValue,
}

impl AuditDraft {
    pub fn new(event_type: impl Into<String>, actor: impl Into<String>) -> Self {
        Self {
            event_type: event_type.into(),
            actor: actor.into(),
            notification_id: None,
            delivery_id: None,
            attempt_id: None,
            destination: None,
            detail_code: None,
            metadata: json!({}),
        }
    }
    #[must_use]
    pub fn notification(mut self, id: impl Into<String>) -> Self {
        self.notification_id = Some(id.into());
        self
    }
    #[must_use]
    pub fn delivery(mut self, id: impl Into<String>) -> Self {
        self.delivery_id = Some(id.into());
        self
    }
    #[must_use]
    pub fn attempt(mut self, id: impl Into<String>) -> Self {
        self.attempt_id = Some(id.into());
        self
    }
    #[must_use]
    pub fn destination(mut self, id: impl Into<String>) -> Self {
        self.destination = Some(id.into());
        self
    }
    #[must_use]
    pub fn detail(mut self, code: impl Into<String>) -> Self {
        self.detail_code = Some(code.into());
        self
    }
    #[must_use]
    pub fn metadata(mut self, metadata: JsonValue) -> Self {
        self.metadata = metadata;
        self
    }
}

pub(crate) async fn write_audit(
    tx: &mut (dyn Transaction<'_> + '_),
    draft: AuditDraft,
    now_ms: i64,
) -> LedgerResult<()> {
    let metadata_json = draft.metadata.to_string();
    let mut options = QueryOptions::new()
        .bind_text(draft.event_type)
        .bind_text(draft.actor);
    options = bind_opt_text(options, draft.notification_id.as_deref());
    options = bind_opt_text(options, draft.delivery_id.as_deref());
    options = bind_opt_text(options, draft.attempt_id.as_deref());
    options = bind_opt_text(options, draft.destination.as_deref());
    options = options.bind_i64(now_ms);
    options = bind_opt_text(options, draft.detail_code.as_deref());
    options = options.bind_text(metadata_json);
    tx_exec(
        tx,
        "INSERT INTO vs_audit_events (event_type, actor, notification_id, delivery_id, attempt_id, destination, created_at_ms, detail_code, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        options,
    )
    .await?;
    Ok(())
}

pub(crate) async fn load_notification(
    tx: &mut (dyn Transaction<'_> + '_),
    id: &str,
) -> LedgerResult<NotificationRecord> {
    let row = tx_first(
        tx,
        &format!("{NOTIF_SELECT} WHERE id = ?"),
        QueryOptions::new().bind_text(id.to_owned()),
    )
    .await?
    .ok_or(LedgerError::NotFound {
        entity: "notification",
    })?;
    notification_from_row(&row)
}

pub(crate) async fn load_notification_by_key(
    tx: &mut (dyn Transaction<'_> + '_),
    app_id: &str,
    key: &str,
) -> LedgerResult<Option<NotificationRecord>> {
    let row = tx_first(
        tx,
        &format!("{NOTIF_SELECT} WHERE app_id = ? AND idempotency_key = ?"),
        QueryOptions::new()
            .bind_text(app_id.to_owned())
            .bind_text(key.to_owned()),
    )
    .await?;
    row.as_ref().map(notification_from_row).transpose()
}

pub(crate) async fn load_deliveries(
    tx: &mut (dyn Transaction<'_> + '_),
    notification_id: &str,
) -> LedgerResult<Vec<DeliveryRecord>> {
    let rows = tx_all(
        tx,
        &format!("{DELIVERY_SELECT} WHERE notification_id = ? ORDER BY ordinal ASC, created_at_ms ASC, id ASC"),
        QueryOptions::new().bind_text(notification_id.to_owned()),
        64,
    )
    .await?;
    rows.iter().map(delivery_from_row).collect()
}

pub(crate) async fn load_delivery(
    tx: &mut (dyn Transaction<'_> + '_),
    id: &str,
) -> LedgerResult<DeliveryRecord> {
    let row = tx_first(
        tx,
        &format!("{DELIVERY_SELECT} WHERE id = ?"),
        QueryOptions::new().bind_text(id.to_owned()),
    )
    .await?
    .ok_or(LedgerError::NotFound { entity: "delivery" })?;
    delivery_from_row(&row)
}

pub(crate) async fn load_attempt(
    tx: &mut (dyn Transaction<'_> + '_),
    id: &str,
) -> LedgerResult<AttemptRecord> {
    let row = tx_first(
        tx,
        &format!("{ATTEMPT_SELECT} WHERE id = ?"),
        QueryOptions::new().bind_text(id.to_owned()),
    )
    .await?
    .ok_or(LedgerError::NotFound { entity: "attempt" })?;
    attempt_from_row(&row)
}

pub(crate) async fn load_attempts_for_notification(
    tx: &mut (dyn Transaction<'_> + '_),
    notification_id: &str,
) -> LedgerResult<Vec<AttemptRecord>> {
    let rows = tx_all(
        tx,
        &format!("{ATTEMPT_SELECT} WHERE notification_id = ? ORDER BY started_at_ms ASC, delivery_id ASC, attempt_number ASC"),
        QueryOptions::new().bind_text(notification_id.to_owned()),
        512,
    )
    .await?;
    rows.iter().map(attempt_from_row).collect()
}

pub(crate) async fn load_audits_for_notification(
    tx: &mut (dyn Transaction<'_> + '_),
    notification_id: &str,
    rows_limit: usize,
) -> LedgerResult<Vec<AuditRecord>> {
    let rows = tx_all(
        tx,
        &format!("{AUDIT_SELECT} WHERE notification_id = ? ORDER BY seq ASC"),
        QueryOptions::new().bind_text(notification_id.to_owned()),
        rows_limit,
    )
    .await?;
    rows.iter().map(audit_from_row).collect()
}

pub(crate) async fn load_circuit_optional(
    tx: &mut (dyn Transaction<'_> + '_),
    destination: &str,
) -> LedgerResult<Option<CircuitRecord>> {
    let row = tx_first(
        tx,
        &format!("{CIRCUIT_SELECT} WHERE destination = ?"),
        QueryOptions::new().bind_text(destination.to_owned()),
    )
    .await?;
    row.as_ref().map(circuit_from_row).transpose()
}

pub(crate) async fn ensure_circuit(
    tx: &mut (dyn Transaction<'_> + '_),
    destination: &str,
    now_ms: i64,
) -> LedgerResult<CircuitRecord> {
    tx_exec(
        tx,
        "INSERT INTO vs_circuits (destination, state, consecutive_failures, updated_at_ms) VALUES (?, 'closed', 0, ?) ON CONFLICT(destination) DO NOTHING",
        QueryOptions::new()
            .bind_text(destination.to_owned())
            .bind_i64(now_ms),
    )
    .await?;
    load_circuit_optional(tx, destination)
        .await?
        .ok_or_else(corrupt)
}

fn derive_notification_status(
    mode: NotificationMode,
    scheduled_at_ms: Option<i64>,
    now_ms: i64,
    deliveries: &[(DeliveryStatus, u32)],
) -> (NotificationStatus, bool) {
    let all_terminal = deliveries.iter().all(|(status, _)| status.is_terminal());
    if all_terminal && !deliveries.is_empty() {
        // Superseded (failed-over) primaries do not count against the
        // outcome; their failover delivery carries it.
        let effective: Vec<DeliveryStatus> = deliveries
            .iter()
            .map(|(status, _)| *status)
            .filter(|status| *status != DeliveryStatus::FailedOver)
            .collect();
        let effective = if effective.is_empty() {
            deliveries
                .iter()
                .map(|(status, _)| *status)
                .collect::<Vec<_>>()
        } else {
            effective
        };
        let any = |needle: DeliveryStatus| effective.contains(&needle);
        let status = if effective.iter().all(|s| *s == DeliveryStatus::Accepted) {
            NotificationStatus::Completed
        } else if any(DeliveryStatus::Accepted) {
            NotificationStatus::Partial
        } else if any(DeliveryStatus::Unknown) {
            NotificationStatus::Unknown
        } else if any(DeliveryStatus::DeadLetter) {
            NotificationStatus::DeadLetter
        } else {
            NotificationStatus::Failed
        };
        return (status, true);
    }
    let dispatching = deliveries
        .iter()
        .any(|(s, cycle)| *s == DeliveryStatus::Leased || *cycle > 0);
    let status = if dispatching {
        NotificationStatus::Dispatching
    } else if mode == NotificationMode::Async && scheduled_at_ms.is_some_and(|at| at > now_ms) {
        NotificationStatus::Scheduled
    } else {
        NotificationStatus::Admitted
    };
    (status, false)
}

pub(crate) async fn recompute_notification(
    tx: &mut (dyn Transaction<'_> + '_),
    notification_id: &str,
    now_ms: i64,
) -> LedgerResult<NotificationStatus> {
    let notification = load_notification(tx, notification_id).await?;
    let deliveries = load_deliveries(tx, notification_id).await?;
    let summary: Vec<(DeliveryStatus, u32)> = deliveries
        .iter()
        .map(|d| (d.status, d.cycle_attempt_count))
        .collect();
    let (status, all_terminal) = derive_notification_status(
        notification.mode,
        notification.scheduled_at_ms,
        now_ms,
        &summary,
    );
    tx_exec(
        tx,
        "UPDATE vs_notifications SET status = ?, updated_at_ms = ?, completed_at_ms = CASE WHEN ? <> 0 THEN COALESCE(completed_at_ms, ?) ELSE NULL END WHERE id = ?",
        QueryOptions::new()
            .bind_text(status.as_str())
            .bind_i64(now_ms)
            .bind_i64(i64::from(all_terminal))
            .bind_i64(now_ms)
            .bind_text(notification_id.to_owned()),
    )
    .await?;
    Ok(status)
}

/// Returns `Some(retry_after_ms)` when the destination circuit is open and
/// unexpired. An expired open circuit transitions to half-open in this
/// transaction (audited) and no longer blocks.
pub(crate) async fn circuit_blocked_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    destination: &str,
    now_ms: i64,
    policy: &crate::config::CircuitPolicy,
    audit_notification_id: Option<&str>,
) -> LedgerResult<Option<i64>> {
    let circuit = ensure_circuit(tx, destination, now_ms).await?;
    if !policy.is_enabled() || circuit.state != CircuitState::Open {
        return Ok(None);
    }
    let open_until = circuit.open_until_ms.unwrap_or(now_ms);
    if open_until > now_ms {
        return Ok(Some((open_until - now_ms).max(1)));
    }
    tx_exec(
        tx,
        "UPDATE vs_circuits SET state = 'half_open', probe_delivery_id = NULL, probe_expires_at_ms = NULL, updated_at_ms = ? WHERE destination = ?",
        QueryOptions::new()
            .bind_i64(now_ms)
            .bind_text(destination.to_owned()),
    )
    .await?;
    let mut draft = AuditDraft::new("circuit_half_open", "system")
        .destination(destination.to_owned())
        .metadata(json!({"open_until_ms": open_until}));
    if let Some(id) = audit_notification_id {
        draft = draft.notification(id.to_owned());
    }
    write_audit(tx, draft, now_ms).await?;
    Ok(None)
}

pub(crate) async fn circuit_on_failure_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    destination: &str,
    now_ms: i64,
    policy: &crate::config::CircuitPolicy,
    notification_id: Option<&str>,
    delivery_id: Option<&str>,
) -> LedgerResult<()> {
    if !policy.is_enabled() {
        return Ok(());
    }
    let circuit = ensure_circuit(tx, destination, now_ms).await?;
    let failures = circuit.consecutive_failures.saturating_add(1);
    let draft_ctx = |draft: AuditDraft| {
        let mut draft = draft.destination(destination.to_owned());
        if let Some(id) = notification_id {
            draft = draft.notification(id.to_owned());
        }
        if let Some(id) = delivery_id {
            draft = draft.delivery(id.to_owned());
        }
        draft
    };
    let opens = circuit.state == CircuitState::HalfOpen || failures >= policy.failure_threshold;
    if opens {
        let open_until = now_ms.saturating_add(policy.open_duration_ms);
        tx_exec(
            tx,
            "UPDATE vs_circuits SET state = 'open', consecutive_failures = ?, opened_at_ms = ?, open_until_ms = ?, probe_delivery_id = NULL, probe_expires_at_ms = NULL, updated_at_ms = ? WHERE destination = ?",
            QueryOptions::new()
                .bind_i64(i64::from(failures))
                .bind_i64(now_ms)
                .bind_i64(open_until)
                .bind_i64(now_ms)
                .bind_text(destination.to_owned()),
        )
        .await?;
        write_audit(
            tx,
            draft_ctx(
                AuditDraft::new("circuit_opened", "system")
                    .detail("failure_threshold_reached")
                    .metadata(json!({
                        "consecutive_failures": failures,
                        "open_until_ms": open_until,
                    })),
            ),
            now_ms,
        )
        .await?;
    } else {
        tx_exec(
            tx,
            "UPDATE vs_circuits SET consecutive_failures = ?, updated_at_ms = ? WHERE destination = ?",
            QueryOptions::new()
                .bind_i64(i64::from(failures))
                .bind_i64(now_ms)
                .bind_text(destination.to_owned()),
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn circuit_on_success_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    destination: &str,
    now_ms: i64,
    notification_id: Option<&str>,
    delivery_id: Option<&str>,
) -> LedgerResult<()> {
    let circuit = ensure_circuit(tx, destination, now_ms).await?;
    if circuit.state == CircuitState::Closed && circuit.consecutive_failures == 0 {
        return Ok(());
    }
    tx_exec(
        tx,
        "UPDATE vs_circuits SET state = 'closed', consecutive_failures = 0, opened_at_ms = NULL, open_until_ms = NULL, probe_delivery_id = NULL, probe_expires_at_ms = NULL, updated_at_ms = ? WHERE destination = ?",
        QueryOptions::new()
            .bind_i64(now_ms)
            .bind_text(destination.to_owned()),
    )
    .await?;
    let mut draft = AuditDraft::new("circuit_closed", "system")
        .destination(destination.to_owned())
        .detail(if circuit.state == CircuitState::HalfOpen {
            "probe_accepted"
        } else {
            "accepted"
        });
    if let Some(id) = notification_id {
        draft = draft.notification(id.to_owned());
    }
    if let Some(id) = delivery_id {
        draft = draft.delivery(id.to_owned());
    }
    write_audit(tx, draft, now_ms).await?;
    Ok(())
}

async fn rate_counter_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    scope_type: &str,
    scope_id: &str,
    budget: &RateBudget,
    now_ms: i64,
) -> LedgerResult<i64> {
    let window_start = budget.window_start(now_ms);
    tx_exec(
        tx,
        "INSERT INTO vs_rate_counters (scope_type, scope_id, window_start_ms, window_ms, charged, updated_at_ms) VALUES (?, ?, ?, ?, 0, ?) ON CONFLICT(scope_type, scope_id, window_start_ms, window_ms) DO NOTHING",
        QueryOptions::new()
            .bind_text(scope_type.to_owned())
            .bind_text(scope_id.to_owned())
            .bind_i64(window_start)
            .bind_i64(budget.window_ms)
            .bind_i64(now_ms),
    )
    .await?;
    let row = tx_first(
        tx,
        "SELECT charged FROM vs_rate_counters WHERE scope_type = ? AND scope_id = ? AND window_start_ms = ? AND window_ms = ?",
        QueryOptions::new()
            .bind_text(scope_type.to_owned())
            .bind_text(scope_id.to_owned())
            .bind_i64(window_start)
            .bind_i64(budget.window_ms),
    )
    .await?
    .ok_or_else(corrupt)?;
    req_i64(&row, "charged")
}

async fn rate_increment_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    scope_type: &str,
    scope_id: &str,
    budget: &RateBudget,
    charge: i64,
    now_ms: i64,
) -> LedgerResult<()> {
    if charge == 0 {
        return Ok(());
    }
    tx_exec(
        tx,
        "UPDATE vs_rate_counters SET charged = charged + ?, updated_at_ms = ? WHERE scope_type = ? AND scope_id = ? AND window_start_ms = ? AND window_ms = ?",
        QueryOptions::new()
            .bind_i64(charge)
            .bind_i64(now_ms)
            .bind_text(scope_type.to_owned())
            .bind_text(scope_id.to_owned())
            .bind_i64(budget.window_start(now_ms))
            .bind_i64(budget.window_ms),
    )
    .await?;
    Ok(())
}

async fn load_outcome_tx(
    tx: &mut (dyn Transaction<'_> + '_),
    notification: NotificationRecord,
    replayed: bool,
) -> LedgerResult<AdmissionOutcome> {
    let deliveries = load_deliveries(tx, &notification.id).await?;
    Ok(AdmissionOutcome {
        notification_id: notification.id,
        app_id: notification.app_id,
        idempotency_key: notification.idempotency_key,
        request_fingerprint: notification.request_fingerprint,
        mode: notification.mode,
        status: notification.status,
        created_at_ms: notification.created_at_ms,
        scheduled_at_ms: notification.scheduled_at_ms,
        expires_at_ms: notification.expires_at_ms,
        replayed,
        deliveries,
    })
}

/// The durable delivery ledger over a SQLite pool.
///
/// Clone-free and `Send`/`Sync` through its pooled connection factory:
/// share one `Ledger` (for example in `Arc`) across the server's tasks.
pub struct Ledger {
    pub(crate) pool: Arc<dyn SqlitePool>,
    pub(crate) config: LedgerConfig,
    pub(crate) table: String,
}

impl std::fmt::Debug for Ledger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ledger")
            .field("ledger_table", &self.table)
            .finish_non_exhaustive()
    }
}

struct EffectiveDelivery {
    planned: PlannedDelivery,
    destination: String,
    driver_kind: String,
    selected_format: String,
    substituted_for: Option<String>,
}

struct PreparedAdmission {
    request: AdmissionRequest,
    mode: NotificationMode,
    notification_id: String,
    scheduled_at_ms: Option<i64>,
    expires_at_ms: Option<i64>,
    payload: Option<EncryptedPayload>,
    payload_key_id: Option<String>,
    retry_policy: RetryPolicy,
}

enum AdmitTxOutcome {
    Created(AdmissionOutcome),
    Replayed(AdmissionOutcome),
    Conflict,
    RateLimited {
        retry_after_ms: i64,
        scope: &'static str,
        destination: Option<String>,
    },
    CircuitOpen {
        destination: String,
        retry_after_ms: i64,
    },
}

/// Shared context for applying one recorded attempt outcome.
struct AttemptCtx<'a> {
    attempt: &'a AttemptRecord,
    delivery: &'a DeliveryRecord,
    notification: &'a NotificationRecord,
    outcome: &'a AttemptOutcome,
    http_status: Option<i64>,
    error_code: Option<String>,
    provider_id: Option<String>,
    retry_after_ms: Option<i64>,
}

impl Ledger {
    /// Opens (creating if absent) a file-backed SQLite ledger with WAL +
    /// `synchronous=FULL` durability and applies migrations. Use
    /// `":memory:"` for ephemeral single-connection ledgers (tests).
    pub async fn open_sqlite(path: impl Into<PathBuf>, config: LedgerConfig) -> LedgerResult<Self> {
        config.validate().map_err(|e| match e {
            LedgerError::Validation { code, message } => LedgerError::configuration(code, message),
            other => other,
        })?;
        let path = path.into();
        let is_memory = path.as_os_str() == ":memory:";
        let mut sqlite_config = SqliteConfig::new(path)
            .busy_timeout(std::time::Duration::from_secs(5))
            .max_connections(if is_memory { 1 } else { 4 });
        if !is_memory {
            sqlite_config = sqlite_config.durability(SqliteDurability::Durable);
        }
        let provider = SqlitePoolProvider::connect(sqlite_config)
            .await
            .map_err(LedgerError::from_db)?;
        let pool: Arc<dyn SqlitePool> = Arc::new(provider);
        Self::open_with_pool(pool, config).await
    }

    /// Wraps an existing SQLite pool and applies migrations with the
    /// default standalone history table.
    pub async fn open_with_pool(
        pool: Arc<dyn SqlitePool>,
        config: LedgerConfig,
    ) -> LedgerResult<Self> {
        Self::open_with_pool_and_ledger(pool, config, crate::migration::DEFAULT_LEDGER_TABLE).await
    }

    /// Wraps an existing SQLite pool and applies migrations into a
    /// caller-chosen history table.
    pub async fn open_with_pool_and_ledger(
        pool: Arc<dyn SqlitePool>,
        config: LedgerConfig,
        ledger_table: impl Into<String>,
    ) -> LedgerResult<Self> {
        let ledger_table = ledger_table.into();
        let ledger = Self::new(pool, config, ledger_table.clone())?;
        crate::migration::apply_migrations_with_ledger(ledger.pool.as_ref(), &ledger_table).await?;
        Ok(ledger)
    }

    /// Creates a ledger over an already-migrated pool (the hosting
    /// application owns migration timing).
    pub fn new(
        pool: Arc<dyn SqlitePool>,
        config: LedgerConfig,
        ledger_table: impl Into<String>,
    ) -> LedgerResult<Self> {
        config.validate().map_err(|e| match e {
            LedgerError::Validation { code, message } => LedgerError::configuration(code, message),
            other => other,
        })?;
        let ledger_table = ledger_table.into();
        let valid = !ledger_table.is_empty()
            && ledger_table.len() <= 55
            && ledger_table.is_ascii()
            && ledger_table
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            && ledger_table
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b == b'_');
        if !valid {
            return Err(LedgerError::configuration(
                "invalid_migration_ledger",
                "migration ledger table name is invalid",
            ));
        }
        Ok(Self {
            pool,
            config,
            table: ledger_table,
        })
    }

    /// Returns the ledger configuration (fingerprint key never shown).
    #[must_use]
    pub fn config(&self) -> &LedgerConfig {
        &self.config
    }

    /// Returns the migration history table name in use.
    #[must_use]
    pub fn ledger_table(&self) -> &str {
        &self.table
    }

    /// Returns the underlying SQLite pool for host-owned tooling.
    #[must_use]
    pub fn pool(&self) -> &Arc<dyn SqlitePool> {
        &self.pool
    }

    /// Closes the underlying pool (idempotent at the provider level).
    pub fn close(&self) {
        self.pool.close();
    }

    pub(crate) fn now_ms(&self) -> i64 {
        self.config.now_ms()
    }

    async fn admit_idempotency_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        prepared: &PreparedAdmission,
        actor: &str,
        now_ms: i64,
    ) -> LedgerResult<Option<AdmitTxOutcome>> {
        let request = &prepared.request;
        if let Some(key) = &request.idempotency_key {
            let existing = load_notification_by_key(tx, &request.app_id, key).await?;
            if let Some(existing) = existing {
                if fingerprints_equal(&existing.request_fingerprint, &request.request_fingerprint) {
                    write_audit(
                        tx,
                        AuditDraft::new("idempotency_replay", actor.to_owned())
                            .notification(existing.id.clone())
                            .metadata(json!({"destination_count": prepared.request.planned.len()})),
                        now_ms,
                    )
                    .await?;
                    let outcome = load_outcome_tx(tx, existing, true).await?;
                    return Ok(Some(AdmitTxOutcome::Replayed(outcome)));
                }
                write_audit(
                    tx,
                    AuditDraft::new("idempotency_conflict", actor.to_owned())
                        .notification(existing.id.clone())
                        .detail("fingerprint_mismatch"),
                    now_ms,
                )
                .await?;
                return Ok(Some(AdmitTxOutcome::Conflict));
            }
        }

        Ok(None)
    }

    async fn admit_circuit_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        planned: &[PlannedDelivery],
        actor: &str,
        now_ms: i64,
    ) -> LedgerResult<Result<Vec<EffectiveDelivery>, AdmitTxOutcome>> {
        // Circuit preflight, including admission-time failover substitution.
        let mut effective: Vec<EffectiveDelivery> = Vec::with_capacity(planned.len());
        for planned in planned {
            let blocked = circuit_blocked_tx(
                tx,
                &planned.destination,
                now_ms,
                &self.config.circuit_policy,
                None,
            )
            .await?;
            match blocked {
                None => effective.push(EffectiveDelivery {
                    planned: planned.clone(),
                    destination: planned.destination.clone(),
                    driver_kind: planned.driver_kind.clone(),
                    selected_format: planned.selected_format.clone(),
                    substituted_for: None,
                }),
                Some(retry_after_ms) => {
                    let mut substituted = false;
                    if let Some(failover) = &planned.failover {
                        let fo_blocked = circuit_blocked_tx(
                            tx,
                            &failover.destination,
                            now_ms,
                            &self.config.circuit_policy,
                            None,
                        )
                        .await?;
                        if fo_blocked.is_none() {
                            effective.push(EffectiveDelivery {
                                planned: planned.clone(),
                                destination: failover.destination.clone(),
                                driver_kind: failover.driver_kind.clone(),
                                selected_format: failover.selected_format.clone(),
                                substituted_for: Some(planned.destination.clone()),
                            });
                            substituted = true;
                        }
                    }
                    if !substituted {
                        write_audit(
                            tx,
                            AuditDraft::new("circuit_open", actor.to_owned())
                                .destination(planned.destination.clone())
                                .metadata(json!({"retry_after_ms": retry_after_ms})),
                            now_ms,
                        )
                        .await?;
                        return Ok(Err(AdmitTxOutcome::CircuitOpen {
                            destination: planned.destination.clone(),
                            retry_after_ms,
                        }));
                    }
                }
            }
        }

        Ok(Ok(effective))
    }

    async fn admit_rate_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        effective: &[EffectiveDelivery],
        request: &AdmissionRequest,
        actor: &str,
        now_ms: i64,
    ) -> LedgerResult<Option<AdmitTxOutcome>> {
        // Rate budgets: check every scope for the whole batch before
        // charging anything.
        let batch_charge = i64::try_from(effective.len()).unwrap_or(i64::MAX);
        let budgets = &self.config.budgets;
        macro_rules! check_scope {
            ($scope_type:expr, $scope_id:expr, $budget:expr, $charge:expr, $scope_name:expr, $dest:expr) => {{
                if $budget.is_enabled() {
                    let charged_now = rate_counter_tx(tx, $scope_type, $scope_id, $budget, now_ms).await?;
                    let limit = i64::from($budget.limit);
                    if charged_now.saturating_add($charge) > limit {
                        let retry_after_ms = $budget.retry_after_ms(now_ms);
                        let dest_value: Option<String> = $dest;
                        write_audit(
                            tx,
                            AuditDraft::new("rate_limited", actor.clone())
                                .detail($scope_name)
                                .metadata(json!({
                                    "scope": $scope_name,
                                    "destination": dest_value.clone(),
                                    "retry_after_ms": retry_after_ms,
                                })),
                            now_ms,
                        )
                        .await?;
                        return Ok(Some(AdmitTxOutcome::RateLimited {
                            retry_after_ms,
                            scope: $scope_name,
                            destination: dest_value,
                        }));
                    }
                }
            }};
        }
        check_scope!(
            "global",
            "",
            &budgets.global,
            batch_charge,
            "global",
            None::<String>
        );
        check_scope!(
            "app",
            &request.app_id,
            &budgets.per_app,
            batch_charge,
            "app",
            None::<String>
        );
        let mut destination_charges: Vec<(String, i64)> = Vec::new();
        for entry in effective {
            if let Some((_, count)) = destination_charges
                .iter_mut()
                .find(|(dest, _)| dest == &entry.destination)
            {
                *count += 1;
            } else {
                destination_charges.push((entry.destination.clone(), 1));
            }
        }
        for (destination, charge) in &destination_charges {
            check_scope!(
                "destination",
                destination,
                &budgets.per_destination,
                *charge,
                "destination",
                Some(destination.clone())
            );
        }

        // Charge counters in this same transaction.
        rate_increment_tx(tx, "global", "", &budgets.global, batch_charge, now_ms).await?;
        rate_increment_tx(
            tx,
            "app",
            &request.app_id,
            &budgets.per_app,
            batch_charge,
            now_ms,
        )
        .await?;
        for (destination, charge) in &destination_charges {
            rate_increment_tx(
                tx,
                "destination",
                destination,
                &budgets.per_destination,
                *charge,
                now_ms,
            )
            .await?;
        }

        Ok(None)
    }

    async fn insert_notification_tx(
        tx: &mut (dyn Transaction<'_> + '_),
        prepared: &PreparedAdmission,
        initial_status: NotificationStatus,
        now_ms: i64,
    ) -> LedgerResult<()> {
        let request = &prepared.request;
        let (nonce, ciphertext) = match &prepared.payload {
            Some(payload) => (
                Some(payload.nonce.clone()),
                Some(payload.ciphertext.clone()),
            ),
            None => (None, None),
        };
        let mut insert_options = QueryOptions::new()
            .bind_text(prepared.notification_id.clone())
            .bind_text(request.app_id.clone());
        insert_options = bind_opt_text(insert_options, request.idempotency_key.as_deref());
        insert_options = insert_options
            .bind_text(request.request_fingerprint.clone())
            .bind_text(prepared.mode.as_str())
            .bind_text(initial_status.as_str());
        insert_options = bind_opt_text(insert_options, request.severity.as_deref());
        insert_options = insert_options
            .bind_i64(i64::try_from(request.planned.len()).unwrap_or(i64::MAX))
            .bind_i64(now_ms)
            .bind_i64(now_ms);
        insert_options = bind_opt_i64(insert_options, prepared.scheduled_at_ms);
        insert_options = bind_opt_i64(insert_options, prepared.expires_at_ms);
        insert_options = bind_opt_text(insert_options, prepared.payload_key_id.as_deref());
        insert_options = bind_opt_bytes(insert_options, nonce.as_deref());
        insert_options = bind_opt_bytes(insert_options, ciphertext.as_deref());
        insert_options = insert_options
            .bind_i64(i64::from(prepared.retry_policy.max_attempts))
            .bind_i64(prepared.retry_policy.base_delay_ms)
            .bind_i64(prepared.retry_policy.max_delay_ms);
        tx_exec(
            tx,
            "INSERT INTO vs_notifications (id, app_id, idempotency_key, request_fingerprint, mode, status, severity, destination_count, created_at_ms, updated_at_ms, completed_at_ms, scheduled_at_ms, expires_at_ms, payload_key_id, payload_nonce, payload_ciphertext, retry_max_attempts, retry_base_delay_ms, retry_max_delay_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
            insert_options,
        )
        .await?;

        Ok(())
    }

    async fn insert_deliveries_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        prepared: &PreparedAdmission,
        effective: &[EffectiveDelivery],
        actor: &str,
        now_ms: i64,
    ) -> LedgerResult<()> {
        let request = &prepared.request;
        let destinations_json: Vec<String> = effective
            .iter()
            .map(|entry| entry.destination.clone())
            .collect();
        write_audit(
            tx,
            AuditDraft::new("admitted", actor.to_owned())
                .notification(prepared.notification_id.clone())
                .metadata(json!({
                    "mode": prepared.mode.as_str(),
                    "destination_count": request.planned.len(),
                    "destinations": destinations_json,
                })),
            now_ms,
        )
        .await?;

        for (ordinal, entry) in effective.iter().enumerate() {
            let delivery_id = new_id(&self.config, "vsd");
            let (fo_destination, fo_kind, fo_format, fo_approved) =
                if entry.substituted_for.is_some() {
                    (None, None, None, None)
                } else {
                    match &entry.planned.failover {
                        Some(plan) => (
                            Some(plan.destination.as_str()),
                            Some(plan.driver_kind.as_str()),
                            Some(plan.selected_format.as_str()),
                            Some(plan.approved_by.as_str()),
                        ),
                        None => (None, None, None, None),
                    }
                };
            let next_attempt = prepared.scheduled_at_ms.unwrap_or(now_ms);
            let options = bind_opt_text(
                bind_opt_text(
                    bind_opt_text(
                        bind_opt_text(
                            QueryOptions::new()
                                .bind_text(delivery_id.clone())
                                .bind_text(prepared.notification_id.clone())
                                .bind_i64(i64::try_from(ordinal).unwrap_or(i64::MAX))
                                .bind_text(entry.planned.destination.clone())
                                .bind_text(entry.destination.clone())
                                .bind_text(entry.driver_kind.clone())
                                .bind_text(entry.selected_format.clone()),
                            fo_destination,
                        ),
                        fo_kind,
                    ),
                    fo_format,
                ),
                fo_approved,
            )
            .bind_i64(next_attempt)
            .bind_i64(now_ms)
            .bind_i64(now_ms);
            tx_exec(
                tx,
                "INSERT INTO vs_deliveries (id, notification_id, ordinal, planned_destination, destination, driver_kind, selected_format, status, failover_destination, failover_kind, failover_format, failover_approved_by, next_attempt_at_ms, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?)",
                options,
            )
            .await?;
            if let Some(primary) = &entry.substituted_for {
                let approved_by = entry
                    .planned
                    .failover
                    .as_ref()
                    .map_or_else(|| actor.to_owned(), |plan| plan.approved_by.clone());
                write_audit(
                    tx,
                    AuditDraft::new("failover_created", approved_by)
                        .notification(prepared.notification_id.clone())
                        .delivery(delivery_id)
                        .destination(entry.destination.clone())
                        .detail("circuit_open_at_admission")
                        .metadata(json!({"primary_destination": primary})),
                    now_ms,
                )
                .await?;
            }
        }

        Ok(())
    }

    async fn admit_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        prepared: &PreparedAdmission,
        now_ms: i64,
    ) -> LedgerResult<AdmitTxOutcome> {
        let request = &prepared.request;
        let actor = request.actor.clone();

        if let Some(outcome) = self
            .admit_idempotency_tx(tx, prepared, &actor, now_ms)
            .await?
        {
            return Ok(outcome);
        }

        let effective = match self
            .admit_circuit_tx(tx, &request.planned, &actor, now_ms)
            .await?
        {
            Ok(effective) => effective,
            Err(outcome) => return Ok(outcome),
        };

        if let Some(outcome) = self
            .admit_rate_tx(tx, &effective, request, &actor, now_ms)
            .await?
        {
            return Ok(outcome);
        }

        let initial_status = if prepared.mode == NotificationMode::Async
            && prepared.scheduled_at_ms.is_some_and(|at| at > now_ms)
        {
            NotificationStatus::Scheduled
        } else {
            NotificationStatus::Admitted
        };
        Self::insert_notification_tx(tx, prepared, initial_status, now_ms).await?;
        self.insert_deliveries_tx(tx, prepared, &effective, &actor, now_ms)
            .await?;

        let notification = load_notification(tx, &prepared.notification_id).await?;
        let outcome = load_outcome_tx(tx, notification, false).await?;
        Ok(AdmitTxOutcome::Created(outcome))
    }

    async fn run_admission(&self, prepared: PreparedAdmission) -> LedgerResult<AdmissionOutcome> {
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let now_ms = self.now_ms();
        let inner = self.admit_inner(&mut *tx, &prepared, now_ms).await;
        let outcome = match inner {
            Ok(outcome) => outcome,
            Err(error) => {
                let _ = tx.rollback_async().await;
                return Err(error);
            }
        };
        commit_tx(tx).await?;
        match outcome {
            AdmitTxOutcome::Created(outcome) | AdmitTxOutcome::Replayed(outcome) => Ok(outcome),
            AdmitTxOutcome::Conflict => Err(LedgerError::IdempotencyConflict {
                app_id: prepared.request.app_id.clone(),
            }),
            AdmitTxOutcome::RateLimited {
                retry_after_ms,
                scope,
                destination,
            } => Err(LedgerError::RateLimited {
                retry_after_ms,
                scope,
                destination,
            }),
            AdmitTxOutcome::CircuitOpen {
                destination,
                retry_after_ms,
            } => Err(LedgerError::CircuitOpen {
                destination,
                retry_after_ms,
            }),
        }
    }

    /// Admits a synchronous, metadata-only batch transactionally.
    ///
    /// The caller must already have authenticated the app, strictly
    /// validated the notification, and preflighted every planned
    /// delivery (driver format selection) via the server/core layer.
    /// Idempotency, circuit, and rate-budget checks happen here, inside
    /// the admission transaction, before any send can occur. A repeated
    /// `(app_id, idempotency_key)` with the same fingerprint returns the
    /// stored outcome with `replayed = true`; with a different
    /// fingerprint it returns [`LedgerError::IdempotencyConflict`].
    /// Sync admissions are single-attempt: requesting a multi-attempt
    /// retry policy is a validation error.
    pub async fn admit_sync(&self, request: AdmissionRequest) -> LedgerResult<AdmissionOutcome> {
        request.validate()?;
        if let Some(policy) = &request.retry_policy
            && policy.max_attempts > 1
        {
            return Err(validation(
                "sync_retry_not_supported",
                "synchronous admissions are single-attempt; use an async admission for retries",
            ));
        }
        let mut retry_policy = request.retry_policy.unwrap_or(self.config.retry_policy);
        retry_policy.max_attempts = 1;
        let prepared = PreparedAdmission {
            notification_id: new_id(&self.config, "vsn"),
            mode: NotificationMode::Sync,
            scheduled_at_ms: None,
            expires_at_ms: None,
            payload: None,
            payload_key_id: None,
            retry_policy,
            request,
        };
        self.run_admission(prepared).await
    }

    /// Admits a scheduled/async job, encrypting its payload at rest with
    /// the caller-supplied key before any storage.
    ///
    /// The plaintext is never stored; only the XChaCha20-Poly1305
    /// ciphertext, its nonce, and the public `payload_key_id` label are.
    /// Bind authentication/preflight duties are the caller's, as with
    /// [`Self::admit_sync`]. `expires_at` defaults to
    /// `created + payload_retention_ms` from the ledger config.
    pub async fn admit_async(
        &self,
        admission: AsyncAdmission,
        payload_key: &PayloadKey,
    ) -> LedgerResult<AdmissionOutcome> {
        admission.base.validate()?;
        validate_key_id(&admission.payload_key_id)?;
        if admission.payload_plaintext.is_empty()
            || admission.payload_plaintext.len() > crate::crypto::MAX_ASYNC_PAYLOAD_BYTES
        {
            return Err(validation(
                "invalid_payload_size",
                "payload must be between 1 byte and 64 KiB",
            ));
        }
        let now_ms = self.now_ms();
        let scheduled_at_ms = admission.scheduled_at_ms;
        if let Some(at) = scheduled_at_ms
            && at < 0
        {
            return Err(validation("invalid_schedule", "scheduled time is invalid"));
        }
        let expires_at_ms = admission
            .expires_at_ms
            .unwrap_or_else(|| now_ms.saturating_add(self.config.retention.payload_retention_ms));
        if expires_at_ms <= now_ms {
            return Err(validation(
                "invalid_expiry",
                "payload expiry must be in the future",
            ));
        }
        if scheduled_at_ms.is_some_and(|at| at > expires_at_ms) {
            return Err(validation(
                "invalid_schedule",
                "scheduled time must not be after payload expiry",
            ));
        }
        let notification_id = new_id(&self.config, "vsn");
        let payload = encrypt_payload(
            payload_key,
            &notification_id,
            &admission.base.app_id,
            &admission.payload_key_id,
            &admission.payload_plaintext,
        )?;
        let prepared = PreparedAdmission {
            notification_id,
            mode: NotificationMode::Async,
            scheduled_at_ms,
            expires_at_ms: Some(expires_at_ms),
            payload: Some(payload),
            payload_key_id: Some(admission.payload_key_id.clone()),
            retry_policy: admission
                .base
                .retry_policy
                .unwrap_or(self.config.retry_policy),
            request: admission.base.clone(),
        };
        self.run_admission(prepared).await
    }

    /// Leases one pending delivery for a single attempt.
    ///
    /// Atomic under `BEGIN IMMEDIATE` with a status CAS: concurrent
    /// claimants produce exactly one lease. The caller then performs
    /// network I/O **without** holding a transaction and records the
    /// outcome via [`Self::record_attempt_result`]. The lease fences
    /// ledger state only — it cannot fence an external request from a
    /// worker that resumes after expiry — so callers must re-validate
    /// with [`Self::validate_lease`] immediately before sending (see
    /// that method for the residual duplicate risk).
    pub async fn begin_attempt(
        &self,
        delivery_id: &str,
        worker_id: &str,
        lease_ttl_ms: Option<i64>,
    ) -> LedgerResult<AttemptLease> {
        validate_record_id(delivery_id)?;
        validate_actor(worker_id)?;
        let ttl = lease_ttl_ms.unwrap_or(self.config.default_lease_ttl_ms);
        if !(crate::config::MIN_LEASE_TTL_MS..=crate::config::MAX_LEASE_TTL_MS).contains(&ttl) {
            return Err(validation(
                "invalid_lease_ttl",
                "lease TTL must be between 100ms and 1h",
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
        let result = self
            .begin_attempt_inner(&mut *tx, delivery_id, worker_id, ttl)
            .await;
        match result {
            Ok(lease) => {
                commit_tx(tx).await?;
                Ok(lease)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn lease_circuit_gate_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        delivery: &DeliveryRecord,
        notification_id: &str,
        lease_expires_at_ms: i64,
        now_ms: i64,
    ) -> LedgerResult<()> {
        // Circuit gate. Half-open transitions/probe assignment happen in
        // this transaction and roll back if the lease cannot proceed.
        if self.config.circuit_policy.is_enabled() {
            let circuit = ensure_circuit(tx, &delivery.destination, now_ms).await?;
            match circuit.state {
                CircuitState::Open => {
                    let open_until = circuit.open_until_ms.unwrap_or(now_ms);
                    if open_until > now_ms {
                        return Err(LedgerError::CircuitOpen {
                            destination: delivery.destination.clone(),
                            retry_after_ms: (open_until - now_ms).max(1),
                        });
                    }
                    tx_exec(
                        tx,
                        "UPDATE vs_circuits SET state = 'half_open', probe_delivery_id = ?, probe_expires_at_ms = ?, updated_at_ms = ? WHERE destination = ?",
                        QueryOptions::new()
                            .bind_text(delivery.id.clone())
                            .bind_i64(lease_expires_at_ms)
                            .bind_i64(now_ms)
                            .bind_text(delivery.destination.clone()),
                    )
                    .await?;
                    write_audit(
                        tx,
                        AuditDraft::new("circuit_half_open", "system")
                            .notification(notification_id.to_owned())
                            .delivery(delivery.id.clone())
                            .destination(delivery.destination.clone()),
                        now_ms,
                    )
                    .await?;
                }
                CircuitState::HalfOpen => {
                    let probe_busy = circuit.probe_delivery_id.is_some()
                        && circuit.probe_expires_at_ms.is_some_and(|at| at > now_ms)
                        && circuit.probe_delivery_id.as_deref() != Some(delivery.id.as_str());
                    if probe_busy {
                        let until = circuit.probe_expires_at_ms.unwrap_or(now_ms);
                        return Err(LedgerError::CircuitOpen {
                            destination: delivery.destination.clone(),
                            retry_after_ms: (until - now_ms).max(1),
                        });
                    }
                    tx_exec(
                        tx,
                        "UPDATE vs_circuits SET probe_delivery_id = ?, probe_expires_at_ms = ?, updated_at_ms = ? WHERE destination = ?",
                        QueryOptions::new()
                            .bind_text(delivery.id.clone())
                            .bind_i64(lease_expires_at_ms)
                            .bind_i64(now_ms)
                            .bind_text(delivery.destination.clone()),
                    )
                    .await?;
                }
                CircuitState::Closed => {}
            }
        }

        Ok(())
    }

    async fn begin_attempt_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        delivery_id: &str,
        worker_id: &str,
        ttl_ms: i64,
    ) -> LedgerResult<AttemptLease> {
        let now_ms = self.now_ms();
        let delivery = load_delivery(tx, delivery_id).await?;
        let notification = load_notification(tx, &delivery.notification_id).await?;
        if delivery.status != DeliveryStatus::Pending {
            let code = match delivery.status {
                DeliveryStatus::Accepted => "already_accepted",
                DeliveryStatus::Leased => "already_leased",
                DeliveryStatus::Unknown => "ambiguous_outcome",
                _ => "not_pending",
            };
            if delivery.status == DeliveryStatus::Unknown {
                return Err(LedgerError::AmbiguousOutcome);
            }
            return Err(LedgerError::invalid_transition(
                code,
                "delivery is not pending",
            ));
        }
        if delivery.next_attempt_at_ms.is_some_and(|at| at > now_ms)
            || notification.scheduled_at_ms.is_some_and(|at| at > now_ms)
        {
            return Err(LedgerError::invalid_transition(
                "not_due",
                "delivery is not due yet",
            ));
        }
        if notification.mode == NotificationMode::Async
            && notification.expires_at_ms.is_some_and(|at| at <= now_ms)
        {
            return Err(LedgerError::PayloadExpired);
        }

        let lease_expires_at_ms = now_ms.saturating_add(ttl_ms);
        self.lease_circuit_gate_tx(tx, &delivery, &notification.id, lease_expires_at_ms, now_ms)
            .await?;

        let attempt_number = delivery.attempt_count.saturating_add(1);
        let lease_id = new_id(&self.config, "lease");
        let attempt_id = new_id(&self.config, "vsa");
        let affected = tx_exec(
            tx,
            "UPDATE vs_deliveries SET status = 'leased', attempt_count = attempt_count + 1, cycle_attempt_count = cycle_attempt_count + 1, lease_id = ?, lease_owner = ?, lease_expires_at_ms = ?, last_attempt_at_ms = ?, updated_at_ms = ? WHERE id = ? AND status = 'pending'",
            QueryOptions::new()
                .bind_text(lease_id.clone())
                .bind_text(worker_id.to_owned())
                .bind_i64(lease_expires_at_ms)
                .bind_i64(now_ms)
                .bind_i64(now_ms)
                .bind_text(delivery.id.clone()),
        )
        .await?;
        if affected != 1 {
            return Err(LedgerError::LeaseLost);
        }
        tx_exec(
            tx,
            "INSERT INTO vs_attempts (id, notification_id, delivery_id, attempt_number, state, worker_id, lease_id, started_at_ms, lease_expires_at_ms) VALUES (?, ?, ?, ?, 'leased', ?, ?, ?, ?)",
            QueryOptions::new()
                .bind_text(attempt_id.clone())
                .bind_text(notification.id.clone())
                .bind_text(delivery.id.clone())
                .bind_i64(i64::from(attempt_number))
                .bind_text(worker_id.to_owned())
                .bind_text(lease_id.clone())
                .bind_i64(now_ms)
                .bind_i64(lease_expires_at_ms),
        )
        .await?;
        recompute_notification(tx, &notification.id, now_ms).await?;
        write_audit(
            tx,
            AuditDraft::new("attempt_started", worker_id.to_owned())
                .notification(notification.id.clone())
                .delivery(delivery.id.clone())
                .attempt(attempt_id.clone())
                .destination(delivery.destination.clone())
                .metadata(json!({"attempt_number": attempt_number})),
            now_ms,
        )
        .await?;
        Ok(AttemptLease {
            attempt_id,
            notification_id: notification.id,
            delivery_id: delivery.id,
            destination: delivery.destination,
            attempt_number,
            lease_id,
            lease_expires_at_ms,
        })
    }

    /// Re-validates a lease immediately before network I/O.
    ///
    /// Workers **must** call this after [`Self::begin_attempt`] and
    /// immediately before sending, keeping the gap as small as their
    /// control flow allows. It re-reads the attempt and delivery and
    /// fails with [`LedgerError::LeaseLost`] unless the attempt is still
    /// leased to this exact fencing token and the lease has not expired.
    ///
    /// Residual risk (explicit): a database lease fences *ledger state*,
    /// not the network. A worker paused long enough (GC, scheduling,
    /// partition) can resume after its lease expired and after recovery
    /// or reconciliation moved the delivery on; the window between this
    /// check and the send cannot be closed by the database, and an
    /// external request already in flight cannot be recalled. Pre-send
    /// validation shrinks the window — it does not eliminate duplicate
    /// sends from a resumed worker. Providers that support idempotency
    /// keys should also receive the delivery/attempt identity so
    /// duplicates are absorbed downstream.
    pub async fn validate_lease(
        &self,
        attempt_id: &str,
        lease_id: &str,
    ) -> LedgerResult<AttemptLease> {
        validate_record_id(attempt_id)?;
        validate_record_id(lease_id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = async {
            let now_ms = self.now_ms();
            let attempt = load_attempt(&mut *tx, attempt_id).await?;
            let delivery = load_delivery(&mut *tx, &attempt.delivery_id).await?;
            if attempt.state != AttemptState::Leased {
                return Err(LedgerError::LeaseLost);
            }
            Self::check_attempt_lease_tx(&mut *tx, &attempt, &delivery, lease_id, now_ms).await?;
            if delivery.status != DeliveryStatus::Leased {
                return Err(LedgerError::LeaseLost);
            }
            Ok(AttemptLease {
                attempt_id: attempt.id.clone(),
                notification_id: attempt.notification_id.clone(),
                delivery_id: delivery.id.clone(),
                destination: delivery.destination.clone(),
                attempt_number: attempt.attempt_number,
                lease_id: lease_id.to_owned(),
                lease_expires_at_ms: attempt.lease_expires_at_ms,
            })
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Records the outcome of a leased attempt against its fencing lease.
    ///
    /// Rules enforced here:
    /// - accepted is terminal (siblings already accepted are never resent);
    /// - unknown/ambiguous outcomes never schedule a retry or failover —
    ///   they require [`crate::Ledger::reconcile_unknown`] with quiescence
    ///   evidence;
    /// - HTTP 5xx rejections are ambiguous by default (the destination may
    ///   have processed the notification before failing) and become
    ///   `unknown` with the observed status preserved, unless the
    ///   operator enabled the explicit duplicate-risk opt-in
    ///   (`allow_ambiguous_5xx_retry`);
    /// - other rejected outcomes fail over to a pre-approved, circuit-checked
    ///   fallback when one was planned, otherwise async deliveries retry
    ///   with bounded jittered backoff until their attempt budget, then
    ///   dead-letter; sync deliveries are single-attempt;
    /// - a stale lease id (or an expired lease) is rejected with
    ///   [`LedgerError::LeaseLost`] and changes nothing.
    pub async fn record_attempt_result(
        &self,
        attempt_id: &str,
        lease_id: &str,
        outcome: AttemptOutcome,
    ) -> LedgerResult<RecordedOutcome> {
        validate_record_id(attempt_id)?;
        validate_record_id(lease_id)?;
        outcome.validate()?;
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
            .record_result_inner(&mut *tx, attempt_id, lease_id, &outcome)
            .await;
        match result {
            Ok(recorded) => {
                commit_tx(tx).await?;
                Ok(recorded)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn check_attempt_lease_tx(
        tx: &mut (dyn Transaction<'_> + '_),
        attempt: &AttemptRecord,
        delivery: &DeliveryRecord,
        lease_id: &str,
        now_ms: i64,
    ) -> LedgerResult<()> {
        let attempt_lease_row = tx_first(
            tx,
            "SELECT lease_id FROM vs_attempts WHERE id = ?",
            QueryOptions::new().bind_text(attempt.id.clone()),
        )
        .await?
        .ok_or_else(corrupt)?;
        let stored_attempt_lease = req_text(&attempt_lease_row, "lease_id")?;
        let delivery_lease_row = tx_first(
            tx,
            "SELECT lease_id FROM vs_deliveries WHERE id = ?",
            QueryOptions::new().bind_text(delivery.id.clone()),
        )
        .await?
        .ok_or_else(corrupt)?;
        let stored_delivery_lease = opt_text(&delivery_lease_row, "lease_id")?;
        if stored_attempt_lease != lease_id
            || stored_delivery_lease.as_deref() != Some(lease_id)
            || attempt.lease_expires_at_ms <= now_ms
        {
            return Err(LedgerError::LeaseLost);
        }
        Ok(())
    }

    async fn apply_accepted_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<()> {
        let accepted_options = bind_opt_text(
            bind_opt_i64(QueryOptions::new(), ctx.http_status),
            ctx.provider_id.as_deref(),
        )
        .bind_i64(now_ms)
        .bind_text(ctx.delivery.id.clone());
        tx_exec(
                    tx,
                    "UPDATE vs_deliveries SET status = 'accepted', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = NULL, provider_id = ?, updated_at_ms = ? WHERE id = ?",
                    accepted_options,
                )
                .await?;
        circuit_on_success_tx(
            tx,
            &ctx.delivery.destination,
            now_ms,
            Some(&ctx.notification.id),
            Some(&ctx.delivery.id),
        )
        .await?;
        write_audit(
            tx,
            AuditDraft::new("attempt_accepted", ctx.attempt.worker_id.clone())
                .notification(ctx.notification.id.clone())
                .delivery(ctx.delivery.id.clone())
                .attempt(ctx.attempt.id.clone())
                .destination(ctx.delivery.destination.clone())
                .metadata(json!({"http_status": ctx.http_status})),
            now_ms,
        )
        .await?;
        Ok(())
    }

    /// Applies the default ambiguous-5xx outcome: the attempt row keeps
    /// the observed HTTP status, but the delivery becomes `unknown`
    /// (terminal-ambiguous), a circuit failure is counted, and no retry,
    /// failover, or replay is scheduled. Only reachable when the
    /// duplicate-risk opt-in is off; see [`LedgerConfig::allow_ambiguous_5xx_retry`](crate::config::LedgerConfig::allow_ambiguous_5xx_retry).
    async fn apply_ambiguous_5xx_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<()> {
        tx_exec(
            tx,
            "UPDATE vs_deliveries SET status = 'unknown', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = 'http_5xx', updated_at_ms = ? WHERE id = ?",
            bind_opt_i64(QueryOptions::new(), ctx.http_status)
                .bind_i64(now_ms)
                .bind_text(ctx.delivery.id.clone()),
        )
        .await?;
        circuit_on_failure_tx(
            tx,
            &ctx.delivery.destination,
            now_ms,
            &self.config.circuit_policy,
            Some(&ctx.notification.id),
            Some(&ctx.delivery.id),
        )
        .await?;
        write_audit(
            tx,
            AuditDraft::new("attempt_unknown", ctx.attempt.worker_id.clone())
                .notification(ctx.notification.id.clone())
                .delivery(ctx.delivery.id.clone())
                .attempt(ctx.attempt.id.clone())
                .destination(ctx.delivery.destination.clone())
                .detail("http_5xx_ambiguous")
                .metadata(json!({
                    "http_status": ctx.http_status,
                    "ambiguous_5xx": true,
                })),
            now_ms,
        )
        .await?;
        Ok(())
    }

    async fn apply_unknown_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<()> {
        tx_exec(
                    tx,
                    "UPDATE vs_deliveries SET status = 'unknown', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = NULL, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                    QueryOptions::new()
                        .bind_text(ctx.error_code.clone().unwrap_or_default())
                        .bind_i64(now_ms)
                        .bind_text(ctx.delivery.id.clone()),
                )
                .await?;
        circuit_on_failure_tx(
            tx,
            &ctx.delivery.destination,
            now_ms,
            &self.config.circuit_policy,
            Some(&ctx.notification.id),
            Some(&ctx.delivery.id),
        )
        .await?;
        write_audit(
            tx,
            AuditDraft::new("attempt_unknown", ctx.attempt.worker_id.clone())
                .notification(ctx.notification.id.clone())
                .delivery(ctx.delivery.id.clone())
                .attempt(ctx.attempt.id.clone())
                .destination(ctx.delivery.destination.clone())
                .detail(ctx.error_code.clone().unwrap_or_default()),
            now_ms,
        )
        .await?;
        Ok(())
    }

    async fn try_failover_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<Option<String>> {
        let mut failover_delivery_id: Option<String> = None;
        let failover_fields = (
            ctx.delivery.failover_destination.clone(),
            ctx.delivery.failover_kind.clone(),
            ctx.delivery.failover_format.clone(),
            ctx.delivery.failover_approved_by.clone(),
        );
        if let (Some(fo_destination), Some(fo_kind), Some(fo_format), Some(approved_by)) =
            &failover_fields
            && ctx.delivery.source_delivery_id.is_none()
            && !matches!(
                ctx.outcome,
                AttemptOutcome::Rejected {
                    suppress_failover: true,
                    ..
                }
            )
        {
            let blocked = circuit_blocked_tx(
                tx,
                fo_destination,
                now_ms,
                &self.config.circuit_policy,
                Some(&ctx.notification.id),
            )
            .await?;
            if blocked.is_none() {
                let fo_id = new_id(&self.config, "vsd");
                tx_exec(
                            tx,
                            "UPDATE vs_deliveries SET status = 'failed_over', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                            bind_opt_i64(QueryOptions::new(), ctx.http_status)
                                .bind_text(ctx.error_code.clone().unwrap_or_default())
                                .bind_i64(now_ms)
                                .bind_text(ctx.delivery.id.clone()),
                        )
                        .await?;
                tx_exec(
                            tx,
                            "INSERT INTO vs_deliveries (id, notification_id, ordinal, planned_destination, destination, driver_kind, selected_format, status, source_delivery_id, next_attempt_at_ms, created_at_ms, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)",
                            QueryOptions::new()
                                .bind_text(fo_id.clone())
                                .bind_text(ctx.notification.id.clone())
                                .bind_i64(i64::try_from(ctx.delivery.ordinal).unwrap_or(i64::MAX))
                                .bind_text(ctx.delivery.planned_destination.clone())
                                .bind_text(fo_destination.clone())
                                .bind_text(fo_kind.clone())
                                .bind_text(fo_format.clone())
                                .bind_text(ctx.delivery.id.clone())
                                .bind_i64(now_ms)
                                .bind_i64(now_ms)
                                .bind_i64(now_ms),
                        )
                        .await?;
                write_audit(
                    tx,
                    AuditDraft::new("failover_created", approved_by.clone())
                        .notification(ctx.notification.id.clone())
                        .delivery(fo_id.clone())
                        .attempt(ctx.attempt.id.clone())
                        .destination(fo_destination.clone())
                        .detail("primary_rejected")
                        .metadata(json!({"primary_delivery_id": ctx.delivery.id})),
                    now_ms,
                )
                .await?;
                failover_delivery_id = Some(fo_id);
            } else {
                write_audit(
                    tx,
                    AuditDraft::new("failover_skipped", "system")
                        .notification(ctx.notification.id.clone())
                        .delivery(ctx.delivery.id.clone())
                        .attempt(ctx.attempt.id.clone())
                        .destination(fo_destination.clone())
                        .detail("circuit_open")
                        .metadata(json!({"retry_after_ms": blocked})),
                    now_ms,
                )
                .await?;
            }
        }

        Ok(failover_delivery_id)
    }

    async fn apply_rejected_fallback_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<()> {
        let retry_policy = load_retry_policy(tx, &ctx.notification.id).await?;
        // 429 is definitively retryable. Ambiguous 5xx (all of it,
        // including 501/505) reaches this path only under the explicit
        // duplicate-risk opt-in.
        let retryable = ctx.notification.mode == NotificationMode::Async
            && (ctx.outcome.rejection_is_retryable()
                || (self.config.allow_ambiguous_5xx_retry && ctx.outcome.is_ambiguous_5xx()));
        let provider_delay_ms = ctx.retry_after_ms.unwrap_or(0);
        if retryable && provider_delay_ms > MAX_RETRY_AFTER_HOLD_MS {
            // Overlong provider hold: dead-letter rather than clamping the
            // delay down and retrying earlier than the provider indicated.
            // An operator can replay after the provider window passes.
            tx_exec(
                            tx,
                            "UPDATE vs_deliveries SET status = 'dead_letter', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                            bind_opt_i64(QueryOptions::new(), ctx.http_status)
                                .bind_text("retry_after_too_long")
                                .bind_i64(now_ms)
                                .bind_text(ctx.delivery.id.clone()),
                        )
                        .await?;
            write_audit(
                tx,
                AuditDraft::new("dead_lettered", "system")
                    .notification(ctx.notification.id.clone())
                    .delivery(ctx.delivery.id.clone())
                    .attempt(ctx.attempt.id.clone())
                    .destination(ctx.delivery.destination.clone())
                    .detail("retry_after_too_long")
                    .metadata(json!({"retry_after_ms": provider_delay_ms})),
                now_ms,
            )
            .await?;
        } else if retryable && ctx.delivery.cycle_attempt_count < retry_policy.max_attempts {
            // Never retry earlier than the provider indicated: the delay
            // is the max of bounded backoff and the provider delay.
            let mut delay = retry_policy.delay_for_attempt(
                ctx.delivery.cycle_attempt_count.max(1),
                self.config.random_u64(),
            );
            delay = delay.max(provider_delay_ms);
            let next_attempt_at_ms = now_ms.saturating_add(delay);
            tx_exec(
                            tx,
                            "UPDATE vs_deliveries SET status = 'pending', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = ?, last_http_status = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                            bind_opt_i64(
                                QueryOptions::new().bind_i64(next_attempt_at_ms),
                                ctx.http_status,
                            )
                                .bind_text(ctx.error_code.clone().unwrap_or_default())
                                .bind_i64(now_ms)
                                .bind_text(ctx.delivery.id.clone()),
                        )
                        .await?;
            write_audit(
                tx,
                AuditDraft::new("retry_scheduled", "system")
                    .notification(ctx.notification.id.clone())
                    .delivery(ctx.delivery.id.clone())
                    .attempt(ctx.attempt.id.clone())
                    .destination(ctx.delivery.destination.clone())
                    .metadata(json!({
                        "delay_ms": delay,
                        "next_attempt_at_ms": next_attempt_at_ms,
                        "attempt_number": ctx.attempt.attempt_number,
                    })),
                now_ms,
            )
            .await?;
        } else if retryable && ctx.delivery.cycle_attempt_count >= retry_policy.max_attempts {
            tx_exec(
                            tx,
                            "UPDATE vs_deliveries SET status = 'dead_letter', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                            bind_opt_i64(QueryOptions::new(), ctx.http_status)
                                .bind_text("retry_exhausted")
                                .bind_i64(now_ms)
                                .bind_text(ctx.delivery.id.clone()),
                        )
                        .await?;
            write_audit(
                tx,
                AuditDraft::new("dead_lettered", "system")
                    .notification(ctx.notification.id.clone())
                    .delivery(ctx.delivery.id.clone())
                    .attempt(ctx.attempt.id.clone())
                    .destination(ctx.delivery.destination.clone())
                    .detail("retry_exhausted"),
                now_ms,
            )
            .await?;
        } else {
            tx_exec(
                            tx,
                            "UPDATE vs_deliveries SET status = 'rejected', lease_id = NULL, lease_owner = NULL, lease_expires_at_ms = NULL, next_attempt_at_ms = NULL, last_http_status = ?, last_error_code = ?, updated_at_ms = ? WHERE id = ?",
                            bind_opt_i64(QueryOptions::new(), ctx.http_status)
                                .bind_text(ctx.error_code.clone().unwrap_or_default())
                                .bind_i64(now_ms)
                                .bind_text(ctx.delivery.id.clone()),
                        )
                        .await?;
        }
        Ok(())
    }

    async fn apply_rejected_tx(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        ctx: &AttemptCtx<'_>,
        now_ms: i64,
    ) -> LedgerResult<Option<String>> {
        circuit_on_failure_tx(
            tx,
            &ctx.delivery.destination,
            now_ms,
            &self.config.circuit_policy,
            Some(&ctx.notification.id),
            Some(&ctx.delivery.id),
        )
        .await?;
        write_audit(
            tx,
            AuditDraft::new("attempt_rejected", ctx.attempt.worker_id.clone())
                .notification(ctx.notification.id.clone())
                .delivery(ctx.delivery.id.clone())
                .attempt(ctx.attempt.id.clone())
                .destination(ctx.delivery.destination.clone())
                .detail(ctx.error_code.clone().unwrap_or_default())
                .metadata(json!({"http_status": ctx.http_status})),
            now_ms,
        )
        .await?;

        let failover_delivery_id = self.try_failover_tx(tx, ctx, now_ms).await?;
        if failover_delivery_id.is_none() {
            self.apply_rejected_fallback_tx(tx, ctx, now_ms).await?;
        }
        Ok(failover_delivery_id)
    }

    async fn record_result_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        attempt_id: &str,
        lease_id: &str,
        outcome: &AttemptOutcome,
    ) -> LedgerResult<RecordedOutcome> {
        let now_ms = self.now_ms();
        let attempt = load_attempt(tx, attempt_id).await?;
        let delivery = load_delivery(tx, &attempt.delivery_id).await?;
        let notification = load_notification(tx, &attempt.notification_id).await?;
        if attempt.state != AttemptState::Leased {
            return Err(LedgerError::invalid_transition(
                "already_recorded",
                "attempt outcome was already recorded",
            ));
        }
        Self::check_attempt_lease_tx(tx, &attempt, &delivery, lease_id, now_ms).await?;
        let (http_status, error_code, provider_id, retry_after_ms, attempt_state) = match outcome {
            AttemptOutcome::Accepted {
                http_status,
                provider_id,
            } => (
                Some(i64::from(*http_status)),
                None,
                provider_id.clone(),
                None,
                AttemptState::Accepted,
            ),
            AttemptOutcome::Rejected {
                http_status,
                retry_after_ms,
                ..
            } => (
                Some(i64::from(*http_status)),
                outcome.error_code().map(ToOwned::to_owned),
                None,
                *retry_after_ms,
                AttemptState::Rejected,
            ),
            AttemptOutcome::Unknown { error_code } => (
                None,
                Some(error_code.as_str().to_owned()),
                None,
                None,
                AttemptState::Unknown,
            ),
        };
        let mut options = QueryOptions::new()
            .bind_text(attempt_state.as_str())
            .bind_i64(now_ms);
        options = bind_opt_i64(options, http_status);
        options = bind_opt_text(options, error_code.as_deref());
        options = bind_opt_text(options, provider_id.as_deref());
        options = bind_opt_i64(options, retry_after_ms).bind_text(attempt.id.clone());
        tx_exec(
            tx,
            "UPDATE vs_attempts SET state = ?, finished_at_ms = ?, http_status = ?, error_code = ?, provider_id = ?, retry_after_ms = ? WHERE id = ? AND state = 'leased'",
            options,
        )
        .await?;

        let ctx = AttemptCtx {
            attempt: &attempt,
            delivery: &delivery,
            notification: &notification,
            outcome,
            http_status,
            error_code,
            provider_id,
            retry_after_ms,
        };
        let mut failover_delivery_id: Option<String> = None;
        match outcome {
            AttemptOutcome::Accepted { .. } => {
                self.apply_accepted_tx(tx, &ctx, now_ms).await?;
            }
            AttemptOutcome::Unknown { .. } => {
                self.apply_unknown_tx(tx, &ctx, now_ms).await?;
            }
            AttemptOutcome::Rejected { http_status, .. }
                if (500..600).contains(http_status) && !self.config.allow_ambiguous_5xx_retry =>
            {
                // Default duplicate-risk policy: a 5xx answer does not prove
                // the destination skipped processing, so the delivery is
                // ambiguous (unknown) — no retry, failover, or replay —
                // until an operator reconciles it with quiescence evidence.
                // The attempt row keeps the observed HTTP status.
                self.apply_ambiguous_5xx_tx(tx, &ctx, now_ms).await?;
            }
            AttemptOutcome::Rejected { .. } => {
                failover_delivery_id = self.apply_rejected_tx(tx, &ctx, now_ms).await?;
            }
        }

        let notification_status = recompute_notification(tx, &notification.id, now_ms).await?;
        let updated_attempt = load_attempt(tx, &attempt.id).await?;
        let updated_delivery = load_delivery(tx, &delivery.id).await?;
        Ok(RecordedOutcome {
            attempt: updated_attempt,
            delivery: updated_delivery,
            notification_status,
            failover_delivery_id,
        })
    }

    /// Lists due async deliveries for a scheduled-job worker: pending,
    /// due (`next_attempt_at_ms <= now`), with a live encrypted payload,
    /// in due-time order. Circuit-open destinations and the half-open
    /// probe slot are filtered here as well as re-checked atomically at
    /// lease time; leasing remains the authoritative gate.
    pub async fn list_due_deliveries(&self, limit: usize) -> LedgerResult<Vec<DueDelivery>> {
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
        let result = self.list_due_inner(&mut *tx, limit).await;
        let _ = tx.rollback_async().await;
        result
    }

    async fn list_due_inner(
        &self,
        tx: &mut (dyn Transaction<'_> + '_),
        limit: usize,
    ) -> LedgerResult<Vec<DueDelivery>> {
        let now_ms = self.now_ms();
        let scan = limit.saturating_mul(4).min(4_000).max(limit);
        let rows = tx_all(
            tx,
            &format!("{DELIVERY_SELECT} WHERE status = 'pending' AND (next_attempt_at_ms IS NULL OR next_attempt_at_ms <= ?) ORDER BY next_attempt_at_ms ASC, created_at_ms ASC, id ASC"),
            QueryOptions::new().bind_i64(now_ms),
            scan,
        )
        .await?;
        let mut out = Vec::new();
        for row in &rows {
            if out.len() >= limit {
                break;
            }
            let delivery = delivery_from_row(row)?;
            let notification = load_notification(tx, &delivery.notification_id).await?;
            if notification.mode != NotificationMode::Async || !notification.has_payload {
                continue;
            }
            if notification.expires_at_ms.is_some_and(|at| at <= now_ms) {
                continue;
            }
            if self.config.circuit_policy.is_enabled()
                && let Some(circuit) = load_circuit_optional(tx, &delivery.destination).await?
            {
                let blocked = match circuit.state {
                    CircuitState::Open => circuit.open_until_ms.is_some_and(|until| until > now_ms),
                    CircuitState::HalfOpen => {
                        circuit.probe_delivery_id.is_some()
                            && circuit.probe_expires_at_ms.is_some_and(|at| at > now_ms)
                            && circuit.probe_delivery_id.as_deref() != Some(delivery.id.as_str())
                    }
                    CircuitState::Closed => false,
                };
                if blocked {
                    continue;
                }
            }
            out.push(DueDelivery {
                notification,
                delivery,
            });
        }
        Ok(out)
    }

    /// Returns one notification by internal id.
    pub async fn get_notification(&self, id: &str) -> LedgerResult<NotificationRecord> {
        validate_record_id(id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = load_notification(&mut *tx, id).await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Returns one delivery by internal id.
    pub async fn get_delivery(&self, id: &str) -> LedgerResult<DeliveryRecord> {
        validate_record_id(id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = load_delivery(&mut *tx, id).await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Returns one attempt by internal id.
    pub async fn get_attempt(&self, id: &str) -> LedgerResult<AttemptRecord> {
        validate_record_id(id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = load_attempt(&mut *tx, id).await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Returns the stored admission outcome for a notification id,
    /// when one exists. Deliveries are in planned order.
    pub async fn get_outcome_by_id(&self, id: &str) -> LedgerResult<Option<AdmissionOutcome>> {
        validate_record_id(id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let found = load_notification(&mut *tx, id).await;
        let result = match found {
            Ok(notification) => Some(load_outcome_tx(&mut *tx, notification, false).await?),
            Err(LedgerError::NotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        let _ = tx.rollback_async().await;
        Ok(result)
    }

    /// Returns a consistent single-transaction snapshot of one
    /// notification, its outcome (deliveries), and its attempts, when
    /// the notification exists. Concurrent writers cannot tear the
    /// snapshot (all reads share one immediate transaction).
    pub async fn get_notification_snapshot(
        &self,
        id: &str,
    ) -> LedgerResult<Option<(NotificationRecord, AdmissionOutcome, Vec<AttemptRecord>)>> {
        validate_record_id(id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let found = load_notification(&mut *tx, id).await;
        let result = match found {
            Ok(notification) => {
                let outcome = load_outcome_tx(&mut *tx, notification.clone(), false).await?;
                let attempts = load_attempts_for_notification(&mut *tx, id).await?;
                Some((notification, outcome, attempts))
            }
            Err(LedgerError::NotFound { .. }) => None,
            Err(error) => return Err(error),
        };
        let _ = tx.rollback_async().await;
        Ok(result)
    }

    /// Returns one notification's attempts in start order (by start
    /// time, then delivery, then lifetime attempt number).
    pub async fn list_attempts_by_notification(
        &self,
        notification_id: &str,
    ) -> LedgerResult<Vec<AttemptRecord>> {
        validate_record_id(notification_id)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let result = load_attempts_for_notification(&mut *tx, notification_id).await;
        let _ = tx.rollback_async().await;
        result
    }

    /// Returns the stored admission outcome for an app-scoped
    /// idempotency key, when one was admitted.
    pub async fn get_by_idempotency(
        &self,
        app_id: &str,
        idempotency_key: &str,
    ) -> LedgerResult<Option<AdmissionOutcome>> {
        validate_app_id(app_id)?;
        validate_idempotency_key(Some(idempotency_key))?;
        if idempotency_key.is_empty() {
            return Err(validation(
                "invalid_idempotency_key",
                "idempotency key must not be empty",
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
        let found = load_notification_by_key(&mut *tx, app_id, idempotency_key).await?;
        let result = match found {
            Some(notification) => Some(load_outcome_tx(&mut *tx, notification, true).await?),
            None => None,
        };
        let _ = tx.rollback_async().await;
        Ok(result)
    }

    /// Alias for [`Self::get_by_idempotency`]: the stored result a
    /// repeated admission returns instead of dispatching again.
    pub async fn get_stored_result(
        &self,
        app_id: &str,
        idempotency_key: &str,
    ) -> LedgerResult<Option<AdmissionOutcome>> {
        self.get_by_idempotency(app_id, idempotency_key).await
    }

    /// Returns one notification's ordered timeline (audit sequence order).
    pub async fn timeline(
        &self,
        notification_id: &str,
        limit: usize,
    ) -> LedgerResult<Vec<TimelineEntry>> {
        validate_record_id(notification_id)?;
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
        // Existence check first so a missing id is NotFound, not empty.
        let _ = load_notification(&mut *tx, notification_id).await?;
        let audits = load_audits_for_notification(&mut *tx, notification_id, limit).await?;
        let _ = tx.rollback_async().await;
        Ok(audits.iter().map(TimelineEntry::from).collect())
    }

    /// Lists notifications newest-first with optional app/status filters.
    pub async fn list_notifications(
        &self,
        query: ListNotificationsQuery,
    ) -> LedgerResult<Vec<NotificationRecord>> {
        if let Some(app_id) = &query.app_id {
            validate_app_id(app_id)?;
        }
        let limit = if query.limit == 0 {
            100
        } else {
            validate_limit(query.limit)?
        };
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
        let mut sql = format!("{NOTIF_SELECT} WHERE 1 = 1");
        let mut options = QueryOptions::new();
        if let Some(app_id) = &query.app_id {
            sql.push_str(" AND app_id = ?");
            options = options.bind_text(app_id.clone());
        }
        if let Some(status) = &query.status {
            sql.push_str(" AND status = ?");
            options = options.bind_text(status.as_str());
        }
        sql.push_str(" ORDER BY created_at_ms DESC, id DESC LIMIT ? OFFSET ?");
        options = options
            .bind_i64(i64::try_from(limit).unwrap_or(i64::MAX))
            .bind_i64(i64::try_from(query.offset).unwrap_or(i64::MAX));
        let rows = tx_all(&mut *tx, &sql, options, limit).await?;
        let _ = tx.rollback_async().await;
        rows.iter().map(notification_from_row).collect()
    }

    /// Returns the circuit row for a destination, when one exists.
    pub async fn get_circuit(&self, destination: &str) -> LedgerResult<CircuitRecord> {
        if !vaelsend_core::is_valid_destination_name(destination) {
            return Err(validation(
                "invalid_destination",
                "destination name is invalid",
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
        let result = load_circuit_optional(&mut *tx, destination)
            .await?
            .ok_or(LedgerError::NotFound { entity: "circuit" });
        let _ = tx.rollback_async().await;
        result
    }

    /// Lists dead-letter deliveries, most recently updated first.
    pub async fn list_dead_letters(
        &self,
        limit: usize,
        offset: usize,
    ) -> LedgerResult<Vec<crate::model::DeadLetter>> {
        let limit = validate_limit(limit)?;
        if offset > 100_000 {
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
        let rows = tx_all(
            &mut *tx,
            &format!("{DELIVERY_SELECT} WHERE status = 'dead_letter' ORDER BY updated_at_ms DESC, id DESC LIMIT ? OFFSET ?"),
            QueryOptions::new()
                .bind_i64(i64::try_from(limit).unwrap_or(i64::MAX))
                .bind_i64(i64::try_from(offset).unwrap_or(i64::MAX)),
            limit,
        )
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            let delivery = delivery_from_row(row)?;
            let notification = load_notification(&mut *tx, &delivery.notification_id).await?;
            out.push(crate::model::DeadLetter {
                reason_code: delivery
                    .last_error_code
                    .clone()
                    .unwrap_or_else(|| "dead_letter".to_owned()),
                dead_lettered_at_ms: delivery.updated_at_ms,
                app_id: notification.app_id,
                notification_id: delivery.notification_id.clone(),
                delivery,
            });
        }
        let _ = tx.rollback_async().await;
        Ok(out)
    }

    /// Decrypts an async notification's stored payload and records an
    /// audited `payload_decrypted` event (fail-closed: if the audit
    /// write fails, the plaintext is dropped and an error returned).
    ///
    /// `key_id` must match the label stored at admission; the key itself
    /// is resolved by the caller. Workers should zeroize the returned
    /// bytes when done.
    pub async fn decrypt_payload(
        &self,
        notification_id: &str,
        payload_key: &PayloadKey,
        key_id: &str,
        actor: &str,
    ) -> LedgerResult<Vec<u8>> {
        validate_record_id(notification_id)?;
        validate_key_id(key_id)?;
        validate_actor(actor)?;
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let read_result: LedgerResult<(NotificationRecord, Vec<u8>, Vec<u8>)> = async {
            let notification = load_notification(&mut *tx, notification_id).await?;
            if notification.mode != NotificationMode::Async {
                return Err(LedgerError::PayloadUnavailable);
            }
            let now_ms = self.now_ms();
            if notification.expires_at_ms.is_some_and(|at| at <= now_ms)
                && !notification.has_payload
            {
                return Err(LedgerError::PayloadExpired);
            }
            if notification.payload_key_id.as_deref() != Some(key_id) {
                return Err(LedgerError::DecryptionFailed);
            }
            let row = tx_first(
                &mut *tx,
                "SELECT payload_nonce, payload_ciphertext FROM vs_notifications WHERE id = ?",
                QueryOptions::new().bind_text(notification_id.to_owned()),
            )
            .await?
            .ok_or(LedgerError::NotFound {
                entity: "notification",
            })?;
            let nonce = opt_bytes(&row, "payload_nonce")?;
            let ciphertext = opt_bytes(&row, "payload_ciphertext")?;
            match (nonce, ciphertext) {
                (Some(nonce), Some(ciphertext)) => Ok((notification, nonce, ciphertext)),
                _ => Err(LedgerError::PayloadUnavailable),
            }
        }
        .await;
        let (notification, nonce, ciphertext) = match read_result {
            Ok(parts) => parts,
            Err(error) => {
                let _ = tx.rollback_async().await;
                return Err(error);
            }
        };
        let _ = tx.rollback_async().await;
        let stored = EncryptedPayload { nonce, ciphertext };
        let plaintext = crate::crypto::decrypt_payload(
            payload_key,
            &notification.id,
            &notification.app_id,
            key_id,
            &stored,
        )?;
        // Audited access in its own transaction; fail closed.
        let mut session = self
            .pool
            .acquire_sqlite_async()
            .await
            .map_err(LedgerError::from_db)?;
        let mut audit_tx = session
            .begin_immediate_async()
            .await
            .map_err(LedgerError::from_db)?;
        let now_ms = self.now_ms();
        let audit_result = write_audit(
            &mut *audit_tx,
            AuditDraft::new("payload_decrypted", actor.to_owned())
                .notification(notification.id.clone())
                .metadata(json!({"key_id": key_id})),
            now_ms,
        )
        .await;
        match audit_result {
            Ok(()) => {
                commit_tx(audit_tx).await?;
                Ok(plaintext)
            }
            Err(error) => {
                let _ = audit_tx.rollback_async().await;
                Err(error)
            }
        }
    }
}

pub(crate) async fn load_retry_policy(
    tx: &mut (dyn Transaction<'_> + '_),
    notification_id: &str,
) -> LedgerResult<RetryPolicy> {
    let row = tx_first(
        tx,
        "SELECT retry_max_attempts, retry_base_delay_ms, retry_max_delay_ms FROM vs_notifications WHERE id = ?",
        QueryOptions::new().bind_text(notification_id.to_owned()),
    )
    .await?
    .ok_or(LedgerError::NotFound {
        entity: "notification",
    })?;
    Ok(RetryPolicy {
        max_attempts: to_u32(req_i64(&row, "retry_max_attempts")?),
        base_delay_ms: req_i64(&row, "retry_base_delay_ms")?,
        max_delay_ms: req_i64(&row, "retry_max_delay_ms")?,
    })
}
