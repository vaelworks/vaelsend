//! SQLite schema (version 1) applied through `neotales-migration-sqlite`.
//!
//! The DDL is one trusted, transactional script: notifications,
//! deliveries, attempts, rate counters, circuits, and the append-only
//! audit log. Sync rows are constrained in SQL to carry no payload
//! columns; async payload capture additionally requires nonce and
//! ciphertext together. Foreign keys cascade delivery/attempt cleanup
//! when a verified archive prune deletes a notification (audit rows are
//! deleted explicitly by the pruner, after digest verification).

use neotales_dbapi::SqlitePool;
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;

use crate::LedgerResult;
use crate::error::LedgerError;

/// Migration module name recorded in the migration ledger.
pub const MIGRATION_MODULE: &str = "vaelsend_ledger";
/// Binding fingerprint for schema v1.
pub const MIGRATION_FINGERPRINT: &str = "vaelsend-ledger/v1/vs_notifications";
/// Default migration history table for the standalone ledger module.
pub const DEFAULT_LEDGER_TABLE: &str = "vaelsend_ledger_migration_log";

/// Schema v1 DDL. Managed-object names below must list every table and
/// index created here (the migration backend rejects untracked objects).
pub const SCHEMA_V1_SQL: &str = r"
CREATE TABLE vs_notifications (
    id TEXT PRIMARY KEY,
    app_id TEXT NOT NULL,
    idempotency_key TEXT,
    request_fingerprint TEXT NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('sync', 'async')),
    status TEXT NOT NULL CHECK (status IN ('admitted','scheduled','dispatching','completed','partial','failed','unknown','dead_letter')),
    severity TEXT,
    destination_count INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    completed_at_ms INTEGER,
    scheduled_at_ms INTEGER,
    expires_at_ms INTEGER,
    payload_key_id TEXT,
    payload_nonce BLOB,
    payload_ciphertext BLOB,
    retry_max_attempts INTEGER NOT NULL,
    retry_base_delay_ms INTEGER NOT NULL,
    retry_max_delay_ms INTEGER NOT NULL,
    CHECK (length(request_fingerprint) = 64),
    CHECK (mode <> 'sync' OR (payload_ciphertext IS NULL AND payload_nonce IS NULL AND payload_key_id IS NULL)),
    CHECK ((payload_ciphertext IS NULL) = (payload_nonce IS NULL)),
    CHECK ((payload_ciphertext IS NULL) OR payload_key_id IS NOT NULL)
);
CREATE UNIQUE INDEX vs_notifications_idem_idx
    ON vs_notifications (app_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;
CREATE INDEX vs_notifications_app_created_idx
    ON vs_notifications (app_id, created_at_ms, id);
CREATE INDEX vs_notifications_status_updated_idx
    ON vs_notifications (status, updated_at_ms, id);
CREATE INDEX vs_notifications_completed_idx
    ON vs_notifications (completed_at_ms, id)
    WHERE completed_at_ms IS NOT NULL;
CREATE TABLE vs_deliveries (
    id TEXT PRIMARY KEY,
    notification_id TEXT NOT NULL REFERENCES vs_notifications(id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL,
    planned_destination TEXT NOT NULL,
    destination TEXT NOT NULL,
    driver_kind TEXT NOT NULL,
    selected_format TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending','leased','accepted','rejected','unknown','dead_letter','failed_over')),
    attempt_count INTEGER NOT NULL DEFAULT 0,
    cycle_attempt_count INTEGER NOT NULL DEFAULT 0,
    manual_replays INTEGER NOT NULL DEFAULT 0,
    failover_destination TEXT,
    failover_kind TEXT,
    failover_format TEXT,
    failover_approved_by TEXT,
    source_delivery_id TEXT,
    lease_id TEXT,
    lease_owner TEXT,
    lease_expires_at_ms INTEGER,
    next_attempt_at_ms INTEGER,
    last_attempt_at_ms INTEGER,
    last_http_status INTEGER,
    last_error_code TEXT,
    provider_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);
CREATE INDEX vs_deliveries_notification_idx
    ON vs_deliveries (notification_id, ordinal, created_at_ms, id);
CREATE INDEX vs_deliveries_due_idx
    ON vs_deliveries (status, next_attempt_at_ms, created_at_ms, id);
CREATE INDEX vs_deliveries_destination_status_idx
    ON vs_deliveries (destination, status, updated_at_ms, id);
CREATE INDEX vs_deliveries_lease_idx
    ON vs_deliveries (status, lease_expires_at_ms, id)
    WHERE status = 'leased';
CREATE TABLE vs_attempts (
    id TEXT PRIMARY KEY,
    notification_id TEXT NOT NULL REFERENCES vs_notifications(id) ON DELETE CASCADE,
    delivery_id TEXT NOT NULL REFERENCES vs_deliveries(id) ON DELETE CASCADE,
    attempt_number INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('leased','accepted','rejected','unknown')),
    worker_id TEXT NOT NULL,
    lease_id TEXT NOT NULL,
    started_at_ms INTEGER NOT NULL,
    lease_expires_at_ms INTEGER NOT NULL,
    finished_at_ms INTEGER,
    http_status INTEGER,
    error_code TEXT,
    provider_id TEXT,
    retry_after_ms INTEGER,
    UNIQUE (delivery_id, attempt_number)
);
CREATE INDEX vs_attempts_delivery_idx
    ON vs_attempts (delivery_id, attempt_number);
CREATE INDEX vs_attempts_notification_idx
    ON vs_attempts (notification_id, started_at_ms, id);
CREATE TABLE vs_rate_counters (
    scope_type TEXT NOT NULL CHECK (scope_type IN ('global','app','destination')),
    scope_id TEXT NOT NULL,
    window_start_ms INTEGER NOT NULL,
    window_ms INTEGER NOT NULL,
    charged INTEGER NOT NULL DEFAULT 0,
    updated_at_ms INTEGER NOT NULL,
    PRIMARY KEY (scope_type, scope_id, window_start_ms, window_ms)
);
CREATE INDEX vs_rate_counters_window_idx
    ON vs_rate_counters (window_start_ms, scope_type, scope_id);
CREATE TABLE vs_circuits (
    destination TEXT PRIMARY KEY,
    state TEXT NOT NULL CHECK (state IN ('closed','open','half_open')),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    opened_at_ms INTEGER,
    open_until_ms INTEGER,
    probe_delivery_id TEXT,
    probe_expires_at_ms INTEGER,
    updated_at_ms INTEGER NOT NULL
);
CREATE TABLE vs_audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    actor TEXT NOT NULL,
    notification_id TEXT,
    delivery_id TEXT,
    attempt_id TEXT,
    destination TEXT,
    created_at_ms INTEGER NOT NULL,
    detail_code TEXT,
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX vs_audit_notification_seq_idx
    ON vs_audit_events (notification_id, seq);
CREATE INDEX vs_audit_created_idx
    ON vs_audit_events (created_at_ms, seq);
";

/// Every table/index object owned by schema v1, for migration tracking.
pub const MANAGED_OBJECTS: &[&str] = &[
    "vs_notifications",
    "vs_notifications_idem_idx",
    "vs_notifications_app_created_idx",
    "vs_notifications_status_updated_idx",
    "vs_notifications_completed_idx",
    "vs_deliveries",
    "vs_deliveries_notification_idx",
    "vs_deliveries_due_idx",
    "vs_deliveries_destination_status_idx",
    "vs_deliveries_lease_idx",
    "vs_attempts",
    "vs_attempts_delivery_idx",
    "vs_attempts_notification_idx",
    "vs_rate_counters",
    "vs_rate_counters_window_idx",
    "vs_circuits",
    "vs_audit_events",
    "vs_audit_notification_seq_idx",
    "vs_audit_created_idx",
];

/// Builds the v1 migration set.
pub fn migrations() -> LedgerResult<Migrations> {
    let migration =
        Migration::new(1, "create_vaelsend_ledger_v1", SCHEMA_V1_SQL, None).map_err(|_| {
            LedgerError::configuration(
                "invalid_migration",
                "ledger migration definition is invalid",
            )
        })?;
    Migrations::new(vec![migration]).map_err(|_| {
        LedgerError::configuration("invalid_migration", "ledger migration set is invalid")
    })
}

/// Applies pending ledger migrations through any SQLite pool.
///
/// Idempotent: a second call validates history and applies nothing.
/// The history table is the standalone [`DEFAULT_LEDGER_TABLE`]; callers
/// embedding the ledger in a larger application migration ledger should
/// use [`apply_migrations_with_ledger`].
pub async fn apply_migrations(pool: &dyn SqlitePool) -> LedgerResult<()> {
    apply_migrations_with_ledger(pool, DEFAULT_LEDGER_TABLE).await
}

/// Applies pending migrations using a caller-chosen history table name
/// (a simple lowercase identifier, at most 55 bytes so the backend's
/// derived tables stay within identifier limits).
pub async fn apply_migrations_with_ledger(
    pool: &dyn SqlitePool,
    ledger_table: &str,
) -> LedgerResult<()> {
    let backend = SqliteBackend::new(ledger_table, 5_000).map_err(|_| {
        LedgerError::configuration(
            "invalid_migration_ledger",
            "migration ledger table name is invalid",
        )
    })?;
    let set = migrations()?;
    backend
        .up_with_pool(
            pool,
            MIGRATION_MODULE,
            &set,
            MIGRATION_FINGERPRINT,
            MANAGED_OBJECTS,
        )
        .await
        .map_err(|_| LedgerError::Database { kind: None })
}
