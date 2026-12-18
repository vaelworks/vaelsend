//! Durable [`AdminStore`] adapter backed by `vaelsend-ledger` + SQLite.
//!
//! This is the production-shaped adapter the admin API was waiting for;
//! it is wired explicitly by embedders (and, later, by the delivery
//! runtime branch) via [`LedgerAdminStore::new`] /
//! [`LedgerAdminStore::from_ledger_and_destinations`] — there is no
//! separate storage path and no second runtime here: the adapter wraps
//! a **shared** [`Ledger`] and uses its pool.
//!
//! - **History / queue / timeline / replay** come from ledger APIs
//!   (see `vaelsend-ledger`'s `admin_queries` helpers): deliveries
//!   become history rows (one per destination delivery, timeline from
//!   the notification's audit sequence) or queue rows (pending/leased/
//!   dead-letter deliveries). Replay delegates to the ledger's audited
//!   manual replay, which by ledger semantics only accepts dead-letter
//!   async deliveries with a retained payload — `unknown` deliveries
//!   must be reconciled first, sync deliveries have nothing to replay —
//!   and writes the console's admin audit record in the *same*
//!   transaction.
//! - **Settings** (providers, destinations, templates, retention)
//!   persist in `vs_admin_*` SQLite tables created through
//!   `neotales-migration-sqlite` on the ledger's own pool. Every
//!   settings mutation updates its row and inserts the admin audit
//!   row (into the ledger's append-only `vs_audit_events`) in one
//!   immediate transaction: both land or neither does.
//! - **Seeding** (first construction only, idempotent): providers and
//!   destinations are derived from the operator's preconfigured TOML
//!   destinations (names/kinds only — URLs and header values are never
//!   read), plus one editable sample template (`Sample: Deploy
//!   finished` — clearly labelled starter content, not real data;
//!   pre-existing unmodified sample rows are relabelled on
//!   construction) and disabled-by-default retention.
//!   Destination names on update must stay within that operator-
//!   preconfigured set, and protected references must map to
//!   preconfigured names: `credential_ref` is `vault:providers/<kind>`
//!   (or `<kind>-…`, or the row's existing ref), `routing_ref` is
//!   `vault:destinations/<destination-name>` (or `<name>-…`, or the
//!   existing ref), and an enabled `archive_ref` lives under
//!   `vault:archives/`. References are names only — nothing here
//!   resolves them to URLs or secrets.
//! - **Runtime-facing reads:** [`LedgerAdminStore::destination_enabled`]
//!   and [`LedgerAdminStore::provider_enabled`] expose the persisted
//!   enabled state, and the trait's `retention()` exposes the persisted
//!   retention config, for the later delivery-runtime wiring (which
//!   owns admission/dispatch/audit-sink integration; this adapter
//!   deliberately does not dispatch or record admissions).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use neotales_dbapi::{DbType, QueryOptions, Row, RowLimit, SqlitePool, Transaction};
use neotales_migration::{Migration, Migrations};
use neotales_migration_sqlite::SqliteBackend;
use vaelsend_core::{DestinationConfig, DriverKind, Severity, is_valid_destination_name};
use vaelsend_ledger::{
    AdminAuditInsert, AdminAuditListQuery, AdminDeliveryListQuery, Ledger, LedgerError,
};

use crate::admin_store::{
    AdminAuditQuery, AdminDestinationQuery, AdminProviderQuery, AdminStore, AdminStoreError,
    AdminWindow, AuditRecord, DestinationRecord, DestinationScope, DestinationUpdate,
    HistoryRecord, HistoryStatus, ProviderRecord, ProviderUpdate, QueueRecord, QueueStatus,
    RetentionRecord, RetentionUpdate, TemplateFormat, TemplateRecord, TemplateUpdate,
    TimelineRecord,
};
use crate::auth::AdminRole;

const ADMIN_MIGRATION_MODULE: &str = "vaelsend_admin";
const ADMIN_MIGRATION_FINGERPRINT: &str = "vaelsend-admin/v1/vs_admin_providers";
const DEFAULT_ADMIN_MIGRATION_TABLE: &str = "vaelsend_admin_migration_log";

const ADMIN_SCHEMA_V1_SQL: &str = r"
CREATE TABLE vs_admin_providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,
    credential_ref TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    updated_at_ms INTEGER
);
CREATE TABLE vs_admin_destinations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    provider_id TEXT NOT NULL REFERENCES vs_admin_providers(id),
    routing_ref TEXT NOT NULL,
    enabled INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    updated_at_ms INTEGER
);
CREATE INDEX vs_admin_destinations_provider_idx
    ON vs_admin_destinations (provider_id);
CREATE TABLE vs_admin_templates (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    format TEXT NOT NULL,
    subject TEXT,
    body TEXT NOT NULL,
    variables_json TEXT NOT NULL,
    updated_at_ms INTEGER
);
CREATE TABLE vs_admin_retention (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    history_retention_days INTEGER NOT NULL,
    audit_retention_days INTEGER NOT NULL,
    archive_enabled INTEGER NOT NULL CHECK (archive_enabled IN (0, 1)),
    archive_ref TEXT NOT NULL,
    updated_at_ms INTEGER
);
";

const ADMIN_MANAGED_OBJECTS: &[&str] = &[
    "vs_admin_providers",
    "vs_admin_destinations",
    "vs_admin_destinations_provider_idx",
    "vs_admin_templates",
    "vs_admin_retention",
];

/// Event types in the ledger audit log that represent admin-console
/// actions (as opposed to delivery-lifecycle events).
const ADMIN_AUDIT_EVENT_TYPES: [&str; 5] = [
    "queue_replay",
    "provider_update",
    "destination_update",
    "template_update",
    "retention_update",
];

fn unavailable() -> AdminStoreError {
    AdminStoreError::unavailable()
}

fn map_ledger_error(error: &LedgerError) -> AdminStoreError {
    match error {
        LedgerError::NotFound { .. } => AdminStoreError::not_found(),
        LedgerError::InvalidTransition { .. }
        | LedgerError::LeaseLost
        | LedgerError::AmbiguousOutcome
        | LedgerError::PayloadUnavailable
        | LedgerError::PayloadExpired
        | LedgerError::IdempotencyConflict { .. } => AdminStoreError::conflict(),
        LedgerError::Validation { .. } => AdminStoreError::invalid("store"),
        _ => AdminStoreError::unavailable(),
    }
}

fn ms_to_time(ms: i64) -> SystemTime {
    if ms <= 0 {
        UNIX_EPOCH
    } else {
        UNIX_EPOCH + Duration::from_millis(ms.cast_unsigned())
    }
}

fn time_to_ms(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |duration| {
        i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
    })
}

async fn tx_exec(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
) -> Result<u64, AdminStoreError> {
    tx.execute_async(sql, options)
        .await
        .map_err(|_| unavailable())
}

async fn tx_all(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
    rows: usize,
) -> Result<Vec<Row>, AdminStoreError> {
    let limit = RowLimit::new(rows.max(1), 4 * 1024 * 1024).map_err(|_| unavailable())?;
    tx.fetch_all_async(sql, options.limit(limit))
        .await
        .map_err(|_| unavailable())
}

async fn tx_first(
    tx: &mut (dyn Transaction<'_> + '_),
    sql: &str,
    options: QueryOptions,
) -> Result<Option<Row>, AdminStoreError> {
    Ok(tx_all(tx, sql, options, 1).await?.into_iter().next())
}

fn req_text(row: &Row, name: &str) -> Result<String, AdminStoreError> {
    row.read::<String>(name).map_err(|_| unavailable())
}

fn opt_text(row: &Row, name: &str) -> Result<Option<String>, AdminStoreError> {
    row.read::<Option<String>>(name).map_err(|_| unavailable())
}

fn req_i64(row: &Row, name: &str) -> Result<i64, AdminStoreError> {
    row.read::<i64>(name).map_err(|_| unavailable())
}

fn opt_i64(row: &Row, name: &str) -> Result<Option<i64>, AdminStoreError> {
    row.read::<Option<i64>>(name).map_err(|_| unavailable())
}

fn bind_opt_text(options: QueryOptions, value: Option<&str>) -> QueryOptions {
    match value {
        Some(text) => options.bind_text(text.to_owned()),
        None => options.bind_null(DbType::Text),
    }
}

fn placeholders(count: usize) -> String {
    (0..count).map(|_| "?").collect::<Vec<_>>().join(", ")
}

async fn apply_admin_migrations(
    pool: &Arc<dyn SqlitePool>,
    migration_table: &str,
) -> Result<(), AdminStoreError> {
    let backend = SqliteBackend::new(migration_table, 5_000).map_err(|_| unavailable())?;
    let migration = Migration::new(1, "create_vaelsend_admin_v1", ADMIN_SCHEMA_V1_SQL, None)
        .map_err(|_| unavailable())?;
    let set = Migrations::new(vec![migration]).map_err(|_| unavailable())?;
    backend
        .up_with_pool(
            pool.as_ref(),
            ADMIN_MIGRATION_MODULE,
            &set,
            ADMIN_MIGRATION_FINGERPRINT,
            ADMIN_MANAGED_OBJECTS,
        )
        .await
        .map_err(|_| unavailable())
}

const PROVIDER_SELECT: &str =
    "SELECT id, name, kind, credential_ref, enabled, updated_at_ms FROM vs_admin_providers";
const DESTINATION_SELECT: &str = "SELECT id, name, kind, provider_id, routing_ref, enabled, updated_at_ms FROM vs_admin_destinations";
const TEMPLATE_SELECT: &str =
    "SELECT id, name, format, subject, body, variables_json, updated_at_ms FROM vs_admin_templates";
const RETENTION_SELECT: &str = "SELECT id, history_retention_days, audit_retention_days, archive_enabled, archive_ref, updated_at_ms FROM vs_admin_retention";

fn provider_from_row(row: &Row) -> Result<ProviderRecord, AdminStoreError> {
    Ok(ProviderRecord {
        id: req_text(row, "id")?,
        name: req_text(row, "name")?,
        kind: DriverKind::parse(&req_text(row, "kind")?).ok_or_else(unavailable)?,
        credential_ref: req_text(row, "credential_ref")?,
        enabled: req_i64(row, "enabled")? != 0,
        updated_at: opt_i64(row, "updated_at_ms")?.map(ms_to_time),
    })
}

fn destination_from_row(row: &Row) -> Result<DestinationRecord, AdminStoreError> {
    Ok(DestinationRecord {
        id: req_text(row, "id")?,
        name: req_text(row, "name")?,
        kind: DriverKind::parse(&req_text(row, "kind")?).ok_or_else(unavailable)?,
        provider_id: req_text(row, "provider_id")?,
        routing_ref: req_text(row, "routing_ref")?,
        enabled: req_i64(row, "enabled")? != 0,
        updated_at: opt_i64(row, "updated_at_ms")?.map(ms_to_time),
    })
}

fn template_from_row(row: &Row) -> Result<TemplateRecord, AdminStoreError> {
    let variables_raw = req_text(row, "variables_json")?;
    let variables: Vec<String> = serde_json::from_str(&variables_raw).map_err(|_| unavailable())?;
    Ok(TemplateRecord {
        id: req_text(row, "id")?,
        name: req_text(row, "name")?,
        format: TemplateFormat::parse(&req_text(row, "format")?).ok_or_else(unavailable)?,
        subject: opt_text(row, "subject")?,
        body: req_text(row, "body")?,
        variables,
        updated_at: opt_i64(row, "updated_at_ms")?.map(ms_to_time),
    })
}

fn retention_from_row(row: &Row) -> Result<RetentionRecord, AdminStoreError> {
    Ok(RetentionRecord {
        history_retention_days: u32::try_from(req_i64(row, "history_retention_days")?)
            .map_err(|_| unavailable())?,
        audit_retention_days: u32::try_from(req_i64(row, "audit_retention_days")?)
            .map_err(|_| unavailable())?,
        archive_enabled: req_i64(row, "archive_enabled")? != 0,
        archive_ref: req_text(row, "archive_ref")?,
        updated_at: opt_i64(row, "updated_at_ms")?.map(ms_to_time),
    })
}

/// One operator-preconfigured destination to seed admin settings from:
/// a name and driver kind only (never a URL or headers).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperatorDestinationSeed {
    /// Configured destination name.
    pub name: String,
    /// Driver kind.
    pub kind: DriverKind,
}

impl OperatorDestinationSeed {
    /// Creates a seed from a destination name and driver kind.
    #[must_use]
    pub fn new(name: impl Into<String>, kind: DriverKind) -> Self {
        Self {
            name: name.into(),
            kind,
        }
    }
}

impl From<&DestinationConfig> for OperatorDestinationSeed {
    fn from(config: &DestinationConfig) -> Self {
        // Name/kind only: the configured URL and header values are
        // never read into admin settings.
        Self {
            name: config.name().to_owned(),
            kind: config.kind(),
        }
    }
}

/// Configuration for [`LedgerAdminStore`]: the operator-preconfigured
/// destinations to seed/reference, and the admin migration history
/// table name. There is deliberately **no storage path** here — the
/// store shares the caller's [`Ledger`] pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerAdminStoreConfig {
    /// Operator-preconfigured destinations (seed source and the only
    /// names destination updates may use).
    pub operator_destinations: Vec<OperatorDestinationSeed>,
    /// Migration history table for the admin settings schema.
    pub admin_migration_ledger_table: String,
}

impl Default for LedgerAdminStoreConfig {
    fn default() -> Self {
        Self {
            operator_destinations: Vec::new(),
            admin_migration_ledger_table: DEFAULT_ADMIN_MIGRATION_TABLE.to_owned(),
        }
    }
}

impl LedgerAdminStoreConfig {
    /// Builds a config seeding from validated operator destinations.
    #[must_use]
    pub fn from_destinations(destinations: &[DestinationConfig]) -> Self {
        Self {
            operator_destinations: destinations
                .iter()
                .map(OperatorDestinationSeed::from)
                .collect(),
            admin_migration_ledger_table: DEFAULT_ADMIN_MIGRATION_TABLE.to_owned(),
        }
    }
}

/// The durable [`AdminStore`] adapter over a shared [`Ledger`]. See the
/// module docs for the semantics each method provides.
pub struct LedgerAdminStore {
    ledger: Arc<Ledger>,
    configured_destinations: HashSet<String>,
    seeds: Vec<OperatorDestinationSeed>,
}

fn sample_template() -> TemplateRecord {
    TemplateRecord {
        id: "tpl-deploy".to_owned(),
        // Clearly labelled starter content, not real data: operators
        // edit or replace this sample template as needed.
        name: "Sample: Deploy finished".to_owned(),
        format: TemplateFormat::Card,
        subject: None,
        body: "Build {{build}} is live in {{environment}}.\nSeverity: {{severity}}".to_owned(),
        variables: vec![
            "build".to_owned(),
            "environment".to_owned(),
            "severity".to_owned(),
        ],
        updated_at: None,
    }
}

/// Seeds the sample template when the table is empty, and relabels a
/// pre-existing *unmodified* sample row seeded by an older build (same
/// id/format/subject/body/variables) so the starter template is clearly
/// marked as a sample. Edited rows (any field differs) are untouched.
async fn seed_sample_template(
    tx: &mut (dyn Transaction<'_> + '_),
    now_ms: i64,
    template_count: i64,
) -> Result<(), AdminStoreError> {
    let sample = sample_template();
    let variables_json = serde_json::to_string(&sample.variables).map_err(|_| unavailable())?;
    if template_count == 0 {
        tx_exec(
            tx,
            "INSERT INTO vs_admin_templates (id, name, format, subject, body, variables_json, updated_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?)",
            bind_opt_text(
                QueryOptions::new()
                    .bind_text(sample.id.clone())
                    .bind_text(sample.name.clone())
                    .bind_text(sample.format.as_str()),
                sample.subject.as_deref(),
            )
            .bind_text(sample.body.clone())
            .bind_text(variables_json.clone())
            .bind_i64(now_ms),
        )
        .await?;
    }
    tx_exec(
        tx,
        "UPDATE vs_admin_templates SET name = ? WHERE id = ? AND name = 'Deploy finished' AND format = 'card' AND subject IS NULL AND body = ? AND variables_json = ?",
        QueryOptions::new()
            .bind_text(sample.name.clone())
            .bind_text(sample.id.clone())
            .bind_text(sample.body.clone())
            .bind_text(variables_json),
    )
    .await?;
    Ok(())
}

fn valid_migration_table(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 55
        && value.is_ascii()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
}

impl LedgerAdminStore {
    /// Wraps a shared [`Ledger`], applies the admin settings migration
    /// on its pool, and seeds defaults (idempotently; existing rows are
    /// never overwritten). Returns the store ready to share as
    /// `Arc<dyn AdminStore>` (for example via
    /// `AdminStoreHandle::from_shared`, or coerced into
    /// `build_*_with_admin_store`).
    pub async fn new(
        ledger: Arc<Ledger>,
        config: LedgerAdminStoreConfig,
    ) -> Result<Arc<Self>, AdminStoreError> {
        if !valid_migration_table(&config.admin_migration_ledger_table) {
            return Err(AdminStoreError::invalid("admin_migration_ledger_table"));
        }
        let mut configured = HashSet::new();
        for seed in &config.operator_destinations {
            if !is_valid_destination_name(&seed.name) || !configured.insert(seed.name.clone()) {
                return Err(AdminStoreError::invalid("operator_destinations"));
            }
        }
        apply_admin_migrations(ledger.pool(), &config.admin_migration_ledger_table).await?;
        let store = Arc::new(Self {
            ledger,
            configured_destinations: configured,
            seeds: config.operator_destinations,
        });
        store.seed_defaults().await?;
        Ok(store)
    }

    /// Convenience constructor seeding from validated operator
    /// destinations (names/kinds only).
    pub async fn from_ledger_and_destinations(
        ledger: Arc<Ledger>,
        destinations: &[DestinationConfig],
    ) -> Result<Arc<Self>, AdminStoreError> {
        Self::new(
            ledger,
            LedgerAdminStoreConfig::from_destinations(destinations),
        )
        .await
    }

    /// Returns the shared ledger this adapter wraps.
    #[must_use]
    pub fn ledger(&self) -> &Arc<Ledger> {
        &self.ledger
    }

    /// Whether the named configured destination is enabled in admin
    /// settings (`None` when no such destination record exists). For
    /// the later delivery-runtime wiring to consult before dispatch.
    pub async fn destination_enabled(&self, name: &str) -> Result<Option<bool>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result = tx_first(
            &mut *tx,
            "SELECT enabled FROM vs_admin_destinations WHERE name = ?",
            QueryOptions::new().bind_text(name.to_owned()),
        )
        .await;
        let _ = tx.rollback_async().await;
        Ok(result?
            .map(|row| req_i64(&row, "enabled"))
            .transpose()?
            .map(|v| v != 0))
    }

    /// Whether the named provider is enabled in admin settings
    /// (`None` when no such provider record exists). For the later
    /// delivery-runtime wiring.
    pub async fn provider_enabled(&self, id: &str) -> Result<Option<bool>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result = tx_first(
            &mut *tx,
            "SELECT enabled FROM vs_admin_providers WHERE id = ?",
            QueryOptions::new().bind_text(id.to_owned()),
        )
        .await;
        let _ = tx.rollback_async().await;
        Ok(result?
            .map(|row| req_i64(&row, "enabled"))
            .transpose()?
            .map(|v| v != 0))
    }

    async fn seed_defaults(&self) -> Result<(), AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<(), AdminStoreError> = async {
            let now_ms = self.ledger.config().now_ms();
            tx_exec(
                &mut *tx,
                "INSERT OR IGNORE INTO vs_admin_retention (id, history_retention_days, audit_retention_days, archive_enabled, archive_ref, updated_at_ms) VALUES (1, 30, 180, 0, '', ?)",
                QueryOptions::new().bind_i64(now_ms),
            )
            .await?;
            let mut seen_kinds: HashSet<DriverKind> = HashSet::new();
            for seed in &self.seeds {
                if seen_kinds.insert(seed.kind) {
                    tx_exec(
                        &mut *tx,
                        "INSERT OR IGNORE INTO vs_admin_providers (id, name, kind, credential_ref, enabled, updated_at_ms) VALUES (?, ?, ?, ?, 1, ?)",
                        QueryOptions::new()
                            .bind_text(format!("prov-{}", seed.kind.as_str()))
                            .bind_text(format!("{} provider", seed.kind.as_str()))
                            .bind_text(seed.kind.as_str())
                            .bind_text(format!("vault:providers/{}", seed.kind.as_str()))
                            .bind_i64(now_ms),
                    )
                    .await?;
                }
            }
            for seed in &self.seeds {
                tx_exec(
                    &mut *tx,
                    "INSERT OR IGNORE INTO vs_admin_destinations (id, name, kind, provider_id, routing_ref, enabled, updated_at_ms) VALUES (?, ?, ?, ?, ?, 1, ?)",
                    QueryOptions::new()
                        .bind_text(format!("dest-{}", seed.name))
                        .bind_text(seed.name.clone())
                        .bind_text(seed.kind.as_str())
                        .bind_text(format!("prov-{}", seed.kind.as_str()))
                        .bind_text(format!("vault:destinations/{}", seed.name))
                        .bind_i64(now_ms),
                )
                .await?;
            }
            let count_row = tx_first(
                &mut *tx,
                "SELECT COUNT(*) AS c FROM vs_admin_templates",
                QueryOptions::new(),
            )
            .await?;
            let count = count_row
                .as_ref()
                .map(|row| req_i64(row, "c"))
                .transpose()?
                .unwrap_or(0);
            seed_sample_template(&mut *tx, now_ms, count).await?;
            Ok(())
        }
        .await;
        match result {
            Ok(()) => tx.commit_async().await.map_err(|_| unavailable()),
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn insert_admin_audit(
        tx: &mut (dyn Transaction<'_> + '_),
        audit: &AuditRecord,
        event_type: &str,
        destination: Option<&str>,
    ) -> Result<(), AdminStoreError> {
        let metadata = serde_json::json!({
            "admin_action": audit.action,
            "target": audit.target,
            "role": audit.role.as_str(),
            "detail": audit.detail,
        });
        let mut options = QueryOptions::new()
            .bind_text(event_type.to_owned())
            .bind_text(audit.actor.clone());
        options = bind_opt_text(options, destination);
        options = options
            .bind_i64(time_to_ms(audit.at))
            .bind_text(audit.action.clone())
            .bind_text(metadata.to_string());
        tx_exec(
            tx,
            "INSERT INTO vs_audit_events (event_type, actor, notification_id, delivery_id, attempt_id, destination, created_at_ms, detail_code, metadata_json) VALUES (?, ?, NULL, NULL, NULL, ?, ?, ?, ?)",
            options,
        )
        .await?;
        Ok(())
    }

    fn scope_destinations(scope: &DestinationScope) -> Option<Vec<String>> {
        match scope {
            DestinationScope::All => None,
            DestinationScope::Only(names) => Some(names.clone()),
        }
    }

    async fn list_history_inner(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<HistoryRecord>, AdminStoreError> {
        let pairs = self
            .ledger
            .list_deliveries_admin(&AdminDeliveryListQuery {
                statuses: vec![
                    vaelsend_ledger::DeliveryStatus::Pending,
                    vaelsend_ledger::DeliveryStatus::Leased,
                    vaelsend_ledger::DeliveryStatus::Accepted,
                    vaelsend_ledger::DeliveryStatus::Rejected,
                    vaelsend_ledger::DeliveryStatus::Unknown,
                    vaelsend_ledger::DeliveryStatus::DeadLetter,
                ],
                destinations: Self::scope_destinations(&query.scope),
                limit: query.window.limit,
                offset: query.window.offset,
            })
            .await
            .map_err(|error| map_ledger_error(&error))?;
        let mut timeline_cache: HashMap<String, Vec<vaelsend_ledger::TimelineEntry>> =
            HashMap::new();
        let mut out = Vec::with_capacity(pairs.len());
        for (notification, delivery) in &pairs {
            if !timeline_cache.contains_key(&notification.id) {
                let entries = self
                    .ledger
                    .timeline(&notification.id, 100)
                    .await
                    .map_err(|error| map_ledger_error(&error))?;
                timeline_cache.insert(notification.id.clone(), entries);
            }
            let timeline = timeline_cache[&notification.id]
                .iter()
                .filter(|entry| {
                    entry.delivery_id.is_none()
                        || entry.delivery_id.as_deref() == Some(delivery.id.as_str())
                })
                .map(|entry| TimelineRecord {
                    at: ms_to_time(entry.created_at_ms),
                    event: entry.event_type.clone(),
                    detail: entry.detail_code.clone().or_else(|| {
                        entry
                            .metadata
                            .get("reason")
                            .and_then(serde_json::Value::as_str)
                            .map(ToOwned::to_owned)
                    }),
                })
                .collect::<Vec<_>>();
            out.push(HistoryRecord {
                id: delivery.id.clone(),
                created_at: ms_to_time(notification.created_at_ms),
                destination: delivery.destination.clone(),
                destination_kind: DriverKind::parse(&delivery.driver_kind)
                    .ok_or_else(unavailable)?,
                // Sync ledger rows are metadata-only: no title is stored.
                title: String::new(),
                severity: notification
                    .severity
                    .as_deref()
                    .and_then(Severity::parse)
                    .unwrap_or(Severity::Info),
                status: match delivery.status {
                    vaelsend_ledger::DeliveryStatus::Accepted => HistoryStatus::Accepted,
                    vaelsend_ledger::DeliveryStatus::Rejected
                    | vaelsend_ledger::DeliveryStatus::DeadLetter => HistoryStatus::Rejected,
                    vaelsend_ledger::DeliveryStatus::Unknown => HistoryStatus::Unknown,
                    vaelsend_ledger::DeliveryStatus::Pending
                    | vaelsend_ledger::DeliveryStatus::Leased
                    | vaelsend_ledger::DeliveryStatus::FailedOver => HistoryStatus::Queued,
                },
                selected_format: delivery.selected_format.clone(),
                http_status: delivery.last_http_status,
                error_code: delivery.last_error_code.clone(),
                tags: Vec::new(),
                attempts: delivery.attempt_count,
                timeline,
            });
        }
        Ok(out)
    }

    async fn list_queue_inner(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<QueueRecord>, AdminStoreError> {
        let pairs = self
            .ledger
            .list_deliveries_admin(&AdminDeliveryListQuery {
                statuses: vec![
                    vaelsend_ledger::DeliveryStatus::Pending,
                    vaelsend_ledger::DeliveryStatus::Leased,
                    vaelsend_ledger::DeliveryStatus::DeadLetter,
                ],
                destinations: Self::scope_destinations(&query.scope),
                limit: query.window.limit,
                offset: query.window.offset,
            })
            .await
            .map_err(|error| map_ledger_error(&error))?;
        pairs
            .iter()
            .map(|(notification, delivery)| Ok(queue_record(notification, delivery)))
            .collect()
    }

    async fn queue_item_inner(&self, id: &str) -> Result<Option<QueueRecord>, AdminStoreError> {
        let delivery = match self.ledger.get_delivery(id).await {
            Ok(delivery) => delivery,
            Err(LedgerError::NotFound { .. }) => return Ok(None),
            Err(error) => return Err(map_ledger_error(&error)),
        };
        let notification = self
            .ledger
            .get_notification(&delivery.notification_id)
            .await
            .map_err(|error| map_ledger_error(&error))?;
        Ok(Some(queue_record(&notification, &delivery)))
    }

    /// Combined dispatch readiness: the destination record exists and
    /// both it and its provider are enabled (`None` when no such
    /// destination record exists).
    async fn destination_ready_option(&self, name: &str) -> Result<Option<bool>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result = tx_first(
            &mut *tx,
            "SELECT d.enabled AS dest_enabled, p.enabled AS prov_enabled FROM vs_admin_destinations d JOIN vs_admin_providers p ON p.id = d.provider_id WHERE d.name = ?",
            QueryOptions::new().bind_text(name.to_owned()),
        )
        .await;
        let _ = tx.rollback_async().await;
        match result? {
            Some(row) => Ok(Some(
                req_i64(&row, "dest_enabled")? != 0 && req_i64(&row, "prov_enabled")? != 0,
            )),
            None => Ok(None),
        }
    }

    async fn replay_inner(
        &self,
        id: &str,
        _at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<QueueRecord, AdminStoreError> {
        // Enabled-state gate before any ledger transition: a disabled
        // destination/provider can never be replayed into the worker.
        let existing = self
            .ledger
            .get_delivery(id)
            .await
            .map_err(|error| map_ledger_error(&error))?;
        if self.destination_ready_option(&existing.destination).await? != Some(true) {
            return Err(AdminStoreError::forbidden());
        }
        let reason = audit
            .detail
            .clone()
            .unwrap_or_else(|| "Manual replay confirmed by operator".to_owned());
        let extra = AdminAuditInsert {
            event_type: "queue_replay".to_owned(),
            actor: audit.actor.clone(),
            detail_code: Some(audit.action.clone()),
            metadata: serde_json::json!({
                "admin_action": audit.action,
                "target": audit.target,
                "role": audit.role.as_str(),
                "detail": audit.detail,
            }),
        };
        let delivery = self
            .ledger
            .manual_replay_audited(id, &audit.actor, &reason, Some(&extra))
            .await
            .map_err(|error| map_ledger_error(&error))?;
        let notification = self
            .ledger
            .get_notification(&delivery.notification_id)
            .await
            .map_err(|error| map_ledger_error(&error))?;
        Ok(queue_record(&notification, &delivery))
    }

    async fn list_providers_inner(
        &self,
        query: &AdminProviderQuery,
    ) -> Result<Vec<ProviderRecord>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<Vec<ProviderRecord>, AdminStoreError> = async {
            let destinations = Self::scope_destinations(&query.scope);
            let (sql, options) = match &destinations {
                None => (
                    format!(
                        "{PROVIDER_SELECT} ORDER BY id ASC LIMIT ? OFFSET ?"
                    ),
                    QueryOptions::new(),
                ),
                Some(names) => {
                    if names.is_empty() {
                        return Ok(Vec::new());
                    }
                    let mut options = QueryOptions::new();
                    for name in names {
                        options = options.bind_text(name.clone());
                    }
                    (
                        format!(
                            "{PROVIDER_SELECT} WHERE id IN (SELECT provider_id FROM vs_admin_destinations WHERE name IN ({})) ORDER BY id ASC LIMIT ? OFFSET ?",
                            placeholders(names.len())
                        ),
                        options,
                    )
                }
            };
            let options = options
                .bind_i64(i64::try_from(query.window.limit).unwrap_or(i64::MAX))
                .bind_i64(i64::try_from(query.window.offset).unwrap_or(i64::MAX));
            let rows = tx_all(&mut *tx, &sql, options, query.window.limit).await?;
            rows.iter().map(provider_from_row).collect()
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    async fn provider_item_inner(
        &self,
        id: &str,
    ) -> Result<Option<ProviderRecord>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result = tx_first(
            &mut *tx,
            &format!("{PROVIDER_SELECT} WHERE id = ?"),
            QueryOptions::new().bind_text(id.to_owned()),
        )
        .await;
        let _ = tx.rollback_async().await;
        match result? {
            Some(row) => Ok(Some(provider_from_row(&row)?)),
            None => Ok(None),
        }
    }

    async fn update_provider_inner(
        &self,
        id: &str,
        update: &ProviderUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<ProviderRecord, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<ProviderRecord, AdminStoreError> = async {
            let existing_row = tx_first(
                &mut *tx,
                &format!("{PROVIDER_SELECT} WHERE id = ?"),
                QueryOptions::new().bind_text(id.to_owned()),
            )
            .await?;
            let Some(existing_row) = existing_row else {
                return Err(AdminStoreError::not_found());
            };
            let existing = provider_from_row(&existing_row)?;
            if !credential_ref_allowed(update, &existing) {
                return Err(AdminStoreError::invalid("credential_ref"));
            }
            tx_exec(
                &mut *tx,
                "UPDATE vs_admin_providers SET name = ?, kind = ?, credential_ref = ?, enabled = ?, updated_at_ms = ? WHERE id = ?",
                QueryOptions::new()
                    .bind_text(update.name.clone())
                    .bind_text(update.kind.as_str())
                    .bind_text(update.credential_ref.clone())
                    .bind_i64(i64::from(update.enabled))
                    .bind_i64(time_to_ms(at))
                    .bind_text(id.to_owned()),
            )
            .await?;
            Self::insert_admin_audit(&mut *tx, audit, "provider_update", None).await?;
            Ok(ProviderRecord {
                id: id.to_owned(),
                name: update.name.clone(),
                kind: update.kind,
                credential_ref: update.credential_ref.clone(),
                enabled: update.enabled,
                updated_at: Some(at),
            })
        }
        .await;
        match result {
            Ok(record) => {
                tx.commit_async().await.map_err(|_| unavailable())?;
                Ok(record)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn list_destinations_inner(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<DestinationRecord>, AdminStoreError> {
        let destinations = Self::scope_destinations(&query.scope);
        if let Some(names) = &destinations
            && names.is_empty()
        {
            return Ok(Vec::new());
        }
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<Vec<DestinationRecord>, AdminStoreError> = async {
            let (sql, mut options) = match &destinations {
                None => (
                    format!("{DESTINATION_SELECT} ORDER BY name ASC, id ASC LIMIT ? OFFSET ?"),
                    QueryOptions::new(),
                ),
                Some(names) => {
                    let mut options = QueryOptions::new();
                    for name in names {
                        options = options.bind_text(name.clone());
                    }
                    (
                        format!(
                            "{DESTINATION_SELECT} WHERE name IN ({}) ORDER BY name ASC, id ASC LIMIT ? OFFSET ?",
                            placeholders(names.len())
                        ),
                        options,
                    )
                }
            };
            options = options
                .bind_i64(i64::try_from(query.window.limit).unwrap_or(i64::MAX))
                .bind_i64(i64::try_from(query.window.offset).unwrap_or(i64::MAX));
            let rows = tx_all(&mut *tx, &sql, options, query.window.limit).await?;
            rows.iter().map(destination_from_row).collect()
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    async fn update_destination_inner(
        &self,
        id: &str,
        update: &DestinationUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<DestinationRecord, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<DestinationRecord, AdminStoreError> = async {
            let existing_row = tx_first(
                &mut *tx,
                &format!("{DESTINATION_SELECT} WHERE id = ?"),
                QueryOptions::new().bind_text(id.to_owned()),
            )
            .await?;
            let Some(existing_row) = existing_row else {
                return Err(AdminStoreError::not_found());
            };
            let existing = destination_from_row(&existing_row)?;
            if !self.configured_destinations.contains(&update.name) {
                return Err(AdminStoreError::invalid("name"));
            }
            if !routing_ref_allowed(update, &existing) {
                return Err(AdminStoreError::invalid("routing_ref"));
            }
            let provider_row = tx_first(
                &mut *tx,
                &format!("{PROVIDER_SELECT} WHERE id = ?"),
                QueryOptions::new().bind_text(update.provider_id.clone()),
            )
            .await?;
            if provider_row.is_none() {
                return Err(AdminStoreError::invalid("provider_id"));
            }
            let duplicate = tx_first(
                &mut *tx,
                "SELECT id FROM vs_admin_destinations WHERE name = ? AND id <> ?",
                QueryOptions::new()
                    .bind_text(update.name.clone())
                    .bind_text(id.to_owned()),
            )
            .await?;
            if duplicate.is_some() {
                return Err(AdminStoreError::conflict());
            }
            tx_exec(
                &mut *tx,
                "UPDATE vs_admin_destinations SET name = ?, kind = ?, provider_id = ?, routing_ref = ?, enabled = ?, updated_at_ms = ? WHERE id = ?",
                QueryOptions::new()
                    .bind_text(update.name.clone())
                    .bind_text(update.kind.as_str())
                    .bind_text(update.provider_id.clone())
                    .bind_text(update.routing_ref.clone())
                    .bind_i64(i64::from(update.enabled))
                    .bind_i64(time_to_ms(at))
                    .bind_text(id.to_owned()),
            )
            .await?;
            Self::insert_admin_audit(
                &mut *tx,
                audit,
                "destination_update",
                Some(&update.name),
            )
            .await?;
            Ok(DestinationRecord {
                id: id.to_owned(),
                name: update.name.clone(),
                kind: update.kind,
                provider_id: update.provider_id.clone(),
                routing_ref: update.routing_ref.clone(),
                enabled: update.enabled,
                updated_at: Some(at),
            })
        }
        .await;
        match result {
            Ok(record) => {
                tx.commit_async().await.map_err(|_| unavailable())?;
                Ok(record)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn list_templates_inner(
        &self,
        window: &AdminWindow,
    ) -> Result<Vec<TemplateRecord>, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<Vec<TemplateRecord>, AdminStoreError> = async {
            let rows = tx_all(
                &mut *tx,
                &format!("{TEMPLATE_SELECT} ORDER BY id ASC LIMIT ? OFFSET ?"),
                QueryOptions::new()
                    .bind_i64(i64::try_from(window.limit).unwrap_or(i64::MAX))
                    .bind_i64(i64::try_from(window.offset).unwrap_or(i64::MAX)),
                window.limit,
            )
            .await?;
            rows.iter().map(template_from_row).collect()
        }
        .await;
        let _ = tx.rollback_async().await;
        result
    }

    async fn update_template_inner(
        &self,
        id: &str,
        update: &TemplateUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<TemplateRecord, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<TemplateRecord, AdminStoreError> = async {
            let existing = tx_first(
                &mut *tx,
                "SELECT id FROM vs_admin_templates WHERE id = ?",
                QueryOptions::new().bind_text(id.to_owned()),
            )
            .await?;
            if existing.is_none() {
                return Err(AdminStoreError::not_found());
            }
            let variables_json =
                serde_json::to_string(&update.variables).map_err(|_| unavailable())?;
            tx_exec(
                &mut *tx,
                "UPDATE vs_admin_templates SET name = ?, format = ?, subject = ?, body = ?, variables_json = ?, updated_at_ms = ? WHERE id = ?",
                bind_opt_text(
                    QueryOptions::new()
                        .bind_text(update.name.clone())
                        .bind_text(update.format.as_str()),
                    update.subject.as_deref(),
                )
                .bind_text(update.body.clone())
                    .bind_text(variables_json)
                    .bind_i64(time_to_ms(at))
                    .bind_text(id.to_owned()),
            )
            .await?;
            Self::insert_admin_audit(&mut *tx, audit, "template_update", None).await?;
            Ok(TemplateRecord {
                id: id.to_owned(),
                name: update.name.clone(),
                format: update.format,
                subject: update.subject.clone(),
                body: update.body.clone(),
                variables: update.variables.clone(),
                updated_at: Some(at),
            })
        }
        .await;
        match result {
            Ok(record) => {
                tx.commit_async().await.map_err(|_| unavailable())?;
                Ok(record)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn retention_inner(&self) -> Result<RetentionRecord, AdminStoreError> {
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result = tx_first(
            &mut *tx,
            &format!("{RETENTION_SELECT} WHERE id = 1"),
            QueryOptions::new(),
        )
        .await;
        let _ = tx.rollback_async().await;
        match result? {
            Some(row) => retention_from_row(&row),
            None => Err(unavailable()),
        }
    }

    async fn update_retention_inner(
        &self,
        update: &RetentionUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<RetentionRecord, AdminStoreError> {
        if update.archive_enabled && !update.archive_ref.starts_with("vault:archives/") {
            return Err(AdminStoreError::invalid("archive_ref"));
        }
        let mut session = self
            .ledger
            .pool()
            .acquire_sqlite_async()
            .await
            .map_err(|_| unavailable())?;
        let mut tx = session
            .begin_immediate_async()
            .await
            .map_err(|_| unavailable())?;
        let result: Result<RetentionRecord, AdminStoreError> = async {
            tx_exec(
                &mut *tx,
                "INSERT INTO vs_admin_retention (id, history_retention_days, audit_retention_days, archive_enabled, archive_ref, updated_at_ms) VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET history_retention_days = excluded.history_retention_days, audit_retention_days = excluded.audit_retention_days, archive_enabled = excluded.archive_enabled, archive_ref = excluded.archive_ref, updated_at_ms = excluded.updated_at_ms",
                QueryOptions::new()
                    .bind_i64(i64::from(update.history_retention_days))
                    .bind_i64(i64::from(update.audit_retention_days))
                    .bind_i64(i64::from(update.archive_enabled))
                    .bind_text(update.archive_ref.clone())
                    .bind_i64(time_to_ms(at)),
            )
            .await?;
            Self::insert_admin_audit(&mut *tx, audit, "retention_update", None).await?;
            Ok(RetentionRecord {
                history_retention_days: update.history_retention_days,
                audit_retention_days: update.audit_retention_days,
                archive_enabled: update.archive_enabled,
                archive_ref: update.archive_ref.clone(),
                updated_at: Some(at),
            })
        }
        .await;
        match result {
            Ok(record) => {
                tx.commit_async().await.map_err(|_| unavailable())?;
                Ok(record)
            }
            Err(error) => {
                let _ = tx.rollback_async().await;
                Err(error)
            }
        }
    }

    async fn list_audit_inner(
        &self,
        query: &AdminAuditQuery,
    ) -> Result<Vec<AuditRecord>, AdminStoreError> {
        let destinations = if query.admin_wide {
            None
        } else {
            Self::scope_destinations(&query.destination_scope)
        };
        // Actor-OR-destination filtering happens in SQL before
        // pagination (ledger `own_actor`): with a confined destination
        // scope (even an empty one) the actor's own records — including
        // destinationless ones — still match. Unrestricted scopes pass
        // no own-actor narrowing.
        let own_actor = destinations.as_ref().map(|_| query.actor_id.clone());
        let rows = self
            .ledger
            .list_audit_events_admin(&AdminAuditListQuery {
                event_types: ADMIN_AUDIT_EVENT_TYPES
                    .iter()
                    .copied()
                    .map(ToOwned::to_owned)
                    .collect(),
                destinations,
                actors: None,
                own_actor,
                limit: query.window.limit,
                offset: query.window.offset,
            })
            .await
            .map_err(|error| map_ledger_error(&error))?;
        Ok(rows
            .iter()
            .map(|row| {
                let meta = &row.metadata;
                let text = |key: &str| {
                    meta.get(key)
                        .and_then(serde_json::Value::as_str)
                        .map(ToOwned::to_owned)
                };
                AuditRecord {
                    id: format!("audit-{}", row.seq),
                    at: ms_to_time(row.created_at_ms),
                    actor: row.actor.clone(),
                    role: text("role")
                        .and_then(|value| AdminRole::parse(&value))
                        .unwrap_or(if row.event_type == "queue_replay" {
                            AdminRole::Operator
                        } else {
                            AdminRole::Admin
                        }),
                    action: text("admin_action")
                        .unwrap_or_else(|| row.event_type.replace('_', ".")),
                    target: text("target")
                        .or_else(|| row.delivery_id.clone())
                        .or_else(|| row.notification_id.clone())
                        .unwrap_or_else(|| "ledger".to_owned()),
                    detail: text("detail"),
                    destination: row.destination.clone(),
                }
            })
            .collect())
    }
}

fn credential_ref_allowed(update: &ProviderUpdate, existing: &ProviderRecord) -> bool {
    let value = &update.credential_ref;
    let kind = update.kind.as_str();
    value == &existing.credential_ref
        || value == &format!("vault:providers/{kind}")
        || value.starts_with(&format!("vault:providers/{kind}-"))
}

fn routing_ref_allowed(update: &DestinationUpdate, existing: &DestinationRecord) -> bool {
    let value = &update.routing_ref;
    value == &existing.routing_ref
        || value == &format!("vault:destinations/{}", update.name)
        || value.starts_with(&format!("vault:destinations/{}-", update.name))
}

fn queue_record(
    notification: &vaelsend_ledger::NotificationRecord,
    delivery: &vaelsend_ledger::DeliveryRecord,
) -> QueueRecord {
    let status = match delivery.status {
        vaelsend_ledger::DeliveryStatus::DeadLetter => QueueStatus::Held,
        vaelsend_ledger::DeliveryStatus::Pending if delivery.cycle_attempt_count == 0 => {
            QueueStatus::Queued
        }
        _ => QueueStatus::Retrying,
    };
    QueueRecord {
        id: delivery.id.clone(),
        destination: delivery.destination.clone(),
        destination_kind: DriverKind::parse(&delivery.driver_kind).unwrap_or(DriverKind::Webhook),
        title: String::new(),
        severity: notification
            .severity
            .as_deref()
            .and_then(Severity::parse)
            .unwrap_or(Severity::Info),
        enqueued_at: if delivery.manual_replays > 0 {
            ms_to_time(delivery.updated_at_ms)
        } else {
            ms_to_time(delivery.created_at_ms)
        },
        attempts: delivery.cycle_attempt_count,
        next_retry_at: delivery.next_attempt_at_ms.map(ms_to_time),
        status,
        error_code: delivery.last_error_code.clone(),
    }
}

impl AdminStore for LedgerAdminStore {
    fn list_history<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HistoryRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.list_history_inner(query).await })
    }

    fn list_queue<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<QueueRecord>, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.list_queue_inner(query).await })
    }

    fn queue_item<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<QueueRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.queue_item_inner(id).await })
    }

    fn replay_queue_item<'a>(
        &'a self,
        id: &'a str,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<QueueRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.replay_inner(id, at, audit).await })
    }

    fn list_providers<'a>(
        &'a self,
        query: &'a AdminProviderQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ProviderRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.list_providers_inner(query).await })
    }

    fn provider_item<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ProviderRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.provider_item_inner(id).await })
    }

    fn destination_enabled<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.destination_ready_option(name).await })
    }

    fn provider_enabled<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.provider_enabled(id).await })
    }

    fn update_provider<'a>(
        &'a self,
        id: &'a str,
        update: &'a ProviderUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.update_provider_inner(id, update, at, audit).await })
    }

    fn list_destinations<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DestinationRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.list_destinations_inner(query).await })
    }

    fn update_destination<'a>(
        &'a self,
        id: &'a str,
        update: &'a DestinationUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<DestinationRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.update_destination_inner(id, update, at, audit).await })
    }

    fn list_templates<'a>(
        &'a self,
        window: &'a AdminWindow,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<TemplateRecord>, AdminStoreError>> + Send + 'a>>
    {
        Box::pin(async move { self.list_templates_inner(window).await })
    }

    fn update_template<'a>(
        &'a self,
        id: &'a str,
        update: &'a TemplateUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<TemplateRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.update_template_inner(id, update, at, audit).await })
    }

    fn retention<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.retention_inner().await })
    }

    fn update_retention<'a>(
        &'a self,
        update: &'a RetentionUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.update_retention_inner(update, at, audit).await })
    }

    fn list_audit<'a>(
        &'a self,
        query: &'a AdminAuditQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<AuditRecord>, AdminStoreError>> + Send + 'a>> {
        Box::pin(async move { self.list_audit_inner(query).await })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use vaelsend_ledger::LedgerConfig;

    use super::*;

    fn hook_a() -> DestinationConfig {
        DestinationConfig::new(
            "hook-a",
            "webhook",
            "http://127.0.0.1:9/hook",
            BTreeMap::new(),
        )
        .unwrap()
    }

    fn audit_record(
        actor: &str,
        action: &str,
        target: &str,
        destination: Option<&str>,
    ) -> AuditRecord {
        AuditRecord {
            id: "audit-test".to_owned(),
            at: SystemTime::now(),
            actor: actor.to_owned(),
            role: AdminRole::Admin,
            action: action.to_owned(),
            target: target.to_owned(),
            detail: Some("test action".to_owned()),
            destination: destination.map(ToOwned::to_owned),
        }
    }

    #[tokio::test]
    async fn audit_scope_includes_own_destinationless_rows_in_sql_before_pagination() {
        let ledger = Arc::new(
            Ledger::open_sqlite(":memory:", LedgerConfig::default())
                .await
                .unwrap(),
        );
        let adapter =
            LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &[hook_a()])
                .await
                .unwrap();

        // Older: the empty-allowlist actor's own destinationless row.
        ledger
            .append_audit_event(
                "empty-app",
                "template_update",
                None,
                serde_json::json!({
                    "admin_action": "template.update",
                    "target": "tpl-deploy",
                    "role": "admin",
                    "detail": "own destinationless row",
                }),
            )
            .await
            .unwrap();
        // Newer: another actor's destination-targeted row (via a real
        // adapter mutation, so the audit row carries a destination).
        adapter
            .update_destination(
                "dest-hook-a",
                &DestinationUpdate {
                    name: "hook-a".to_owned(),
                    kind: DriverKind::Webhook,
                    provider_id: "prov-webhook".to_owned(),
                    routing_ref: "vault:destinations/hook-a".to_owned(),
                    enabled: false,
                },
                SystemTime::now(),
                &audit_record(
                    "other-app",
                    "destination.update",
                    "dest-hook-a",
                    Some("hook-a"),
                ),
            )
            .await
            .unwrap();

        // Empty allowlist, limit 1: SQL actor-OR-destination matching
        // must surface the older own row as the only row on the page
        // (handler-side filtering alone would return an empty page).
        let rows = adapter
            .list_audit(&AdminAuditQuery {
                window: AdminWindow {
                    offset: 0,
                    limit: 1,
                },
                admin_wide: false,
                actor_id: "empty-app".to_owned(),
                destination_scope: DestinationScope::Only(vec![]),
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].actor, "empty-app");
        assert_eq!(rows[0].action, "template.update");
        assert_eq!(rows[0].destination, None);

        // The other actor sees its destination row, not the
        // destinationless row from empty-app.
        let rows = adapter
            .list_audit(&AdminAuditQuery {
                window: AdminWindow {
                    offset: 0,
                    limit: 10,
                },
                admin_wide: false,
                actor_id: "other-app".to_owned(),
                destination_scope: DestinationScope::Only(vec!["hook-a".to_owned()]),
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].actor, "other-app");
        assert_eq!(rows[0].destination.as_deref(), Some("hook-a"));
    }

    #[tokio::test]
    async fn unmodified_sample_template_is_relabelled_on_reconstruction() {
        let ledger = Arc::new(
            Ledger::open_sqlite(":memory:", LedgerConfig::default())
                .await
                .unwrap(),
        );
        let adapter =
            LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &[hook_a()])
                .await
                .unwrap();
        let templates = adapter
            .list_templates(&AdminWindow {
                offset: 0,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(templates[0].name, "Sample: Deploy finished");

        // Simulate a row seeded by the older build (identical content,
        // old label): reconstruction relabels it.
        adapter
            .update_template(
                "tpl-deploy",
                &TemplateUpdate {
                    name: "Deploy finished".to_owned(),
                    format: TemplateFormat::Card,
                    subject: None,
                    body: "Build {{build}} is live in {{environment}}.\nSeverity: {{severity}}"
                        .to_owned(),
                    variables: vec![
                        "build".to_owned(),
                        "environment".to_owned(),
                        "severity".to_owned(),
                    ],
                },
                SystemTime::now(),
                &audit_record("admin-app", "template.update", "tpl-deploy", None),
            )
            .await
            .unwrap();
        let rebuilt =
            LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &[hook_a()])
                .await
                .unwrap();
        let templates = rebuilt
            .list_templates(&AdminWindow {
                offset: 0,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(templates[0].name, "Sample: Deploy finished");

        // An edited row (body differs) keeps its operator-chosen name.
        rebuilt
            .update_template(
                "tpl-deploy",
                &TemplateUpdate {
                    name: "Deploy finished".to_owned(),
                    format: TemplateFormat::Card,
                    subject: None,
                    body: "Edited {{build}}".to_owned(),
                    variables: vec!["build".to_owned()],
                },
                SystemTime::now(),
                &audit_record("admin-app", "template.update", "tpl-deploy", None),
            )
            .await
            .unwrap();
        let rebuilt2 =
            LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &[hook_a()])
                .await
                .unwrap();
        let templates = rebuilt2
            .list_templates(&AdminWindow {
                offset: 0,
                limit: 10,
            })
            .await
            .unwrap();
        assert_eq!(templates[0].name, "Deploy finished");
        assert_eq!(templates[0].body, "Edited {{build}}");
    }
}
