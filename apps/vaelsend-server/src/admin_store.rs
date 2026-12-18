//! Typed storage interface behind the `/v1/admin` endpoints.
//!
//! [`AdminStore`] is the boundary the durable ledger adapter
//! (`crate::ledger_admin::LedgerAdminStore`) implements over
//! `vaelsend-ledger` + SQLite settings tables: history/queue
//! projections, provider/destination/template/retention configuration
//! records, and the operational audit trail. Application assembly
//! registers an *absent* store by default (the shipped binary today),
//! so every admin endpoint fails closed (`503`) until an embedder
//! wires the adapter via `build_*_with_admin_store`. Tests may provide
//! their own synthetic in-memory implementations.
//!
//! Records deliberately mirror the wire contract's *names only*:
//! destinations and providers are identified by configured names and
//! named references (`vault:...`, `vaelkeep:...`). There is no field
//! anywhere in this module that could hold a URL, a header value, or a
//! secret value; the actual delivery configuration stays in the TOML /
//! secret resolvers and is never exposed through this interface.
//!
//! Contract notes for adapter implementations:
//! - List methods receive the actor-derived destination scope and the
//!   requested window ([`AdminWindow`]) and must return only records
//!   inside that scope and window, ordered as documented per method
//!   (history/audit newest first). The HTTP layer re-checks scope and
//!   bounds defensively, but a correct adapter must not rely on that.
//! - Mutations take the [`AuditRecord`] to append and must apply the
//!   mutation and the audit record atomically where the backend allows
//!   (a transactional ledger should); on error, neither is applied.
//! - Errors are the closed [`AdminStoreError`] set below — never carry
//!   paths, references, or record contents into an error.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vaelsend_core::{DriverKind, Severity};

use crate::auth::AdminRole;

/// Default number of items returned by an admin list endpoint.
pub const DEFAULT_ADMIN_LIST_LIMIT: usize = 100;
/// Maximum number of items an admin list endpoint returns per request.
pub const MAX_ADMIN_LIST_LIMIT: usize = 500;
/// Maximum offset accepted by an admin list endpoint.
pub const MAX_ADMIN_LIST_OFFSET: usize = 100_000;

/// A bounded read window for admin list endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminWindow {
    /// Number of items to skip (after scope filtering and ordering).
    pub offset: usize,
    /// Maximum number of items to return.
    pub limit: usize,
}

impl Default for AdminWindow {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_ADMIN_LIST_LIMIT,
        }
    }
}

/// The destination scope an admin read is confined to, derived by the
/// HTTP layer from the actor: explicit admins read wide
/// ([`DestinationScope::All`]); everyone else is confined to their
/// per-application allowlist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DestinationScope {
    /// All destinations (explicit admin-wide reads only).
    All,
    /// Only these configured destination names (possibly empty).
    Only(Vec<String>),
}

impl DestinationScope {
    /// Whether `destination` is inside this scope.
    #[must_use]
    pub fn allows(&self, destination: &str) -> bool {
        match self {
            Self::All => true,
            Self::Only(names) => names.iter().any(|name| name == destination),
        }
    }
}

/// Query for destination-scoped lists (history, queue, destinations).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminDestinationQuery {
    /// Destination confinement derived from the actor.
    pub scope: DestinationScope,
    /// Bounded result window.
    pub window: AdminWindow,
}

/// Query for the provider list: providers referenced by destinations in
/// scope (`All` = every provider, for admin-wide reads).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminProviderQuery {
    /// Destination confinement derived from the actor.
    pub scope: DestinationScope,
    /// Bounded result window.
    pub window: AdminWindow,
}

/// Query for the operational audit trail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminAuditQuery {
    /// Bounded result window.
    pub window: AdminWindow,
    /// Whether the actor reads admin-wide (all audit records).
    pub admin_wide: bool,
    /// The requesting actor's application id (non-wide reads also see
    /// their own actions).
    pub actor_id: String,
    /// Destination confinement for record destinations (non-wide reads
    /// see records targeting destinations in scope).
    pub destination_scope: DestinationScope,
}

/// Delivery outcome of one history record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryStatus {
    /// The destination answered 2xx.
    Accepted,
    /// The destination answered non-2xx.
    Rejected,
    /// No usable answer arrived; delivery is uncertain.
    Unknown,
    /// Queued but not yet attempted (or replay-queued).
    Queued,
}

impl HistoryStatus {
    /// Returns the wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
            Self::Queued => "queued",
        }
    }
}

/// Queue lifecycle state of one queue record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueueStatus {
    /// Waiting to be sent.
    Queued,
    /// Attempted, awaiting a retry.
    Retrying,
    /// Held (not eligible until an operator replays it).
    Held,
}

impl QueueStatus {
    /// Returns the wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Retrying => "retrying",
            Self::Held => "held",
        }
    }
}

/// One step in a history item's delivery timeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimelineRecord {
    /// When the step happened.
    pub at: SystemTime,
    /// Short event label, e.g. `queued`, `sent`, `accepted`, `timeout`.
    pub event: String,
    /// Optional human-readable detail. Never a URL, header, or body.
    pub detail: Option<String>,
}

/// One delivery outcome in history (ledger projection).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRecord {
    /// Stable record id.
    pub id: String,
    /// When the batch was received.
    pub created_at: SystemTime,
    /// Named configured destination (never a URL).
    pub destination: String,
    /// Driver kind of the destination.
    pub destination_kind: DriverKind,
    /// Short title/preview. Never a URL or downstream body.
    pub title: String,
    /// Notification severity.
    pub severity: Severity,
    /// Delivery outcome.
    pub status: HistoryStatus,
    /// Format selected for the destination (`text`, `card`, …).
    pub selected_format: String,
    /// HTTP status returned by the destination, when received.
    pub http_status: Option<u16>,
    /// Stable failure code for unknown/rejected outcomes, when any.
    pub error_code: Option<String>,
    /// Notification tags.
    pub tags: Vec<String>,
    /// Delivery attempts made.
    pub attempts: u32,
    /// Ordered delivery timeline steps.
    pub timeline: Vec<TimelineRecord>,
}

/// One pending/held delivery in the queue projection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueRecord {
    /// Stable record id.
    pub id: String,
    /// Named configured destination (never a URL).
    pub destination: String,
    /// Driver kind of the destination.
    pub destination_kind: DriverKind,
    /// Short title/preview.
    pub title: String,
    /// Notification severity.
    pub severity: Severity,
    /// When the item was enqueued.
    pub enqueued_at: SystemTime,
    /// Delivery attempts made so far.
    pub attempts: u32,
    /// Next scheduled retry, when any.
    pub next_retry_at: Option<SystemTime>,
    /// Queue lifecycle state.
    pub status: QueueStatus,
    /// Stable failure code for the last attempt, when any.
    pub error_code: Option<String>,
}

/// A provider configuration record, by named credential reference only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRecord {
    /// Stable record id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Driver kind.
    pub kind: DriverKind,
    /// Named credential reference (e.g. `vault:providers/slack-ops`).
    pub credential_ref: String,
    /// Whether the provider is enabled.
    pub enabled: bool,
    /// Last update instant, when known.
    pub updated_at: Option<SystemTime>,
}

/// Full-replace input for a provider update (no `id`/`updated_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderUpdate {
    /// Display name.
    pub name: String,
    /// Driver kind.
    pub kind: DriverKind,
    /// Named credential reference.
    pub credential_ref: String,
    /// Whether the provider is enabled.
    pub enabled: bool,
}

/// A destination configuration record, by named routing reference only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationRecord {
    /// Stable record id.
    pub id: String,
    /// Configured destination name callers send to.
    pub name: String,
    /// Driver kind.
    pub kind: DriverKind,
    /// Provider record id this destination routes through.
    pub provider_id: String,
    /// Named routing reference (e.g. `vault:destinations/ops-alerts`).
    pub routing_ref: String,
    /// Whether the destination is enabled.
    pub enabled: bool,
    /// Last update instant, when known.
    pub updated_at: Option<SystemTime>,
}

/// Full-replace input for a destination update (no `id`/`updated_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationUpdate {
    /// Configured destination name.
    pub name: String,
    /// Driver kind.
    pub kind: DriverKind,
    /// Provider record id.
    pub provider_id: String,
    /// Named routing reference.
    pub routing_ref: String,
    /// Whether the destination is enabled.
    pub enabled: bool,
}

/// Content format a template renders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TemplateFormat {
    /// Plain text.
    Text,
    /// Markdown.
    Markdown,
    /// Card payload.
    Card,
    /// Native message payload.
    Message,
}

impl TemplateFormat {
    /// Parses a wire value (exact lowercase).
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "text" => Some(Self::Text),
            "markdown" => Some(Self::Markdown),
            "card" => Some(Self::Card),
            "message" => Some(Self::Message),
            _ => None,
        }
    }

    /// Returns the wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Text => "text",
            Self::Markdown => "markdown",
            Self::Card => "card",
            Self::Message => "message",
        }
    }
}

/// A notification template record. Bodies are plain-text templates with
/// `{{variable}}` placeholders; they are data, never executed formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateRecord {
    /// Stable record id.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Content format.
    pub format: TemplateFormat,
    /// Optional subject line (may contain placeholders).
    pub subject: Option<String>,
    /// Template body (may contain `{{variable}}` placeholders).
    pub body: String,
    /// Declared variable names (must match the body's placeholders).
    pub variables: Vec<String>,
    /// Last update instant, when known.
    pub updated_at: Option<SystemTime>,
}

/// Full-replace input for a template update (no `id`/`updated_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TemplateUpdate {
    /// Display name.
    pub name: String,
    /// Content format.
    pub format: TemplateFormat,
    /// Optional subject line.
    pub subject: Option<String>,
    /// Template body.
    pub body: String,
    /// Declared variable names.
    pub variables: Vec<String>,
}

/// Retention/archive configuration record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionRecord {
    /// Days history is retained.
    pub history_retention_days: u32,
    /// Days audit records are retained.
    pub audit_retention_days: u32,
    /// Whether archival export is enabled.
    pub archive_enabled: bool,
    /// Named archive reference (empty only when archival is disabled).
    pub archive_ref: String,
    /// Last update instant, when known.
    pub updated_at: Option<SystemTime>,
}

/// Full-replace input for a retention update (no `updated_at`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionUpdate {
    /// Days history is retained.
    pub history_retention_days: u32,
    /// Days audit records are retained.
    pub audit_retention_days: u32,
    /// Whether archival export is enabled.
    pub archive_enabled: bool,
    /// Named archive reference (empty only when archival is disabled).
    pub archive_ref: String,
}

/// One operational audit-trail record (an admin mutation or a seeded
/// historical action). `destination` is internal filter metadata for
/// actor-scoped reads and is never serialized on the wire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    /// Stable record id.
    pub id: String,
    /// When the action happened.
    pub at: SystemTime,
    /// Acting application identity.
    pub actor: String,
    /// Acting admin role.
    pub role: AdminRole,
    /// Action taken, e.g. `queue.replay`, `destination.update`.
    pub action: String,
    /// Target resource id or name.
    pub target: String,
    /// Optional human-readable detail (never secrets/URLs/bodies).
    pub detail: Option<String>,
    /// Configured destination the action targeted, when any (internal
    /// actor-scoping metadata; not part of the wire shape).
    pub destination: Option<String>,
}

/// The closed set of admin-store failures. Variants carry no payloads
/// beyond a static field name, so errors can never leak contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminStoreErrorKind {
    /// The addressed record does not exist (`404`).
    NotFound,
    /// The actor may not perform the action on current settings
    /// (e.g. replay to a disabled destination) (`403`).
    Forbidden,
    /// The mutation conflicts with current state (`409`).
    Conflict,
    /// The store is unavailable (`503`); the API fails closed.
    Unavailable,
    /// Input failed store-side validation (`400`, field named).
    Invalid,
}

/// An admin-store failure. See [`AdminStoreErrorKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminStoreError {
    kind: AdminStoreErrorKind,
    field: Option<&'static str>,
}

impl AdminStoreError {
    /// The addressed record does not exist.
    #[must_use]
    pub const fn not_found() -> Self {
        Self {
            kind: AdminStoreErrorKind::NotFound,
            field: None,
        }
    }

    /// The action is forbidden by current settings.
    #[must_use]
    pub const fn forbidden() -> Self {
        Self {
            kind: AdminStoreErrorKind::Forbidden,
            field: None,
        }
    }

    /// The mutation conflicts with current state.
    #[must_use]
    pub const fn conflict() -> Self {
        Self {
            kind: AdminStoreErrorKind::Conflict,
            field: None,
        }
    }

    /// The store is unavailable.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self {
            kind: AdminStoreErrorKind::Unavailable,
            field: None,
        }
    }

    /// Store-side validation failed for `field`.
    #[must_use]
    pub const fn invalid(field: &'static str) -> Self {
        Self {
            kind: AdminStoreErrorKind::Invalid,
            field: Some(field),
        }
    }

    /// Returns the failure kind.
    #[must_use]
    pub const fn kind(&self) -> AdminStoreErrorKind {
        self.kind
    }

    /// Returns the offending field name for `Invalid` failures.
    #[must_use]
    pub const fn field(&self) -> Option<&'static str> {
        self.field
    }
}

impl fmt::Display for AdminStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            AdminStoreErrorKind::NotFound => "admin record not found",
            AdminStoreErrorKind::Forbidden => "admin operation forbidden",
            AdminStoreErrorKind::Conflict => "admin store conflict",
            AdminStoreErrorKind::Unavailable => "admin store unavailable",
            AdminStoreErrorKind::Invalid => "admin store validation failed",
        })
    }
}

impl std::error::Error for AdminStoreError {}

/// The storage boundary behind `/v1/admin`. See the module docs for the
/// adapter contract. Methods return boxed futures (dyn-compatible
/// async trait shape) so durable adapters can await their backend
/// (SQLite pools, ledger calls) directly.
pub trait AdminStore: Send + Sync {
    /// Lists history records in `query`'s scope/window, newest first.
    fn list_history<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<HistoryRecord>, AdminStoreError>> + Send + 'a>>;

    /// Lists queue records in `query`'s scope/window.
    fn list_queue<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<QueueRecord>, AdminStoreError>> + Send + 'a>>;

    /// Fetches one queue record by id, when it exists.
    fn queue_item<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<QueueRecord>, AdminStoreError>> + Send + 'a>>;

    /// Replays one queue item (resetting it to queued) and appends
    /// `audit`, returning the updated snapshot.
    fn replay_queue_item<'a>(
        &'a self,
        id: &'a str,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<QueueRecord, AdminStoreError>> + Send + 'a>>;

    /// Lists providers referenced by destinations in `query`'s scope.
    fn list_providers<'a>(
        &'a self,
        query: &'a AdminProviderQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<ProviderRecord>, AdminStoreError>> + Send + 'a>>;

    /// Fetches one provider by id, when it exists.
    fn provider_item<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<ProviderRecord>, AdminStoreError>> + Send + 'a>>;

    /// Whether the named destination **and its provider** are enabled
    /// for dispatch (`None` when no such destination record exists).
    /// The delivery runtime consults this before sync dispatch,
    /// enqueue, failover, worker dispatch, and replay.
    fn destination_enabled<'a>(
        &'a self,
        name: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>>;

    /// Whether the named provider is enabled (`None` when absent).
    fn provider_enabled<'a>(
        &'a self,
        id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>>;

    /// Full-replace update of one provider, appending `audit`.
    fn update_provider<'a>(
        &'a self,
        id: &'a str,
        update: &'a ProviderUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<ProviderRecord, AdminStoreError>> + Send + 'a>>;

    /// Lists destination records in `query`'s scope/window.
    fn list_destinations<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<DestinationRecord>, AdminStoreError>> + Send + 'a>>;

    /// Full-replace update of one destination, appending `audit`.
    fn update_destination<'a>(
        &'a self,
        id: &'a str,
        update: &'a DestinationUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<DestinationRecord, AdminStoreError>> + Send + 'a>>;

    /// Lists templates in `window`.
    fn list_templates<'a>(
        &'a self,
        window: &'a AdminWindow,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<TemplateRecord>, AdminStoreError>> + Send + 'a>>;

    /// Full-replace update of one template, appending `audit`.
    fn update_template<'a>(
        &'a self,
        id: &'a str,
        update: &'a TemplateUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<TemplateRecord, AdminStoreError>> + Send + 'a>>;

    /// Fetches the retention configuration.
    fn retention<'a>(
        &'a self,
    ) -> Pin<Box<dyn Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>>;

    /// Full-replace update of the retention configuration, appending
    /// `audit`.
    fn update_retention<'a>(
        &'a self,
        update: &'a RetentionUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> Pin<Box<dyn Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>>;

    /// Lists audit records matching `query`, newest first.
    fn list_audit<'a>(
        &'a self,
        query: &'a AdminAuditQuery,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<AuditRecord>, AdminStoreError>> + Send + 'a>>;
}

/// A clonable handle to an optional [`AdminStore`], the form registered
/// in the application container. Absent (the default) means no adapter
/// is wired and every admin endpoint fails closed with `503`.
#[derive(Clone)]
pub struct AdminStoreHandle {
    inner: Option<Arc<dyn AdminStore>>,
}

impl AdminStoreHandle {
    /// Wraps a shared store implementation.
    #[must_use]
    pub const fn from_shared(inner: Arc<dyn AdminStore>) -> Self {
        Self { inner: Some(inner) }
    }

    /// Wraps any [`AdminStore`] implementation.
    pub fn present(store: impl AdminStore + 'static) -> Self {
        Self::from_shared(Arc::new(store))
    }

    /// The absent handle: no store wired, admin endpoints fail closed.
    #[must_use]
    pub const fn absent() -> Self {
        Self { inner: None }
    }

    /// Whether a store is wired.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        self.inner.is_some()
    }

    /// Returns the wired store, when any.
    #[must_use]
    pub fn store(&self) -> Option<&Arc<dyn AdminStore>> {
        self.inner.as_ref()
    }
}

impl Default for AdminStoreHandle {
    fn default() -> Self {
        Self::absent()
    }
}

impl fmt::Debug for AdminStoreHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never name the adapter implementation.
        if self.is_present() {
            f.write_str("AdminStoreHandle(present)")
        } else {
            f.write_str("AdminStoreHandle(absent)")
        }
    }
}

/// Formats an instant as an RFC 3339 UTC timestamp with second
/// precision (`2026-12-18T09:31:00Z`), matching the admin wire contract.
/// Sub-second precision is truncated; instants before the Unix epoch
/// format as the epoch.
#[must_use]
pub fn format_rfc3339(time: SystemTime) -> String {
    let duration = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = duration.as_secs();
    let days = (seconds / 86_400).cast_signed();
    let day_seconds = seconds % 86_400;
    let (hour, minute, second) = (
        day_seconds / 3600,
        (day_seconds % 3600) / 60,
        day_seconds % 60,
    );
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::auth::parse_expires_at;

    #[test]
    fn rfc3339_formatting_matches_known_instants() {
        assert_eq!(format_rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00Z");
        assert_eq!(
            format_rfc3339(UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            "2023-11-14T22:13:20Z"
        );
        let parsed = parse_expires_at("2026-12-18T09:31:00Z").unwrap();
        assert_eq!(format_rfc3339(parsed), "2026-12-18T09:31:00Z");
        // Leap day round-trips through the days algorithm.
        let leap = parse_expires_at("2028-02-29T23:59:59Z").unwrap();
        assert_eq!(format_rfc3339(leap), "2028-02-29T23:59:59Z");
        // Sub-second precision truncates to seconds.
        let fractional = parse_expires_at("2026-12-18T09:31:00.999Z").unwrap();
        assert_eq!(format_rfc3339(fractional), "2026-12-18T09:31:00Z");
    }

    #[test]
    fn destination_scope_defaults_and_handle_absence() {
        assert_eq!(AdminWindow::default().limit, DEFAULT_ADMIN_LIST_LIMIT);
        assert!(DestinationScope::All.allows("anything"));
        assert!(!DestinationScope::Only(vec![]).allows("hook-a"));
        let absent = AdminStoreHandle::absent();
        assert!(!absent.is_present());
        assert_eq!(format!("{absent:?}"), "AdminStoreHandle(absent)");
        assert_eq!(AdminStoreError::invalid("kind").field(), Some("kind"));
    }
}
