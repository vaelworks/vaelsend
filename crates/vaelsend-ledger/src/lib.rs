//! `vaelsend-ledger` — the durable delivery ledger for `VaelSend`.
//!
//! A transport-independent, server-independent Rust engine over SQLite
//! (via `neotales-dbapi` + `neotales-migration-sqlite`; no direct
//! `rusqlite` dependency) that records what a notification relay did:
//!
//! - **Transactional preflighted admission.** The caller (server)
//!   authenticates the app, strictly validates the request, and
//!   preflights format selection with `vaelsend-core`. This crate then
//!   atomically reserves the notification, its per-destination
//!   deliveries, app-scoped idempotency, global/app/destination rate
//!   budget charges, and an audit event — or rejects the whole batch
//!   (`429` rate-limited with a delay, `409` idempotency conflict, `503`
//!   circuit open) before any send can happen.
//! - **Sync metadata-only ledger.** Synchronous admissions store no
//!   content: only destinations, driver kinds, selected formats,
//!   severity, timestamps, safe outcome codes, and bounded provider ids.
//! - **Async encrypted-at-rest payloads.** Scheduled jobs opt in
//!   explicitly: the payload is XChaCha20-Poly1305-encrypted under a
//!   caller-supplied 32-byte key and stored as ciphertext + nonce +
//!   public key-id label. Decryption is audited and fail-closed.
//! - **Atomic leases, crash-unknown recovery.** Workers lease a delivery
//!   (fencing token, exactly one winner under concurrency), re-validate
//!   the lease immediately before sending ([`Ledger::validate_lease`]),
//!   send outside any transaction, then record the outcome. Expired
//!   leases recover to `unknown` — ambiguous outcomes are never
//!   auto-retried, failed over, or replayed; an operator reconciles them
//!   only with quiescence evidence (the original worker positively
//!   prevented from sending, plus an evidence reference). Residual risk,
//!   stated plainly: a database lease fences ledger state, not the
//!   network — a worker paused past expiry can resume and send, and the
//!   check-to-send window cannot be closed by the database. Pre-send
//!   validation shrinks that window; provider idempotency keys absorb
//!   what remains.
//! - **Bounded retry, circuits, failover, dead letters.** Async
//!   deliveries retry definitive rejections (429) with capped exponential
//!   backoff + jitter (honoring provider retry-after), trip per-
//!   destination circuit breakers, fail over only to operator-approved
//!   preflighted fallbacks after definitive rejection, and dead-letter
//!   on exhaustion or payload expiry for audited manual replay. HTTP 5xx
//!   is ambiguous by default (the destination may have processed the
//!   notification before failing): it becomes `unknown` with the observed
//!   status preserved, unless the operator explicitly opted into the
//!   duplicate-risk policy (`allow_ambiguous_5xx_retry`).
//! - **Audit, timeline, retention.** Every transition appends to an
//!   append-only audit log giving an ordered per-notification timeline.
//!   Retention prunes payloads by expiry, and deletes metadata only
//!   after a digest-verified archive export whose eligibility — the
//!   metadata retention floor (independent of any caller cutoff, so the
//!   idempotency window is protected) and an exact rebuild-and-compare
//!   of the current notification/delivery/attempt/audit records — is
//!   rechecked inside the prune transaction.
//!
//! The crate owns no HTTP server, no network I/O, no destination URLs or
//! credentials, and no secrets. See this crate's `README.md` for server
//! integration examples and the safety invariants callers must uphold.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admin;
pub mod admin_queries;
pub mod config;
pub mod crypto;
pub mod error;
pub mod ledger;
pub mod migration;
pub mod model;

pub use admin_queries::{AdminAuditInsert, AdminAuditListQuery, AdminDeliveryListQuery};
pub use config::{
    CircuitPolicy, LedgerConfig, MAX_ATTEMPTS, MAX_CIRCUIT_OPEN_MS, MAX_LEASE_TTL_MS,
    MAX_RATE_LIMIT, MAX_RATE_WINDOW_MS, MAX_RETENTION_MS, MAX_RETRY_DELAY_MS, MIN_LEASE_TTL_MS,
    MIN_RATE_WINDOW_MS, MIN_RETRY_DELAY_MS, RateBudget, RateBudgets, RetentionPolicy, RetryPolicy,
    system_now_ms, system_random_u64,
};
pub use crypto::{
    EncryptedPayload, MAX_ASYNC_PAYLOAD_BYTES, PAYLOAD_KEY_BYTES, PAYLOAD_NONCE_BYTES, PayloadKey,
    decrypt_payload, encrypt_payload, fingerprint_request, fingerprints_equal, hex_lower, is_hex64,
};
pub use error::{LedgerError, LedgerResult};
pub use ledger::Ledger;
pub use migration::{
    DEFAULT_LEDGER_TABLE, MANAGED_OBJECTS, MIGRATION_FINGERPRINT, MIGRATION_MODULE, SCHEMA_V1_SQL,
    apply_migrations, apply_migrations_with_ledger, migrations,
};
pub use model::{
    AdmissionOutcome, AdmissionRequest, ArchiveBatch, AsyncAdmission, AttemptLease, AttemptOutcome,
    AttemptRecord, AttemptState, AuditRecord, CircuitRecord, CircuitState, DeadLetter,
    DeliveryRecord, DeliveryStatus, DueDelivery, FailoverPlan, ListNotificationsQuery,
    MAX_ACTOR_CHARS, MAX_AUDIT_METADATA_BYTES, MAX_CANONICAL_REQUEST_BYTES, MAX_KEY_ID_CHARS,
    MAX_LIST_LIMIT, MAX_PROVIDER_ID_CHARS, MAX_REASON_CHARS, MAX_RETRY_AFTER_HOLD_MS,
    NotificationMode, NotificationRecord, NotificationStatus, PayloadPruneReport, PlannedDelivery,
    PruneReport, ReconciliationEvidence, RecordedOutcome, RecoveredLease, StoredResult,
    TimelineEntry, UnknownErrorCode, UnknownResolution, canonical_kind, is_known_format,
    parse_format, validate_actor, validate_app_id, validate_idempotency_key, validate_key_id,
    validate_provider_id, validate_reason,
};
