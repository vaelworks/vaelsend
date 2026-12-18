//! Typed ledger records and admission/attempt request shapes.
//!
//! The server integration is deliberately narrow: the server keeps owning
//! authentication, strict request parsing, driver preflight, and network
//! I/O; this crate owns the durable state machine those steps feed. A
//! sync admission carries **metadata only** (destinations, kinds, selected
//! formats, severity) — never notification content, URLs, or headers. An
//! async admission additionally carries content, but only as
//! XChaCha20-Poly1305 ciphertext under a caller-supplied key.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vaelsend_core::{
    DeliveryStatus as CoreDeliveryStatus, DestinationResult, DriverKind, MAX_DESTINATIONS,
    NotificationFormat, Severity, is_valid_destination_name,
};

use crate::LedgerResult;
use crate::config::RetryPolicy;
use crate::crypto::{MAX_ASYNC_PAYLOAD_BYTES, fingerprints_equal, is_hex64};
use crate::error::LedgerError;

/// Maximum app-scope identifier length.
pub const MAX_APP_ID_CHARS: usize = 64;
/// Maximum idempotency-key length.
pub const MAX_IDEMPOTENCY_KEY_CHARS: usize = 128;
/// Maximum actor identifier length.
pub const MAX_ACTOR_CHARS: usize = 64;
/// Maximum operator reason length.
pub const MAX_REASON_CHARS: usize = 256;
/// Maximum provider-id length.
pub const MAX_PROVIDER_ID_CHARS: usize = 128;
/// Maximum payload key-id label length.
pub const MAX_KEY_ID_CHARS: usize = 64;
/// Maximum serialized audit metadata size in bytes.
pub const MAX_AUDIT_METADATA_BYTES: usize = 4_096;
/// Maximum notification ids/deliveries returned by one list call.
pub const MAX_LIST_LIMIT: usize = 1_000;
/// Maximum canonical request bytes accepted for fingerprinting (the
/// notification wire cap is 16 KiB; this leaves headroom for envelopes).
pub const MAX_CANONICAL_REQUEST_BYTES: usize = 65_536;
/// Maximum provider retry-after hold: a definitive rejection asking to
/// wait longer than this (7 days) dead-letters instead of scheduling an
/// early retry — the ledger never retries before the indicated time.
pub const MAX_RETRY_AFTER_HOLD_MS: i64 = 604_800_000;

fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}

/// Validates an app scope: 1–64 chars of lowercase ASCII letters, digits,
/// `-`, `_`, `.`, starting with a letter or digit.
pub fn validate_app_id(value: &str) -> LedgerResult<()> {
    let valid = !value.is_empty()
        && value.len() <= MAX_APP_ID_CHARS
        && value
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric())
        && value.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        });
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_app_id",
            "app id must be 1-64 lowercase letters, digits, '-', '_', or '.'",
        ))
    }
}

/// Validates an optional idempotency key: 1–128 printable ASCII chars
/// without whitespace or controls.
pub fn validate_idempotency_key(value: Option<&str>) -> LedgerResult<()> {
    match value {
        None => Ok(()),
        Some(key) => {
            let valid = !key.is_empty()
                && key.len() <= MAX_IDEMPOTENCY_KEY_CHARS
                && key.bytes().all(|b| b.is_ascii_graphic());
            if valid {
                Ok(())
            } else {
                Err(validation(
                    "invalid_idempotency_key",
                    "idempotency key must be 1-128 printable characters without spaces",
                ))
            }
        }
    }
}

/// Validates an authenticated caller / operator / worker actor identifier.
pub fn validate_actor(value: &str) -> LedgerResult<()> {
    let valid = !value.is_empty()
        && value.len() <= MAX_ACTOR_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':' | b'@'));
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_actor",
            "actor must be 1-64 letters, digits, or '-', '_', '.', ':', '@'",
        ))
    }
}

/// Validates a bounded operator reason (stored only in audit metadata).
pub fn validate_reason(value: &str) -> LedgerResult<()> {
    let trimmed = value.trim();
    let valid = !trimmed.is_empty()
        && trimmed.len() <= MAX_REASON_CHARS
        && !trimmed.chars().any(char::is_control);
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_reason",
            "reason must be 1-256 characters without control characters",
        ))
    }
}

/// Validates a payload key-id label (a public reference, never key material).
pub fn validate_key_id(value: &str) -> LedgerResult<()> {
    let valid = !value.is_empty()
        && value.len() <= MAX_KEY_ID_CHARS
        && value.bytes().all(|b| b.is_ascii_graphic());
    if valid {
        Ok(())
    } else {
        Err(validation(
            "invalid_key_id",
            "key id must be 1-64 printable characters without spaces",
        ))
    }
}

/// Validates an optional provider message id: a bounded opaque token with
/// no whitespace, controls, or URL syntax. Provider bodies/URLs are never
/// accepted here.
pub fn validate_provider_id(value: Option<&str>) -> LedgerResult<()> {
    match value {
        None => Ok(()),
        Some(id) => {
            let valid = !id.is_empty()
                && id.len() <= MAX_PROVIDER_ID_CHARS
                && id.bytes().all(|b| b.is_ascii_graphic())
                && !id.contains("://");
            if valid {
                Ok(())
            } else {
                Err(validation(
                    "invalid_provider_id",
                    "provider id must be a bounded opaque token without spaces or URLs",
                ))
            }
        }
    }
}

/// Parses and canonicalizes a driver kind (`generic` becomes `webhook`).
#[must_use]
pub fn canonical_kind(value: &str) -> Option<&'static str> {
    DriverKind::parse(value).map(DriverKind::as_str)
}

/// Parses a notification format wire name.
#[must_use]
pub fn parse_format(value: &str) -> Option<NotificationFormat> {
    NotificationFormat::ALL
        .into_iter()
        .find(|format| format.as_str() == value)
}

/// Whether `format` names a supported notification format.
#[must_use]
pub fn is_known_format(value: &str) -> bool {
    parse_format(value).is_some()
}

/// Admission/storage mode of a notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotificationMode {
    /// Synchronous metadata-only admission; content is never stored.
    Sync,
    /// Asynchronous admission with an encrypted-at-rest payload.
    Async,
}

impl NotificationMode {
    /// Returns the lowercase wire/storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Sync => "sync",
            Self::Async => "async",
        }
    }

    /// Parses a storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "sync" => Some(Self::Sync),
            "async" => Some(Self::Async),
            _ => None,
        }
    }
}

/// Lifecycle status of one notification (all of its deliveries).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationStatus {
    /// Admitted; at least one delivery has not been attempted this cycle.
    Admitted,
    /// Async admission whose scheduled time has not yet been reached, or
    /// (before any attempt) a future-dated scheduled job.
    Scheduled,
    /// At least one attempt is leased or has run this cycle; deliveries remain.
    Dispatching,
    /// Every delivery was accepted.
    Completed,
    /// All deliveries terminal; at least one accepted and at least one not.
    Partial,
    /// All deliveries terminal; none accepted, none unknown/dead-lettered.
    Failed,
    /// All deliveries terminal; none accepted and at least one outcome is
    /// ambiguous (`unknown`). Never retry automatically.
    Unknown,
    /// All deliveries terminal; none accepted/unknown and at least one is
    /// a dead letter.
    DeadLetter,
}

impl NotificationStatus {
    /// Returns the lowercase storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::Scheduled => "scheduled",
            Self::Dispatching => "dispatching",
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
            Self::DeadLetter => "dead_letter",
        }
    }

    /// Parses a storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "admitted" => Some(Self::Admitted),
            "scheduled" => Some(Self::Scheduled),
            "dispatching" => Some(Self::Dispatching),
            "completed" => Some(Self::Completed),
            "partial" => Some(Self::Partial),
            "failed" => Some(Self::Failed),
            "unknown" => Some(Self::Unknown),
            "dead_letter" => Some(Self::DeadLetter),
            _ => None,
        }
    }

    /// Returns whether every delivery is terminal in this status.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Partial | Self::Failed | Self::Unknown | Self::DeadLetter
        )
    }
}

/// Lifecycle status of one per-destination delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryStatus {
    /// Awaiting an attempt (first attempt, scheduled retry, failover, or replay).
    Pending,
    /// An attempt is leased to a worker; network I/O may be in flight.
    Leased,
    /// The destination definitively accepted.
    Accepted,
    /// The destination definitively rejected (terminal for this attempt;
    /// may schedule a retry or failover per policy).
    Rejected,
    /// Outcome is ambiguous (timeout, transport failure, expired lease).
    /// Never retry automatically.
    Unknown,
    /// Automatic attempts exhausted or payload expired; needs an operator.
    DeadLetter,
    /// Replaced by an approved failover delivery after a definitive rejection.
    FailedOver,
}

impl DeliveryStatus {
    /// Returns the lowercase storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Leased => "leased",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
            Self::DeadLetter => "dead_letter",
            Self::FailedOver => "failed_over",
        }
    }

    /// Parses a storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "leased" => Some(Self::Leased),
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            "unknown" => Some(Self::Unknown),
            "dead_letter" => Some(Self::DeadLetter),
            "failed_over" => Some(Self::FailedOver),
            _ => None,
        }
    }

    /// Returns whether no further automatic transition can occur from here.
    #[must_use]
    pub const fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Rejected | Self::Unknown | Self::DeadLetter | Self::FailedOver
        )
    }
}

/// State of one numbered attempt within a delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttemptState {
    /// Leased; the worker may be performing network I/O.
    Leased,
    /// Recorded accepted.
    Accepted,
    /// Recorded rejected.
    Rejected,
    /// Recorded unknown, recovered as unknown, or reconciled only at the
    /// delivery level (the attempt keeps its ambiguous history).
    Unknown,
}

impl AttemptState {
    /// Returns the lowercase storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Leased => "leased",
            Self::Accepted => "accepted",
            Self::Rejected => "rejected",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "leased" => Some(Self::Leased),
            "accepted" => Some(Self::Accepted),
            "rejected" => Some(Self::Rejected),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Circuit breaker state for one destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CircuitState {
    /// Deliveries may lease normally.
    Closed,
    /// Deliveries are rejected until `open_until_ms`.
    Open,
    /// One probe delivery may lease to test recovery.
    HalfOpen,
}

impl CircuitState {
    /// Returns the lowercase storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Open => "open",
            Self::HalfOpen => "half_open",
        }
    }

    /// Parses a storage name.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "closed" => Some(Self::Closed),
            "open" => Some(Self::Open),
            "half_open" => Some(Self::HalfOpen),
            _ => None,
        }
    }
}

/// Operator-approved, preflighted failover target for one planned delivery.
///
/// Approval is recorded at admission (`approved_by` is an operator actor).
/// The failover is used only after a *definitive* rejection of the primary
/// (never after an ambiguous outcome) or when the primary circuit is open
/// at admission. The fallback's kind/format are preflighted by the caller
/// (the server) before admission, exactly like the primary's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverPlan {
    /// Fallback destination alias (must differ from the primary and from
    /// every other planned destination in the batch).
    pub destination: String,
    /// Fallback driver kind (canonicalized).
    pub driver_kind: String,
    /// Fallback selected format.
    pub selected_format: String,
    /// Operator actor who approved this failover.
    pub approved_by: String,
}

impl FailoverPlan {
    /// Creates and validates a failover plan.
    pub fn new(
        destination: impl Into<String>,
        driver_kind: &str,
        selected_format: &str,
        approved_by: impl Into<String>,
    ) -> LedgerResult<Self> {
        let destination = destination.into();
        let approved_by = approved_by.into();
        validate_failover_parts(&destination, driver_kind, selected_format, &approved_by)?;
        Ok(Self {
            destination,
            driver_kind: canonical_kind(driver_kind).unwrap_or_default().to_owned(),
            selected_format: selected_format.to_owned(),
            approved_by,
        })
    }
}

fn validate_failover_parts(
    destination: &str,
    driver_kind: &str,
    selected_format: &str,
    approved_by: &str,
) -> LedgerResult<()> {
    if !is_valid_destination_name(destination) {
        return Err(validation(
            "invalid_destination",
            "destination name is invalid",
        ));
    }
    if canonical_kind(driver_kind).is_none() {
        return Err(validation("invalid_driver_kind", "unknown driver kind"));
    }
    if parse_format(selected_format).is_none() {
        return Err(validation("invalid_format", "unknown selected format"));
    }
    validate_actor(approved_by)
}

/// One preflighted delivery in an admission request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedDelivery {
    /// Operator-configured destination alias, in request order.
    pub destination: String,
    /// Canonical driver kind (`webhook`, `slack`, `teams`, `discord`).
    pub driver_kind: String,
    /// Format preflight selected for this destination.
    pub selected_format: String,
    /// Optional operator-approved failover (see [`FailoverPlan`]).
    pub failover: Option<FailoverPlan>,
}

impl PlannedDelivery {
    /// Creates and validates one planned delivery.
    pub fn new(
        destination: impl Into<String>,
        driver_kind: &str,
        selected_format: &str,
    ) -> LedgerResult<Self> {
        let destination = destination.into();
        if !is_valid_destination_name(&destination) {
            return Err(validation(
                "invalid_destination",
                "destination name is invalid",
            ));
        }
        let Some(kind) = canonical_kind(driver_kind) else {
            return Err(validation("invalid_driver_kind", "unknown driver kind"));
        };
        if parse_format(selected_format).is_none() {
            return Err(validation("invalid_format", "unknown selected format"));
        }
        Ok(Self {
            destination,
            driver_kind: kind.to_owned(),
            selected_format: selected_format.to_owned(),
            failover: None,
        })
    }

    /// Attaches an operator-approved failover plan.
    #[must_use]
    pub fn with_failover(mut self, failover: FailoverPlan) -> Self {
        self.failover = Some(failover);
        self
    }

    /// Validates this delivery and any failover plan.
    pub fn validate(&self) -> LedgerResult<()> {
        // Re-run constructor checks so struct-literal construction cannot
        // smuggle invalid values past admission.
        let _ = PlannedDelivery::new(
            self.destination.clone(),
            &self.driver_kind,
            &self.selected_format,
        )?;
        if let Some(failover) = &self.failover {
            validate_failover_parts(
                &failover.destination,
                &failover.driver_kind,
                &failover.selected_format,
                &failover.approved_by,
            )?;
            if failover.destination == self.destination {
                return Err(validation(
                    "invalid_failover",
                    "failover destination must differ from the primary destination",
                ));
            }
        }
        Ok(())
    }
}

/// A transactional batch admission request (common to sync and async).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmissionRequest {
    /// Authenticated application scope; idempotency is scoped by it.
    pub app_id: String,
    /// Optional caller idempotency key within `app_id`.
    pub idempotency_key: Option<String>,
    /// Lowercase hex SHA-256/HMAC fingerprint of the canonical request.
    /// Computed by [`AdmissionRequest::new`] or supplied precomputed.
    pub request_fingerprint: String,
    /// Authenticated actor recorded in audit events (defaults to `app_id`).
    pub actor: String,
    /// Planned deliveries in caller order, 1–16, destinations distinct.
    pub planned: Vec<PlannedDelivery>,
    /// Optional severity wire name (`info` default at the server layer).
    pub severity: Option<String>,
    /// Async retry policy override; `None` uses the ledger default.
    /// Sync admissions must not request more than one attempt.
    pub retry_policy: Option<RetryPolicy>,
}

impl AdmissionRequest {
    /// Creates a request, computing the idempotency fingerprint from the
    /// canonical request bytes (the server passes the validated body).
    /// Only the hex digest is retained.
    pub fn new(
        app_id: impl Into<String>,
        idempotency_key: Option<String>,
        canonical_request: &[u8],
        fingerprint_key: Option<&[u8]>,
        planned: Vec<PlannedDelivery>,
    ) -> LedgerResult<Self> {
        let app_id = app_id.into();
        validate_app_id(&app_id)?;
        validate_idempotency_key(idempotency_key.as_deref())?;
        if canonical_request.is_empty() || canonical_request.len() > MAX_CANONICAL_REQUEST_BYTES {
            return Err(validation(
                "invalid_canonical_request",
                "canonical request must be between 1 byte and 64 KiB",
            ));
        }
        let request_fingerprint =
            crate::crypto::fingerprint_request(fingerprint_key, &app_id, canonical_request);
        Ok(Self {
            actor: app_id.clone(),
            app_id,
            idempotency_key,
            request_fingerprint,
            planned,
            severity: None,
            retry_policy: None,
        })
    }

    /// Creates a request with a caller-computed hex64 fingerprint.
    pub fn with_fingerprint_hex(
        app_id: impl Into<String>,
        idempotency_key: Option<String>,
        request_fingerprint: impl Into<String>,
        planned: Vec<PlannedDelivery>,
    ) -> LedgerResult<Self> {
        let app_id = app_id.into();
        validate_app_id(&app_id)?;
        validate_idempotency_key(idempotency_key.as_deref())?;
        let request_fingerprint = request_fingerprint.into();
        if !is_hex64(&request_fingerprint) {
            return Err(validation(
                "invalid_fingerprint",
                "request fingerprint must be 64 lowercase hex characters",
            ));
        }
        Ok(Self {
            actor: app_id.clone(),
            app_id,
            idempotency_key,
            request_fingerprint,
            planned,
            severity: None,
            retry_policy: None,
        })
    }

    /// Validates the whole request (also called by the ledger).
    pub fn validate(&self) -> LedgerResult<()> {
        validate_app_id(&self.app_id)?;
        validate_actor(&self.actor)?;
        validate_idempotency_key(self.idempotency_key.as_deref())?;
        if !is_hex64(&self.request_fingerprint) {
            return Err(validation(
                "invalid_fingerprint",
                "request fingerprint must be 64 lowercase hex characters",
            ));
        }
        if self.planned.is_empty() || self.planned.len() > MAX_DESTINATIONS {
            return Err(validation(
                "invalid_destinations",
                "a batch must plan between 1 and 16 deliveries",
            ));
        }
        if let Some(severity) = &self.severity
            && Severity::parse(severity).is_none()
        {
            return Err(validation("invalid_severity", "unknown severity"));
        }
        if let Some(policy) = &self.retry_policy {
            policy.validate()?;
        }
        let mut destinations: Vec<&str> = Vec::with_capacity(self.planned.len());
        for planned in &self.planned {
            planned.validate()?;
            if destinations.contains(&planned.destination.as_str()) {
                return Err(validation(
                    "duplicate_destination",
                    "planned destinations must be distinct",
                ));
            }
            destinations.push(&planned.destination);
        }
        for planned in &self.planned {
            if let Some(failover) = &planned.failover
                && destinations.contains(&failover.destination.as_str())
            {
                return Err(validation(
                    "invalid_failover",
                    "failover destination must not collide with a planned destination",
                ));
            }
        }
        Ok(())
    }

    /// Returns whether the supplied fingerprint matches this request's.
    #[must_use]
    pub fn fingerprint_matches(&self, other_hex: &str) -> bool {
        fingerprints_equal(&self.request_fingerprint, other_hex)
    }
}

/// An async (scheduled-job) admission: a common admission plus an
/// encrypted-at-rest payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncAdmission {
    /// Common admission fields.
    pub base: AdmissionRequest,
    /// Plaintext payload (canonical notification bytes). Encrypted with
    /// the key passed to [`crate::Ledger::admit_async`] and never stored
    /// in plaintext; cleared by the caller after admission.
    pub payload_plaintext: Vec<u8>,
    /// Public key-id label for the caller-supplied payload key.
    pub payload_key_id: String,
    /// When the job first becomes due, Unix milliseconds. `None`/`past`
    /// means due immediately.
    pub scheduled_at_ms: Option<i64>,
    /// Payload expiry, Unix milliseconds. `None` defaults to
    /// `created + retention.payload_retention_ms`.
    pub expires_at_ms: Option<i64>,
}

impl AsyncAdmission {
    /// Creates an async admission.
    pub fn new(
        base: AdmissionRequest,
        payload_plaintext: Vec<u8>,
        payload_key_id: impl Into<String>,
    ) -> LedgerResult<Self> {
        base.validate()?;
        let payload_key_id = payload_key_id.into();
        validate_key_id(&payload_key_id)?;
        if payload_plaintext.is_empty() || payload_plaintext.len() > MAX_ASYNC_PAYLOAD_BYTES {
            return Err(validation(
                "invalid_payload_size",
                "payload must be between 1 byte and 64 KiB",
            ));
        }
        Ok(Self {
            base,
            payload_plaintext,
            payload_key_id,
            scheduled_at_ms: None,
            expires_at_ms: None,
        })
    }

    /// Sets the scheduled time.
    #[must_use]
    pub fn scheduled_at(mut self, scheduled_at_ms: i64) -> Self {
        self.scheduled_at_ms = Some(scheduled_at_ms);
        self
    }

    /// Sets the payload expiry.
    #[must_use]
    pub fn expires_at(mut self, expires_at_ms: i64) -> Self {
        self.expires_at_ms = Some(expires_at_ms);
        self
    }
}

/// One stored notification row (metadata only; payload material excluded).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRecord {
    /// Internal generated notification id.
    pub id: String,
    /// Application scope.
    pub app_id: String,
    /// Caller idempotency key, when supplied.
    pub idempotency_key: Option<String>,
    /// Stored request fingerprint (hex).
    pub request_fingerprint: String,
    /// Sync (metadata-only) or async (encrypted payload).
    pub mode: NotificationMode,
    /// Current lifecycle status.
    pub status: NotificationStatus,
    /// Severity wire name, when supplied.
    pub severity: Option<String>,
    /// Number of planned (primary) deliveries.
    pub destination_count: usize,
    /// Creation, Unix milliseconds.
    pub created_at_ms: i64,
    /// Last update, Unix milliseconds.
    pub updated_at_ms: i64,
    /// Terminal transition time, when all deliveries are terminal.
    pub completed_at_ms: Option<i64>,
    /// Scheduled time for async jobs.
    pub scheduled_at_ms: Option<i64>,
    /// Payload expiry for async jobs.
    pub expires_at_ms: Option<i64>,
    /// Public payload key-id label for async jobs.
    pub payload_key_id: Option<String>,
    /// Whether encrypted payload bytes are currently stored.
    pub has_payload: bool,
}

/// One stored per-destination delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryRecord {
    /// Internal generated delivery id.
    pub id: String,
    /// Owning notification id.
    pub notification_id: String,
    /// Caller-order position of the planned delivery (0-based). Failover
    /// deliveries reuse the primary's ordinal.
    pub ordinal: usize,
    /// Originally planned destination alias.
    pub planned_destination: String,
    /// Effective destination alias to send to (fallback after failover).
    pub destination: String,
    /// Effective driver kind.
    pub driver_kind: String,
    /// Effective selected format.
    pub selected_format: String,
    /// Current delivery status.
    pub status: DeliveryStatus,
    /// Lifetime attempt count (monotonic across replays).
    pub attempt_count: u32,
    /// Attempts used in the current retry cycle (reset by manual replay).
    pub cycle_attempt_count: u32,
    /// Number of audited manual replays of this delivery.
    pub manual_replays: u32,
    /// Approved failover destination, when this is a primary delivery.
    pub failover_destination: Option<String>,
    /// Approved failover driver kind.
    pub failover_kind: Option<String>,
    /// Approved failover format.
    pub failover_format: Option<String>,
    /// Operator actor who approved the failover.
    pub failover_approved_by: Option<String>,
    /// Primary delivery id this row fails over from, when applicable.
    pub source_delivery_id: Option<String>,
    /// Lease expiry (Unix ms) while leased.
    pub lease_expires_at_ms: Option<i64>,
    /// Earliest time the next attempt may lease.
    pub next_attempt_at_ms: Option<i64>,
    /// Last attempt start time.
    pub last_attempt_at_ms: Option<i64>,
    /// Last HTTP status observed from the destination.
    pub last_http_status: Option<u16>,
    /// Last stable error code (`timeout`, `transport`, `http_429`, ...).
    pub last_error_code: Option<String>,
    /// Sanitized provider message id, when supplied.
    pub provider_id: Option<String>,
    /// Creation time, Unix milliseconds.
    pub created_at_ms: i64,
    /// Last update time, Unix milliseconds.
    pub updated_at_ms: i64,
}

/// One stored attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptRecord {
    /// Internal generated attempt id.
    pub id: String,
    /// Owning notification id.
    pub notification_id: String,
    /// Owning delivery id.
    pub delivery_id: String,
    /// Lifetime attempt number within the delivery (1-based).
    pub attempt_number: u32,
    /// Attempt state.
    pub state: AttemptState,
    /// Worker that leased this attempt.
    pub worker_id: String,
    /// Lease start, Unix milliseconds.
    pub started_at_ms: i64,
    /// Lease expiry, Unix milliseconds.
    pub lease_expires_at_ms: i64,
    /// Outcome recording time, when finished.
    pub finished_at_ms: Option<i64>,
    /// HTTP status observed, when any.
    pub http_status: Option<u16>,
    /// Stable error code, when any.
    pub error_code: Option<String>,
    /// Provider message id, when supplied on acceptance.
    pub provider_id: Option<String>,
    /// Provider retry-after hint in milliseconds, when supplied.
    pub retry_after_ms: Option<i64>,
}

/// One stored circuit-breaker row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitRecord {
    /// Destination alias.
    pub destination: String,
    /// Breaker state.
    pub state: CircuitState,
    /// Consecutive failures counted toward the threshold.
    pub consecutive_failures: u32,
    /// When the circuit last opened.
    pub opened_at_ms: Option<i64>,
    /// Until when the circuit stays open.
    pub open_until_ms: Option<i64>,
    /// Half-open probe delivery currently leased, when any.
    pub probe_delivery_id: Option<String>,
    /// Probe lease expiry.
    pub probe_expires_at_ms: Option<i64>,
    /// Last update time, Unix milliseconds.
    pub updated_at_ms: i64,
}

/// One append-only audit event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// Global monotonic sequence (the ordered timeline key).
    pub seq: i64,
    /// Stable event type (`admitted`, `attempt_started`, ...).
    pub event_type: String,
    /// Actor that caused the event (`system` for recovery/pruning).
    pub actor: String,
    /// Notification this event belongs to, when any.
    pub notification_id: Option<String>,
    /// Delivery this event belongs to, when any.
    pub delivery_id: Option<String>,
    /// Attempt this event belongs to, when any.
    pub attempt_id: Option<String>,
    /// Destination alias, when relevant.
    pub destination: Option<String>,
    /// Event time, Unix milliseconds.
    pub created_at_ms: i64,
    /// Stable detail code (for example a rejection class).
    pub detail_code: Option<String>,
    /// Bounded, secret-free metadata object.
    pub metadata: serde_json::Value,
}

/// One ordered timeline entry for a notification.
///
/// The timeline is the notification's audit events in global sequence
/// order: admission, attempts, outcomes, retries, failovers, recovery,
/// reconciliation, replay, and payload lifecycle events share one order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    /// Global audit sequence.
    pub seq: i64,
    /// Event time, Unix milliseconds.
    pub created_at_ms: i64,
    /// Stable event type.
    pub event_type: String,
    /// Acting principal.
    pub actor: String,
    /// Delivery this entry concerns, when any.
    pub delivery_id: Option<String>,
    /// Attempt this entry concerns, when any.
    pub attempt_id: Option<String>,
    /// Destination alias, when relevant.
    pub destination: Option<String>,
    /// Stable detail code, when any.
    pub detail_code: Option<String>,
    /// Bounded metadata object.
    pub metadata: serde_json::Value,
}

impl From<&AuditRecord> for TimelineEntry {
    fn from(record: &AuditRecord) -> Self {
        Self {
            seq: record.seq,
            created_at_ms: record.created_at_ms,
            event_type: record.event_type.clone(),
            actor: record.actor.clone(),
            delivery_id: record.delivery_id.clone(),
            attempt_id: record.attempt_id.clone(),
            destination: record.destination.clone(),
            detail_code: record.detail_code.clone(),
            metadata: record.metadata.clone(),
        }
    }
}

/// The stored result of an admission: the notification plus its planned
/// deliveries in order. Returned identically (`replayed = true`) on an
/// idempotent replay, with deliveries reflecting current statuses, so a
/// replayed key never triggers a second dispatch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdmissionOutcome {
    /// Notification id.
    pub notification_id: String,
    /// Application scope.
    pub app_id: String,
    /// Idempotency key, when supplied.
    pub idempotency_key: Option<String>,
    /// Stored request fingerprint.
    pub request_fingerprint: String,
    /// Sync or async mode.
    pub mode: NotificationMode,
    /// Current notification status.
    pub status: NotificationStatus,
    /// Creation time, Unix milliseconds.
    pub created_at_ms: i64,
    /// Scheduled time for async jobs.
    pub scheduled_at_ms: Option<i64>,
    /// Payload expiry for async jobs.
    pub expires_at_ms: Option<i64>,
    /// Whether this call replayed a previously stored admission.
    pub replayed: bool,
    /// Deliveries in planned order (failovers ordered after their primary).
    pub deliveries: Vec<DeliveryRecord>,
}

impl AdmissionOutcome {
    /// Returns the delivery with `delivery_id`, when present.
    #[must_use]
    pub fn delivery(&self, delivery_id: &str) -> Option<&DeliveryRecord> {
        self.deliveries.iter().find(|d| d.id == delivery_id)
    }

    /// Returns whether every delivery is terminal.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.status.is_terminal()
    }
}

/// Alias emphasizing the idempotency contract: the outcome above is the
/// stored result replayed verbatim for a repeated key.
pub type StoredResult = AdmissionOutcome;

/// A fenced attempt lease granted by [`crate::Ledger::begin_attempt`].
///
/// The caller performs network I/O with no database transaction held,
/// then records the result quoting this lease id. Recovery after a crash
/// moves expired leases to `unknown`; a stale lease can never overwrite a
/// newer attempt's outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptLease {
    /// Attempt id to record the result against.
    pub attempt_id: String,
    /// Notification id.
    pub notification_id: String,
    /// Delivery id.
    pub delivery_id: String,
    /// Effective destination alias to send to.
    pub destination: String,
    /// Lifetime attempt number.
    pub attempt_number: u32,
    /// Fencing lease id (opaque, unguessable-per-attempt).
    pub lease_id: String,
    /// Lease expiry, Unix milliseconds.
    pub lease_expires_at_ms: i64,
}

/// Stable code for an ambiguous (no usable answer) attempt outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownErrorCode {
    /// The destination did not answer within the send timeout.
    Timeout,
    /// Transport failure before any usable answer (`no_driver` is mapped
    /// by senders into unknown results at the server layer as well).
    Transport,
}

impl UnknownErrorCode {
    /// Returns the stable storage/error code.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Transport => "transport",
        }
    }
}

/// The outcome of one leased attempt, as reported by the sending worker.
///
/// Accepted siblings are never re-sent: recording is per-lease, and a
/// delivery that reaches `accepted` is terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttemptOutcome {
    /// The destination answered 2xx.
    Accepted {
        /// HTTP status (200–299).
        http_status: u16,
        /// Optional sanitized provider message id.
        provider_id: Option<String>,
    },
    /// The destination answered a definitive non-2xx status.
    Rejected {
        /// HTTP status (300–599; redirects are never followed upstream).
        http_status: u16,
        /// Optional provider retry-after hint, milliseconds. The ledger
        /// never schedules the next attempt before this delay elapses;
        /// delays beyond [`MAX_RETRY_AFTER_HOLD_MS`] dead-letter instead
        /// of being clamped down to an earlier retry.
        retry_after_ms: Option<i64>,
        /// When true, this rejection must not trigger failover. Set for
        /// synthetic rejections that never touched the provider (for
        /// example current-permission/config validation failures), so a
        /// role/permission failure can never cause a reroute.
        suppress_failover: bool,
    },
    /// No usable answer arrived; the delivery may or may not have been
    /// received. Ambiguous outcomes are never retried automatically.
    Unknown {
        /// Timeout or transport classification.
        error_code: UnknownErrorCode,
    },
}

impl AttemptOutcome {
    /// Maps a core [`DestinationResult`] (plus optional retry-after hint)
    /// into a ledger outcome. A `rejected` core result without an HTTP
    /// status is treated as ambiguous transport failure, never as a safe
    /// retry.
    #[must_use]
    pub fn from_destination_result(
        result: &DestinationResult,
        retry_after_ms: Option<i64>,
    ) -> Self {
        match result.status {
            CoreDeliveryStatus::Accepted => Self::Accepted {
                http_status: result.http_status.unwrap_or(200),
                provider_id: None,
            },
            CoreDeliveryStatus::Rejected => match result.http_status {
                Some(status) if (300..600).contains(&status) => Self::Rejected {
                    http_status: status,
                    retry_after_ms,
                    suppress_failover: false,
                },
                _ => Self::Unknown {
                    error_code: UnknownErrorCode::Transport,
                },
            },
            CoreDeliveryStatus::Unknown => Self::Unknown {
                error_code: if result.error_code == Some("timeout") {
                    UnknownErrorCode::Timeout
                } else {
                    UnknownErrorCode::Transport
                },
            },
        }
    }

    /// Validates outcome field bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        match self {
            Self::Accepted {
                http_status,
                provider_id,
            } => {
                if !(200..300).contains(http_status) {
                    return Err(validation(
                        "invalid_http_status",
                        "accepted outcomes require a 2xx http status",
                    ));
                }
                validate_provider_id(provider_id.as_deref())
            }
            Self::Rejected {
                http_status,
                retry_after_ms,
                suppress_failover: _,
            } => {
                if !(300..600).contains(http_status) {
                    return Err(validation(
                        "invalid_http_status",
                        "rejected outcomes require a non-2xx http status",
                    ));
                }
                if let Some(delay) = retry_after_ms
                    && *delay < 0
                {
                    return Err(validation(
                        "invalid_retry_after",
                        "retry-after must not be negative",
                    ));
                }
                Ok(())
            }
            Self::Unknown { .. } => Ok(()),
        }
    }

    /// Returns whether a rejection is *definitively* retryable without a
    /// duplicate-risk policy: HTTP 429 only (the destination refused the
    /// work before processing it). 5xx rejections are not retryable by
    /// this measure — see [`Self::is_ambiguous_5xx`]; the ledger treats
    /// them as ambiguous unless its `allow_ambiguous_5xx_retry` policy
    /// explicitly opts in.
    #[must_use]
    pub const fn rejection_is_retryable(&self) -> bool {
        matches!(
            self,
            Self::Rejected {
                http_status: 429,
                ..
            }
        )
    }

    /// Returns whether this outcome is one of the ambiguous 5xx class:
    /// *any* 5xx answer (including 501/505 — even an incapability answer
    /// proves only that the destination responded, not that it skipped
    /// processing). The destination may have accepted and processed the
    /// notification before failing, so by default the ledger records
    /// these as `unknown` — never auto-retried, failed over, or replayed
    /// — unless the operator configured the explicit duplicate-risk
    /// opt-in (`LedgerConfig::allow_ambiguous_5xx_retry`).
    #[must_use]
    pub fn is_ambiguous_5xx(&self) -> bool {
        match self {
            Self::Rejected { http_status, .. } => (500..600).contains(http_status),
            _ => false,
        }
    }

    /// Returns the stable stored error code for this outcome, when any.
    #[must_use]
    pub const fn error_code(&self) -> Option<&'static str> {
        match self {
            Self::Accepted { .. } => None,
            Self::Rejected { http_status, .. } => {
                if *http_status == 429 {
                    Some("http_429")
                } else if *http_status >= 500 {
                    Some("http_5xx")
                } else if *http_status >= 400 {
                    Some("http_4xx")
                } else {
                    Some("http_3xx")
                }
            }
            Self::Unknown { error_code } => Some(error_code.as_str()),
        }
    }
}

/// Result of recording one attempt outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedOutcome {
    /// The finished attempt row.
    pub attempt: AttemptRecord,
    /// The delivery after this outcome (including retry/failover effects).
    pub delivery: DeliveryRecord,
    /// Notification status after recomputation.
    pub notification_status: NotificationStatus,
    /// Failover delivery created by this outcome, when any.
    pub failover_delivery_id: Option<String>,
}

/// A due async delivery plus its notification, for worker polling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DueDelivery {
    /// Owning notification (metadata).
    pub notification: NotificationRecord,
    /// The due pending delivery.
    pub delivery: DeliveryRecord,
}

/// A lease moved to `unknown` by crash recovery.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveredLease {
    /// Notification id.
    pub notification_id: String,
    /// Delivery id.
    pub delivery_id: String,
    /// Expired attempt id.
    pub attempt_id: String,
}

/// Operator reconciliation of an ambiguous (`unknown`) delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownResolution {
    /// Evidence shows the destination did accept the notification.
    ConfirmedAccepted,
    /// Evidence shows the destination never received it; the delivery
    /// returns to `pending` for one safe, explicitly reconciled attempt.
    ConfirmedNotDelivered,
}

impl UnknownResolution {
    /// Returns the lowercase storage name.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::ConfirmedAccepted => "confirmed_accepted",
            Self::ConfirmedNotDelivered => "confirmed_not_delivered",
        }
    }
}

/// Evidence an operator must supply before an ambiguous (`unknown`)
/// delivery may be reconciled. There is deliberately no evidence-free
/// reconcile path: a database lease cannot fence an external request, so
/// an expired/paused worker may still send after its lease lapses. The
/// operator must first make the original worker quiescent (stopped,
/// drained, or otherwise positively prevented from sending — lease
/// expiry alone is *not* quiescence), then reconcile from evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconciliationEvidence {
    /// Attestation that the original worker is quiescent: it cannot
    /// start a new send for this delivery (process stopped/drained,
    /// credentials revoked, or equivalent positive control). Must be
    /// `true`; reconciliation is refused otherwise.
    pub worker_quiesced: bool,
    /// Reference to the evidence consulted (for example a provider
    /// status-log / receipt query id): 1–128 printable ASCII characters
    /// without spaces. Stored in audit metadata; never a secret.
    pub evidence_ref: String,
    /// Provider receipt/message id observed in the evidence, when the
    /// resolution relies on one. Bounded opaque token, validated like
    /// a provider id.
    pub provider_receipt_id: Option<String>,
}

impl ReconciliationEvidence {
    /// Creates evidence with an explicit quiescence attestation and
    /// evidence reference.
    #[must_use]
    pub fn new(worker_quiesced: bool, evidence_ref: impl Into<String>) -> Self {
        Self {
            worker_quiesced,
            evidence_ref: evidence_ref.into(),
            provider_receipt_id: None,
        }
    }

    /// Attaches a provider receipt id observed in the evidence.
    #[must_use]
    pub fn with_provider_receipt(mut self, provider_receipt_id: impl Into<String>) -> Self {
        self.provider_receipt_id = Some(provider_receipt_id.into());
        self
    }

    /// Validates the evidence: quiescence must be attested and the
    /// reference (and any receipt id) must be a bounded safe token.
    pub fn validate(&self) -> LedgerResult<()> {
        if !self.worker_quiesced {
            return Err(LedgerError::validation(
                "worker_not_quiesced",
                "reconciliation requires the original worker to be quiescent first",
            ));
        }
        let valid_ref = !self.evidence_ref.is_empty()
            && self.evidence_ref.len() <= 128
            && self.evidence_ref.bytes().all(|b| b.is_ascii_graphic());
        if !valid_ref {
            return Err(LedgerError::validation(
                "invalid_evidence_ref",
                "evidence reference must be 1-128 printable characters without spaces",
            ));
        }
        validate_provider_id(self.provider_receipt_id.as_deref())
    }
}

/// One dead-letter delivery with its notification context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeadLetter {
    /// The dead-lettered delivery.
    pub delivery: DeliveryRecord,
    /// Owning notification id.
    pub notification_id: String,
    /// Application scope.
    pub app_id: String,
    /// Why it dead-lettered (`retry_exhausted`, `payload_expired`, ...).
    pub reason_code: String,
    /// When it dead-lettered (delivery update time).
    pub dead_lettered_at_ms: i64,
}

/// Filter for [`crate::Ledger::list_notifications`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListNotificationsQuery {
    /// Restrict to one app scope.
    pub app_id: Option<String>,
    /// Restrict to one notification status.
    pub status: Option<NotificationStatus>,
    /// Page size (1–[`MAX_LIST_LIMIT`]; 0 means the default of 100).
    pub limit: usize,
    /// Rows to skip (bounded).
    pub offset: usize,
}

/// An operator-verified metadata archive batch.
///
/// Produced by [`crate::Ledger::export_archive`]; pruning re-computes
/// [`Self::digest`] over the batch contents and refuses to delete
/// anything if the caller presents a tampered batch or a stale digest.
/// The batch never contains payload plaintext or ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveBatch {
    /// Eligibility cutoff used for selection (Unix milliseconds).
    pub eligible_before_ms: i64,
    /// Export time, Unix milliseconds.
    pub exported_at_ms: i64,
    /// SHA-256 hex digest over the canonical batch contents.
    pub digest: String,
    /// Archived notifications (metadata only).
    pub notifications: Vec<NotificationRecord>,
    /// Archived deliveries.
    pub deliveries: Vec<DeliveryRecord>,
    /// Archived attempts.
    pub attempts: Vec<AttemptRecord>,
    /// Archived audit events for those notifications.
    pub audits: Vec<AuditRecord>,
}

impl ArchiveBatch {
    /// Recomputes the canonical digest over the current contents.
    #[must_use]
    pub fn compute_digest(&self) -> String {
        let canonical = serde_json::json!({
            "eligible_before_ms": self.eligible_before_ms,
            "notifications": self.notifications,
            "deliveries": self.deliveries,
            "attempts": self.attempts,
            "audits": self.audits,
        });
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        crate::crypto::hex_lower(&digest)
    }

    /// Returns whether this batch's stored digest matches its contents.
    #[must_use]
    pub fn verify_digest(&self) -> bool {
        fingerprints_equal(&self.digest, &self.compute_digest())
    }
}

/// Counts removed by a verified archive prune.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PruneReport {
    /// Notifications deleted.
    pub notifications: usize,
    /// Deliveries deleted.
    pub deliveries: usize,
    /// Attempts deleted.
    pub attempts: usize,
    /// Audit events deleted with their notifications. (The prune's own
    /// audit event is written after deletion and is not counted.)
    pub audits: usize,
}

/// Counts removed by a payload prune.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PayloadPruneReport {
    /// Payloads whose ciphertext was cleared.
    pub payloads_pruned: usize,
    /// Pending deliveries dead-lettered because their payload expired.
    pub deliveries_dead_lettered: usize,
}
