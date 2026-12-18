//! Stable, secret-free ledger errors.
//!
//! Every variant maps to a machine-readable [`LedgerError::code`] and an
//! HTTP status a future server adapter can return verbatim. Messages never
//! echo raw request bytes, configured URLs or header values, downstream
//! bodies, payload plaintext/ciphertext, key material, or TOML/DB driver
//! text. Validated safe identifiers (destination names, app ids) may be
//! named; caller-supplied record ids are never echoed.

use std::fmt;

use neotales_dbapi::ErrorKind;

/// A ledger failure with a stable code and HTTP status.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LedgerError {
    /// Caller input failed validation before any write.
    Validation {
        /// Stable machine-readable code (for example `invalid_app_id`).
        code: &'static str,
        /// Static, secret-free explanation.
        message: String,
    },
    /// Operator/configuration values are invalid at construction time.
    Configuration {
        /// Stable machine-readable code.
        code: &'static str,
        /// Static, secret-free explanation.
        message: String,
    },
    /// An app-scoped idempotency key was reused with a different fingerprint.
    IdempotencyConflict {
        /// Validated application scope.
        app_id: String,
    },
    /// A global, per-app, or per-destination rate budget is exhausted.
    RateLimited {
        /// Minimum delay before retrying, in milliseconds.
        retry_after_ms: i64,
        /// Limiting scope: `global`, `app`, or `destination`.
        scope: &'static str,
        /// Limiting destination name, for destination scope only.
        destination: Option<String>,
    },
    /// A destination circuit breaker is open.
    CircuitOpen {
        /// Destination whose circuit is open.
        destination: String,
        /// Minimum delay before retrying, in milliseconds.
        retry_after_ms: i64,
    },
    /// The named record does not exist.
    NotFound {
        /// Entity kind only (`notification`, `delivery`, `attempt`, `circuit`); never the id.
        entity: &'static str,
    },
    /// The record is in a state that forbids the requested transition.
    InvalidTransition {
        /// Stable machine-readable code.
        code: &'static str,
        /// Static explanation.
        message: String,
    },
    /// The lease fencing token no longer matches (expired, recovered, or superseded).
    LeaseLost,
    /// The requested replay/retry would duplicate an ambiguous outcome.
    AmbiguousOutcome,
    /// No stored payload is available (sync metadata-only rows never store one).
    PayloadUnavailable,
    /// The stored payload has expired or was pruned.
    PayloadExpired,
    /// Payload decryption failed (wrong key/key-id or tampered ciphertext).
    DecryptionFailed,
    /// The archive digest does not match the batch being pruned.
    ArchiveDigestMismatch,
    /// A database operation failed; only the sanitized category is retained.
    Database {
        /// Sanitized driver-neutral error category, when known.
        kind: Option<ErrorKind>,
    },
    /// A commit was dispatched but its outcome is unknown. Re-read by
    /// idempotency key before retrying admission.
    CommitOutcomeUnknown,
}

impl LedgerError {
    /// Creates a validation error with a stable code and static message.
    #[must_use]
    pub fn validation(code: &'static str, message: impl Into<String>) -> Self {
        Self::Validation {
            code,
            message: message.into(),
        }
    }

    /// Creates a configuration error with a stable code and static message.
    #[must_use]
    pub fn configuration(code: &'static str, message: impl Into<String>) -> Self {
        Self::Configuration {
            code,
            message: message.into(),
        }
    }

    /// Creates an invalid-transition error with a stable code.
    #[must_use]
    pub fn invalid_transition(code: &'static str, message: impl Into<String>) -> Self {
        Self::InvalidTransition {
            code,
            message: message.into(),
        }
    }

    /// Returns the stable machine-readable error code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::Validation { code, .. }
            | Self::Configuration { code, .. }
            | Self::InvalidTransition { code, .. } => code,
            Self::IdempotencyConflict { .. } => "idempotency_conflict",
            Self::RateLimited { .. } => "rate_limited",
            Self::CircuitOpen { .. } => "circuit_open",
            Self::NotFound { .. } => "not_found",
            Self::LeaseLost => "lease_lost",
            Self::AmbiguousOutcome => "ambiguous_outcome",
            Self::PayloadUnavailable => "payload_unavailable",
            Self::PayloadExpired => "payload_expired",
            Self::DecryptionFailed => "decryption_failed",
            Self::ArchiveDigestMismatch => "archive_digest_mismatch",
            Self::Database { .. } => "database_error",
            Self::CommitOutcomeUnknown => "commit_outcome_unknown",
        }
    }

    /// Returns the HTTP status a server adapter should return for this code.
    #[must_use]
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Configuration { .. } => 500,
            Self::IdempotencyConflict { .. }
            | Self::InvalidTransition { .. }
            | Self::LeaseLost
            | Self::AmbiguousOutcome => 409,
            Self::RateLimited { .. } => 429,
            Self::CircuitOpen { .. } | Self::Database { .. } | Self::CommitOutcomeUnknown => 503,
            Self::NotFound { .. } => 404,
            Self::Validation { .. }
            | Self::PayloadUnavailable
            | Self::PayloadExpired
            | Self::DecryptionFailed
            | Self::ArchiveDigestMismatch => 422,
        }
    }

    /// Returns the minimum retry delay in milliseconds, when one applies.
    #[must_use]
    pub const fn retry_after_ms(&self) -> Option<i64> {
        match self {
            Self::RateLimited { retry_after_ms, .. } | Self::CircuitOpen { retry_after_ms, .. } => {
                Some(*retry_after_ms)
            }
            _ => None,
        }
    }

    /// Maps any database error to the sanitized [`Self::Database`] variant.
    #[must_use]
    pub fn from_db(error: neotales_dbapi::DbError) -> Self {
        if error.kind() == ErrorKind::CommitOutcomeUnknown {
            return Self::CommitOutcomeUnknown;
        }
        Self::Database {
            kind: Some(error.kind()),
        }
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Validation { message, .. } | Self::Configuration { message, .. } => {
                f.write_str(message)
            }
            Self::InvalidTransition { message, .. } => f.write_str(message),
            Self::IdempotencyConflict { .. } => {
                f.write_str("idempotency key was already used with a different request")
            }
            Self::RateLimited { scope, .. } => {
                write!(f, "rate budget exceeded ({scope})")
            }
            Self::CircuitOpen { destination, .. } => {
                write!(f, "circuit open for destination `{destination}`")
            }
            Self::NotFound { entity } => write!(f, "{entity} not found"),
            Self::LeaseLost => f.write_str("lease is no longer valid"),
            Self::AmbiguousOutcome => f.write_str("outcome is ambiguous and must not be replayed"),
            Self::PayloadUnavailable => f.write_str("no stored payload is available"),
            Self::PayloadExpired => f.write_str("stored payload has expired"),
            Self::DecryptionFailed => f.write_str("payload decryption failed"),
            Self::ArchiveDigestMismatch => f.write_str("archive digest does not match batch"),
            Self::Database { .. } => f.write_str("database operation failed"),
            Self::CommitOutcomeUnknown => f.write_str("commit outcome unknown"),
        }
    }
}

impl std::error::Error for LedgerError {}

/// Convenience result type for ledger operations.
pub type LedgerResult<T> = Result<T, LedgerError>;
