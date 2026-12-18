//! Operator configuration: rate budgets, retry/backoff, circuit breaking,
//! retention, and the injectable clock/randomness seams.
//!
//! All values are bounded and validated at [`LedgerConfig::validate`] time
//! (also invoked by every [`crate::Ledger`] constructor). Validation
//! messages are static and never echo supplied values.

use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::LedgerResult;
use crate::error::LedgerError;

/// Maximum number of deliveries charged per rate-budget window.
pub const MAX_RATE_LIMIT: u32 = 1_000_000;
/// Maximum rate-budget window: 24 hours in milliseconds.
pub const MAX_RATE_WINDOW_MS: i64 = 86_400_000;
/// Minimum rate-budget window: 1 second in milliseconds.
pub const MIN_RATE_WINDOW_MS: i64 = 1_000;
/// Minimum retry base/max delay in milliseconds.
pub const MIN_RETRY_DELAY_MS: i64 = 10;
/// Maximum retry base/max delay in milliseconds (1 hour).
pub const MAX_RETRY_DELAY_MS: i64 = 3_600_000;
/// Maximum automatic attempts per delivery per cycle.
pub const MAX_ATTEMPTS: u32 = 8;
/// Maximum circuit-open duration in milliseconds (1 hour).
pub const MAX_CIRCUIT_OPEN_MS: i64 = 3_600_000;
/// Maximum retention period in milliseconds (10 years of 365 days).
pub const MAX_RETENTION_MS: i64 = 315_360_000_000;
/// Minimum lease TTL in milliseconds.
pub const MIN_LEASE_TTL_MS: i64 = 100;
/// Maximum lease TTL in milliseconds (1 hour).
pub const MAX_LEASE_TTL_MS: i64 = 3_600_000;

fn validation(code: &'static str, message: &'static str) -> LedgerError {
    LedgerError::validation(code, message)
}

/// One fixed-window rate budget. A `limit` of `0` disables the budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateBudget {
    /// Maximum charged deliveries per window; `0` disables this budget.
    pub limit: u32,
    /// Window length in milliseconds (aligned to the Unix epoch).
    pub window_ms: i64,
}

impl RateBudget {
    /// A disabled budget (never rejects).
    #[must_use]
    pub const fn disabled() -> Self {
        Self {
            limit: 0,
            window_ms: 60_000,
        }
    }

    /// Creates a budget.
    #[must_use]
    pub const fn new(limit: u32, window_ms: i64) -> Self {
        Self { limit, window_ms }
    }

    /// Returns whether this budget is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.limit > 0
    }

    /// Validates the budget bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        if self.limit > MAX_RATE_LIMIT {
            return Err(validation(
                "invalid_rate_limit",
                "rate limit exceeds the maximum",
            ));
        }
        if !(MIN_RATE_WINDOW_MS..=MAX_RATE_WINDOW_MS).contains(&self.window_ms) {
            return Err(validation(
                "invalid_rate_window",
                "rate window must be between 1 second and 24 hours",
            ));
        }
        Ok(())
    }

    /// Returns the epoch-aligned window start containing `now_ms`.
    #[must_use]
    pub fn window_start(&self, now_ms: i64) -> i64 {
        if self.window_ms <= 0 {
            return now_ms;
        }
        now_ms
            .div_euclid(self.window_ms)
            .saturating_mul(self.window_ms)
    }

    /// Returns the delay after `now_ms` until this budget's window resets.
    #[must_use]
    pub fn retry_after_ms(&self, now_ms: i64) -> i64 {
        let reset = self.window_start(now_ms).saturating_add(self.window_ms);
        (reset - now_ms).max(1)
    }
}

/// Global, per-app, and per-destination admission budgets.
///
/// Charges are per delivery: a batch of N deliveries charges N against the
/// global and per-app budgets and 1 against each destination's budget. All
/// scopes are checked for the whole batch inside the admission transaction;
/// if any scope would overflow, the batch is rejected before any row is
/// written (other than one audit event) and before any send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RateBudgets {
    /// Budget across all apps and destinations.
    pub global: RateBudget,
    /// Budget per authenticated application scope.
    pub per_app: RateBudget,
    /// Budget per configured destination name.
    pub per_destination: RateBudget,
}

impl Default for RateBudgets {
    fn default() -> Self {
        Self {
            global: RateBudget::new(600, 60_000),
            per_app: RateBudget::new(120, 60_000),
            per_destination: RateBudget::new(60, 60_000),
        }
    }
}

impl RateBudgets {
    /// Validates every budget.
    pub fn validate(&self) -> LedgerResult<()> {
        self.global.validate()?;
        self.per_app.validate()?;
        self.per_destination.validate()?;
        Ok(())
    }
}

/// Bounded exponential retry backoff with jitter (async mode only).
///
/// The delay for attempt `n` (1-based failure count) is
/// `min(max_delay, base * 2^(n-1) + jitter)` where jitter lies in
/// `[0, base_capped / 4]`. The result therefore never exceeds
/// `max_delay_ms`, which keeps provider `Retry-After` handling and expiry
/// reasoning simple; a provider-supplied retry-after may raise the delay
/// up to its own validated cap (1 hour) at scheduling time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Maximum attempts per delivery per cycle, including the first.
    pub max_attempts: u32,
    /// First retry delay in milliseconds.
    pub base_delay_ms: i64,
    /// Delay cap in milliseconds.
    pub max_delay_ms: i64,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: 3,
            base_delay_ms: 1_000,
            max_delay_ms: 60_000,
        }
    }
}

impl RetryPolicy {
    /// Creates a policy.
    #[must_use]
    pub const fn new(max_attempts: u32, base_delay_ms: i64, max_delay_ms: i64) -> Self {
        Self {
            max_attempts,
            base_delay_ms,
            max_delay_ms,
        }
    }

    /// Validates the policy bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        if self.max_attempts == 0 || self.max_attempts > MAX_ATTEMPTS {
            return Err(validation(
                "invalid_retry_attempts",
                "retry max attempts must be between 1 and 8",
            ));
        }
        if !(MIN_RETRY_DELAY_MS..=MAX_RETRY_DELAY_MS).contains(&self.base_delay_ms)
            || !(MIN_RETRY_DELAY_MS..=MAX_RETRY_DELAY_MS).contains(&self.max_delay_ms)
            || self.max_delay_ms < self.base_delay_ms
        {
            return Err(validation(
                "invalid_retry_delay",
                "retry delays must be between 10ms and 1h with max >= base",
            ));
        }
        Ok(())
    }

    /// Computes the bounded, jittered delay after failed attempt
    /// `attempt_number` (1-based). `jitter_seed` supplies the jitter
    /// fraction; production code passes fresh randomness, tests pass a
    /// fixed seed. The returned delay is always in
    /// `[capped_backoff, max_delay_ms]`.
    #[must_use]
    pub fn delay_for_attempt(&self, attempt_number: u32, jitter_seed: u64) -> i64 {
        let shift = attempt_number.saturating_sub(1).min(16);
        let factor = 1i64.checked_shl(shift).unwrap_or(i64::MAX);
        let backoff = self
            .base_delay_ms
            .checked_mul(factor)
            .unwrap_or(i64::MAX)
            .min(self.max_delay_ms);
        let span = (backoff / 4).max(1);
        let jitter = span.checked_add(1).map_or(0, |modulus| {
            (jitter_seed % modulus.cast_unsigned()).cast_signed()
        });
        backoff.saturating_add(jitter).min(self.max_delay_ms)
    }
}

/// Per-destination circuit breaker policy.
///
/// After `failure_threshold` consecutive failures (rejected or unknown
/// outcomes; lease-expiry recovery does not count) the circuit opens for
/// `open_duration_ms`. After that, one half-open probe delivery may lease;
/// its outcome closes the circuit (accepted) or reopens it for a fresh
/// duration (any failure). A threshold of `0` disables the breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitPolicy {
    /// Consecutive failures required to open; `0` disables the breaker.
    pub failure_threshold: u32,
    /// How long the circuit stays open, in milliseconds.
    pub open_duration_ms: i64,
}

impl Default for CircuitPolicy {
    fn default() -> Self {
        Self {
            failure_threshold: 5,
            open_duration_ms: 30_000,
        }
    }
}

impl CircuitPolicy {
    /// Creates a policy.
    #[must_use]
    pub const fn new(failure_threshold: u32, open_duration_ms: i64) -> Self {
        Self {
            failure_threshold,
            open_duration_ms,
        }
    }

    /// Returns whether the breaker is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.failure_threshold > 0
    }

    /// Validates the policy bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        if self.failure_threshold > 1_000 {
            return Err(validation(
                "invalid_circuit_threshold",
                "circuit failure threshold is too large",
            ));
        }
        if !(MIN_RETRY_DELAY_MS..=MAX_CIRCUIT_OPEN_MS).contains(&self.open_duration_ms) {
            return Err(validation(
                "invalid_circuit_duration",
                "circuit open duration must be between 10ms and 1h",
            ));
        }
        Ok(())
    }
}

/// Retention windows for metadata, encrypted payloads, and audits.
///
/// Payloads are pruned first (by expiry, then by this payload retention
/// for terminal notifications); metadata rows are only deleted after an
/// archive export whose digest the pruner re-verifies (see
/// [`crate::Ledger::export_archive`] / [`crate::Ledger::prune_archived`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// How long completed metadata is retained, in milliseconds.
    pub metadata_retention_ms: i64,
    /// How long encrypted async payloads are retained, in milliseconds.
    /// Must not exceed `metadata_retention_ms`.
    pub payload_retention_ms: i64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            // 90 days metadata, 7 days payload.
            metadata_retention_ms: 7_776_000_000,
            payload_retention_ms: 604_800_000,
        }
    }
}

impl RetentionPolicy {
    /// Creates a retention policy.
    #[must_use]
    pub const fn new(metadata_retention_ms: i64, payload_retention_ms: i64) -> Self {
        Self {
            metadata_retention_ms,
            payload_retention_ms,
        }
    }

    /// Validates the retention bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        let ok = |v: i64| (1..=MAX_RETENTION_MS).contains(&v);
        if !ok(self.metadata_retention_ms) || !ok(self.payload_retention_ms) {
            return Err(validation(
                "invalid_retention",
                "retention windows must be positive and at most 10 years",
            ));
        }
        if self.payload_retention_ms > self.metadata_retention_ms {
            return Err(validation(
                "invalid_retention",
                "payload retention must not exceed metadata retention",
            ));
        }
        Ok(())
    }
}

/// Full ledger configuration.
///
/// [`Self::fingerprint_key`] is optional key material for HMAC-SHA256
/// idempotency fingerprints. It is never persisted, logged, or included
/// in `Debug` output, and it must be rotated only together with the
/// stored fingerprints (see the crate README). Callers that supply no key
/// get domain-separated SHA-256 fingerprints scoped by app id.
///
/// The clock and randomness closures are seams for deterministic tests and
/// worker simulations; production defaults use the system clock and
/// `getrandom`.
pub struct LedgerConfig {
    /// Global/app/destination admission budgets.
    pub budgets: RateBudgets,
    /// Default retry policy for async admissions without one.
    pub retry_policy: RetryPolicy,
    /// Explicit duplicate-risk opt-in for HTTP 5xx outcomes.
    ///
    /// A 5xx answer proves the destination responded, not that it did not
    /// process the notification (it may have accepted the work and then
    /// failed downstream), so the default (`false`) treats 5xx as
    /// *ambiguous*: the delivery becomes `unknown`, with no automatic
    /// retry, failover, or replay, until an operator reconciles it with
    /// quiescence evidence. Enable this only for providers whose contract
    /// guarantees a 5xx means "not processed" (or whose sends are otherwise
    /// duplicate-safe, e.g. provider idempotency keys), accepting the
    /// duplicate-delivery risk. HTTP 429 is unaffected: it remains a
    /// definitive, retryable rejection.
    pub allow_ambiguous_5xx_retry: bool,
    /// Per-destination circuit breaker policy.
    pub circuit_policy: CircuitPolicy,
    /// Retention windows for payloads and metadata.
    pub retention: RetentionPolicy,
    /// Optional HMAC key for idempotency fingerprints (never stored).
    pub fingerprint_key: Option<Vec<u8>>,
    /// Default lease TTL when a caller does not supply one, in milliseconds.
    pub default_lease_ttl_ms: i64,
    /// Clock returning milliseconds since the Unix epoch.
    pub now_fn: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Randomness source for ids and retry jitter.
    pub random_fn: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl Default for LedgerConfig {
    fn default() -> Self {
        Self {
            budgets: RateBudgets::default(),
            retry_policy: RetryPolicy::default(),
            allow_ambiguous_5xx_retry: false,
            circuit_policy: CircuitPolicy::default(),
            retention: RetentionPolicy::default(),
            fingerprint_key: None,
            default_lease_ttl_ms: 30_000,
            now_fn: Arc::new(system_now_ms),
            random_fn: Arc::new(system_random_u64),
        }
    }
}

impl fmt::Debug for LedgerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerConfig")
            .field("budgets", &self.budgets)
            .field("retry_policy", &self.retry_policy)
            .field("allow_ambiguous_5xx_retry", &self.allow_ambiguous_5xx_retry)
            .field("circuit_policy", &self.circuit_policy)
            .field("retention", &self.retention)
            .field("has_fingerprint_key", &self.fingerprint_key.is_some())
            .field("default_lease_ttl_ms", &self.default_lease_ttl_ms)
            .finish_non_exhaustive()
    }
}

/// System clock in Unix-epoch milliseconds (0 before the epoch).
#[must_use]
pub fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// System randomness via `getrandom`, with a time/counter fallback that is
/// only reached if the OS source fails.
#[must_use]
pub fn system_random_u64() -> u64 {
    let mut buf = [0u8; 8];
    if getrandom::fill(&mut buf).is_ok() {
        return u64::from_le_bytes(buf);
    }
    let now = system_now_ms();
    now.cast_unsigned().wrapping_mul(0x9E37_79B9_7F4A_7C15)
        ^ now.cast_unsigned().rotate_left(23)
        ^ 0xA076_1D64_78BD_642F
}

impl LedgerConfig {
    /// Creates a default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the current time from the configured clock, clamped to be
    /// non-negative so window arithmetic stays well-defined.
    #[must_use]
    pub fn now_ms(&self) -> i64 {
        (self.now_fn)().max(0)
    }

    /// Returns the next random value from the configured source.
    #[must_use]
    pub fn random_u64(&self) -> u64 {
        (self.random_fn)()
    }

    /// Validates all nested policies and bounds.
    pub fn validate(&self) -> LedgerResult<()> {
        self.budgets.validate()?;
        self.retry_policy.validate()?;
        self.circuit_policy.validate()?;
        self.retention.validate()?;
        if let Some(key) = &self.fingerprint_key
            && !(16..=64).contains(&key.len())
        {
            return Err(validation(
                "invalid_fingerprint_key",
                "fingerprint key must be between 16 and 64 bytes",
            ));
        }
        if !(MIN_LEASE_TTL_MS..=MAX_LEASE_TTL_MS).contains(&self.default_lease_ttl_ms) {
            return Err(validation(
                "invalid_lease_ttl",
                "default lease TTL must be between 100ms and 1h",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_delay_is_bounded_and_grows() {
        let policy = RetryPolicy::new(4, 1_000, 8_000);
        policy.validate().unwrap();
        let d1 = policy.delay_for_attempt(1, 0);
        let d2 = policy.delay_for_attempt(2, 0);
        let d3 = policy.delay_for_attempt(3, 0);
        let d4 = policy.delay_for_attempt(10, u64::MAX);
        assert_eq!(d1, 1_000);
        assert_eq!(d2, 2_000);
        assert_eq!(d3, 4_000);
        assert!(d4 <= 8_000);
        for seed in [0u64, 1, 42, u64::MAX] {
            for attempt in 1..=10 {
                let d = policy.delay_for_attempt(attempt, seed);
                assert!(
                    (1_000..=8_000).contains(&d),
                    "attempt {attempt} seed {seed} -> {d}"
                );
            }
        }
    }

    #[test]
    fn rate_window_alignment() {
        let budget = RateBudget::new(5, 60_000);
        assert_eq!(budget.window_start(0), 0);
        assert_eq!(budget.window_start(59_999), 0);
        assert_eq!(budget.window_start(60_000), 60_000);
        assert_eq!(budget.retry_after_ms(60_001), 59_999);
        assert_eq!(budget.retry_after_ms(120_000), 60_000);
    }

    #[test]
    fn invalid_policies_rejected() {
        assert!(RetryPolicy::new(0, 1_000, 2_000).validate().is_err());
        assert!(RetryPolicy::new(9, 1_000, 2_000).validate().is_err());
        assert!(RetryPolicy::new(3, 2_000, 1_000).validate().is_err());
        assert!(RateBudget::new(5, 999).validate().is_err());
        assert!(RetentionPolicy::new(1_000, 2_000).validate().is_err());
        let mut cfg = LedgerConfig {
            fingerprint_key: Some(vec![1u8; 8]),
            ..LedgerConfig::default()
        };
        assert!(cfg.validate().is_err());
        cfg.fingerprint_key = Some(vec![1u8; 32]);
        assert!(cfg.validate().is_ok());
        assert!(!format!("{cfg:?}").contains("010101"));
    }
}
