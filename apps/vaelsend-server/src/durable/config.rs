//! Operator `[storage]` configuration for the durable ledger.
//!
//! Storage is **opt-in**: without a `[storage]` table (or with
//! `enabled = false`) the server behaves exactly as before — no ledger
//! is opened, the sync endpoint dispatches directly, and the durable
//! routes answer `503`. Every capability beyond plain durable sync
//! admission is separately opt-in, so an operator enabling storage does
//! not accidentally enable retries, failover, or scheduled jobs:
//!
//! - `async_enabled` — the scheduling endpoint and the background
//!   worker's due-job processing; requires a payload key (file).
//! - `retry_enabled` — async deliveries may retry definitive rejections
//!   (429, and 5xx only under the ledger's explicit duplicate-risk
//!   opt-in, which this slice does not expose: 5xx stays ambiguous).
//! - `failover_enabled` — a static operator failover map may be applied
//!   at admission (destinations validated against the configured set).
//!
//! Secret material (`key_file`, `fingerprint_key_file`) is resolved once
//! at startup through the existing [`SecretReferenceResolver`](crate::secrets::SecretReferenceResolver)
//! exactly like auth/destination secrets; resolved values are never
//! printed (manual `Debug`) and never stored in the ledger.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;

use vaelsend_ledger::{
    CircuitPolicy, LedgerResult, PayloadKey, RateBudget, RateBudgets, RetentionPolicy, RetryPolicy,
};

use crate::config_file::ConfigLoadError;

/// One static operator failover mapping: primary destination alias ->
/// fallback destination alias, applied at admission when enabled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailoverMapping {
    /// Primary destination alias.
    pub from: String,
    /// Fallback destination alias.
    pub to: String,
}

/// Fully validated `[storage]` settings. `Debug` is manual and redacted:
/// paths and key material never appear. The four enablement booleans
/// mirror the TOML flags one-to-one (each independently opt-in).
#[derive(Clone)]
#[allow(clippy::struct_excessive_bools)]
pub struct StorageConfig {
    /// Master switch: open the ledger and use transactional admission.
    pub enabled: bool,
    /// SQLite database path (resolved relative to the config directory
    /// by `load_config`; used as-is by string parsers).
    pub path: PathBuf,
    /// Enable the scheduling endpoint and due-job worker processing.
    pub async_enabled: bool,
    /// Allow async retries (otherwise first attempts only).
    pub retry_enabled: bool,
    /// Apply the static failover map at admission.
    pub failover_enabled: bool,
    /// Static failover mappings (validated against configured destinations).
    pub failover: Vec<FailoverMapping>,
    /// Admission rate budgets (global / per-app / per-destination).
    pub rates: RateBudgets,
    /// Async retry policy (used only when `retry_enabled`).
    pub retry_policy: RetryPolicy,
    /// Per-destination circuit breaker policy.
    pub circuit_policy: CircuitPolicy,
    /// Payload/metadata retention windows.
    pub retention: RetentionPolicy,
    /// Caller-supplied payload encryption key (async only; in memory only).
    pub payload_key: Option<PayloadKey>,
    /// Public label for `payload_key` (stored beside ciphertexts).
    pub payload_key_id: Option<String>,
    /// Optional HMAC key for idempotency fingerprints (in memory only).
    pub fingerprint_key: Option<Vec<u8>>,
    /// Worker poll interval in milliseconds (`50–10_000`).
    pub worker_poll_ms: i64,
    /// Worker due-batch size (1–200).
    pub worker_batch: usize,
    /// Attempt lease TTL in milliseconds.
    pub lease_ttl_ms: i64,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            path: PathBuf::new(),
            async_enabled: false,
            retry_enabled: false,
            failover_enabled: false,
            failover: Vec::new(),
            rates: RateBudgets::default(),
            retry_policy: RetryPolicy::default(),
            circuit_policy: CircuitPolicy::default(),
            retention: RetentionPolicy::default(),
            payload_key: None,
            payload_key_id: None,
            fingerprint_key: None,
            worker_poll_ms: 250,
            worker_batch: 20,
            lease_ttl_ms: 30_000,
        }
    }
}

impl fmt::Debug for StorageConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageConfig")
            .field("enabled", &self.enabled)
            .field("path", &"<redacted>")
            .field("async_enabled", &self.async_enabled)
            .field("retry_enabled", &self.retry_enabled)
            .field("failover_enabled", &self.failover_enabled)
            .field("failover_count", &self.failover.len())
            .field("has_payload_key", &self.payload_key.is_some())
            .field("has_fingerprint_key", &self.fingerprint_key.is_some())
            .finish_non_exhaustive()
    }
}

impl StorageConfig {
    /// Returns the static failover target for `destination`, when any.
    #[must_use]
    pub fn failover_target(&self, destination: &str) -> Option<&str> {
        self.failover
            .iter()
            .find(|mapping| mapping.from == destination)
            .map(|mapping| mapping.to.as_str())
    }

    /// Validates the whole storage settings bundle. Messages are static.
    pub fn validate(&self) -> Result<(), ConfigLoadError> {
        let invalid = |message: &'static str| ConfigLoadError::new(message);
        self.rates
            .validate()
            .map_err(|_| invalid("storage rate budget is invalid"))?;
        self.retry_policy
            .validate()
            .map_err(|_| invalid("storage retry policy is invalid"))?;
        self.circuit_policy
            .validate()
            .map_err(|_| invalid("storage circuit policy is invalid"))?;
        self.retention
            .validate()
            .map_err(|_| invalid("storage retention is invalid"))?;
        if !(50..=10_000).contains(&self.worker_poll_ms) {
            return Err(invalid("storage worker poll interval is out of range"));
        }
        if !(1..=200).contains(&self.worker_batch) {
            return Err(invalid("storage worker batch size is out of range"));
        }
        if !(vaelsend_ledger::MIN_LEASE_TTL_MS..=vaelsend_ledger::MAX_LEASE_TTL_MS)
            .contains(&self.lease_ttl_ms)
        {
            return Err(invalid("storage lease TTL is out of range"));
        }
        if self.enabled {
            if self.path.as_os_str().is_empty() {
                return Err(invalid("storage path is required when storage is enabled"));
            }
            if self.async_enabled && (self.payload_key.is_none() || self.payload_key_id.is_none()) {
                return Err(invalid(
                    "storage async requires a payload key file and key id",
                ));
            }
            if !self.async_enabled && (self.payload_key.is_some() || self.payload_key_id.is_some())
            {
                return Err(invalid(
                    "storage payload key settings require async to be enabled",
                ));
            }
            if !self.failover_enabled && !self.failover.is_empty() {
                return Err(invalid(
                    "storage failover mappings require failover to be enabled",
                ));
            }
            let mut seen: Vec<&str> = Vec::with_capacity(self.failover.len());
            for mapping in &self.failover {
                if mapping.from == mapping.to || seen.contains(&mapping.from.as_str()) {
                    return Err(invalid("storage failover mappings are invalid"));
                }
                seen.push(&mapping.from);
            }
        }
        Ok(())
    }
}

/// Builds ledger configuration values from raw `[storage.rates]` fields,
/// starting from the ledger defaults and overriding present values.
pub fn apply_rate_overrides(
    budgets: &mut RateBudgets,
    global_limit: Option<u32>,
    global_window_ms: Option<i64>,
    app_limit: Option<u32>,
    app_window_ms: Option<i64>,
    destination_limit: Option<u32>,
    destination_window_ms: Option<i64>,
) {
    fn apply(budget: &mut RateBudget, limit: Option<u32>, window_ms: Option<i64>) {
        if let Some(limit) = limit {
            budget.limit = limit;
        }
        if let Some(window_ms) = window_ms {
            budget.window_ms = window_ms;
        }
    }
    apply(&mut budgets.global, global_limit, global_window_ms);
    apply(&mut budgets.per_app, app_limit, app_window_ms);
    apply(
        &mut budgets.per_destination,
        destination_limit,
        destination_window_ms,
    );
}

/// Builds a payload key from a resolved secret string: either exactly
/// 32 raw bytes, or 64 lowercase/uppercase hex characters decoding to
/// 32 bytes. Errors are static and secret-free.
pub fn payload_key_from_secret(value: &str) -> Result<PayloadKey, ConfigLoadError> {
    let invalid = || ConfigLoadError::new("storage payload key is invalid");
    let bytes = value.as_bytes();
    if bytes.len() == 32 && !value.chars().any(char::is_control) {
        return PayloadKey::from_slice(bytes).map_err(|_| invalid());
    }
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        let mut key = [0u8; 32];
        for (index, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
            let hi = hex_value(pair[0]).ok_or_else(invalid)?;
            let lo = hex_value(pair[1]).ok_or_else(invalid)?;
            key[index] = (hi << 4) | lo;
        }
        return Ok(PayloadKey::from_bytes(key));
    }
    Err(invalid())
}

/// Builds fingerprint-key bytes from a resolved secret string: 64 hex
/// characters decode to 32 bytes, otherwise the raw UTF-8 bytes are used
/// (the ledger then bounds-checks 16–64 bytes).
pub fn fingerprint_key_from_secret(value: &str) -> Result<Vec<u8>, ConfigLoadError> {
    let bytes = value.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(u8::is_ascii_hexdigit) {
        let mut key = Vec::with_capacity(32);
        for pair in bytes.as_chunks::<2>().0 {
            let hi = hex_value(pair[0])
                .ok_or_else(|| ConfigLoadError::new("storage fingerprint key is invalid"))?;
            let lo = hex_value(pair[1])
                .ok_or_else(|| ConfigLoadError::new("storage fingerprint key is invalid"))?;
            key.push((hi << 4) | lo);
        }
        return Ok(key);
    }
    Ok(bytes.to_vec())
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Returns whether `value` is a valid payload key-id label shape for
/// `[storage]` (mirrors the ledger's key-id validation, static errors).
pub fn validate_storage_key_id(value: &str) -> Result<(), ConfigLoadError> {
    let valid =
        !value.is_empty() && value.len() <= 64 && value.bytes().all(|b| b.is_ascii_graphic());
    if valid {
        Ok(())
    } else {
        Err(ConfigLoadError::new("storage key id is invalid"))
    }
}

/// Collects a failover map into sorted mappings for deterministic order.
#[must_use]
pub fn collect_failover(map: &BTreeMap<String, String>) -> Vec<FailoverMapping> {
    map.iter()
        .map(|(from, to)| FailoverMapping {
            from: from.clone(),
            to: to.clone(),
        })
        .collect()
}

/// Converts a ledger validation result into a static storage error.
pub fn map_ledger_validation(
    result: LedgerResult<()>,
    message: &'static str,
) -> Result<(), ConfigLoadError> {
    result.map_err(|_| ConfigLoadError::new(message))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn payload_key_accepts_raw_and_hex_only() {
        assert!(payload_key_from_secret(&"k".repeat(32)).is_ok());
        assert!(payload_key_from_secret(&"ab".repeat(32)).is_ok());
        assert!(payload_key_from_secret(&"AB".repeat(32)).is_ok());
        assert!(payload_key_from_secret("short").is_err());
        assert!(payload_key_from_secret(&"z".repeat(64)).is_err());
        assert!(payload_key_from_secret(&"k".repeat(33)).is_err());
    }

    #[test]
    fn storage_debug_redacts_secrets_and_path() {
        let config = StorageConfig {
            enabled: true,
            path: PathBuf::from("/synthetic/private/ledger.sqlite3"),
            payload_key: Some(PayloadKey::from_bytes([9u8; 32])),
            ..StorageConfig::default()
        };
        let rendered = format!("{config:?}");
        assert!(!rendered.contains("private"));
        assert!(!rendered.contains("ledger.sqlite3"));
        assert!(rendered.contains("has_payload_key"));
    }

    #[test]
    fn enabled_async_requires_key_pair() {
        let mut config = StorageConfig {
            enabled: true,
            path: PathBuf::from("ledger.sqlite3"),
            async_enabled: true,
            ..StorageConfig::default()
        };
        assert!(config.validate().is_err());
        config.payload_key = Some(PayloadKey::from_bytes([1u8; 32]));
        config.payload_key_id = Some("test-2026".to_owned());
        assert!(config.validate().is_ok());
    }
}
