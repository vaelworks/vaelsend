//! TOML operator configuration for the server.
//!
//! The file names a loopback `bind` address, delivery bounds, the
//! preconfigured destinations callers may target by name, and an optional
//! `[auth]` table (legacy bearer or named applications; see
//! [`crate::auth`]). Parse and validation failures are startup errors
//! with static, secret-free messages: config file contents, file paths,
//! URLs, and header values are never echoed (a TOML parse error could
//! otherwise quote a token).
//!
//! Secret values may live in files instead of the TOML itself:
//! `[auth] token_file` (legacy mode), per-credential `token_file`
//! (applications mode), a destination's `url_file`, and a destination's
//! `header_files` (a map of header name to file path, next to the inline
//! `headers` map). References are resolved once at startup through a
//! [`SecretReferenceResolver`](crate::secrets::SecretReferenceResolver)
//! — by default [`CompositeSecretResolver`](crate::secrets::CompositeSecretResolver),
//! which resolves plain paths relative to the config file's directory
//! (absolute paths as-is) and `vaelkeep:<name>` references under the
//! operator-projected `<config-dir>/vaelkeep/` mount — and the resolved
//! values are revalidated exactly like inline ones. Rotating a secret
//! file therefore takes effect only after a restart, which loads a
//! fresh snapshot. [`parse_config_str`] rejects file references
//! outright; [`parse_config_str_with_resolver`] resolves them through a
//! caller-supplied resolver instead.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::Deserialize;
use vaelsend_core::{DeliveryConfig, DestinationConfig, validate_destinations};

pub use crate::auth::Role;
pub use crate::auth::Scope;
use crate::auth::{ApplicationIdentity, StoredCredential, parse_expires_at};
use crate::durable::config::{
    StorageConfig, apply_rate_overrides, collect_failover, fingerprint_key_from_secret,
    payload_key_from_secret, validate_storage_key_id,
};
use crate::durable::runtime::DurableRuntime;
use crate::maintenance::MaintenanceConfig;
use crate::secrets::{CompositeSecretResolver, RejectingSecretResolver, SecretReferenceResolver};

/// Default bind when neither file nor override names one (loopback).
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";

pub use crate::auth::{
    Actor, AuthConfig, AuthenticationFailure, AuthorizationError, BearerToken,
    DestinationAllowlist, constant_time_eq,
};
/// Maximum raw size, in bytes, of a startup secret file (see
/// [`crate::secrets`]).
pub use crate::secrets::MAX_SECRET_FILE_BYTES;

/// A configuration loading failure, safe to print at startup. Messages
/// are static: they never contain file paths or file contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoadError {
    message: String,
}

impl ConfigLoadError {
    pub(crate) fn new(message: &str) -> Self {
        Self {
            message: message.to_owned(),
        }
    }
}

impl std::fmt::Display for ConfigLoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigLoadError {}

/// Fully validated server configuration.
///
/// `Debug` is implemented manually: a derived implementation would print
/// destination URLs and header values, and the auth token, all of which
/// must never appear in logs.
#[derive(Clone)]
pub struct ServerConfig {
    /// Loopback bind address the server listens on.
    pub bind: SocketAddr,
    /// Delivery timeout/concurrency bounds.
    pub delivery: DeliveryConfig,
    /// Preconfigured destinations, by name.
    pub destinations: Vec<DestinationConfig>,
    /// Caller authentication (`POST /v1/notifications` only).
    pub auth: AuthConfig,
    /// Durable ledger storage settings (disabled by default).
    pub storage: StorageConfig,
    /// Retention maintenance settings (disabled by default; requires
    /// storage when enabled).
    pub maintenance: MaintenanceConfig,
}

impl ServerConfig {
    /// Builds a server configuration from already-validated parts.
    #[must_use]
    pub fn new(
        bind: SocketAddr,
        delivery: DeliveryConfig,
        destinations: Vec<DestinationConfig>,
        auth: AuthConfig,
        storage: StorageConfig,
        maintenance: MaintenanceConfig,
    ) -> Self {
        Self {
            bind,
            delivery,
            destinations,
            auth,
            storage,
            maintenance,
        }
    }
}

impl fmt::Debug for ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerConfig")
            .field("bind", &self.bind)
            .field("delivery", &self.delivery)
            .field("destinations", &self.destinations.len())
            .field("auth", &self.auth)
            .field("storage", &self.storage)
            .field("maintenance", &self.maintenance)
            .finish()
    }
}

// The raw TOML shapes deliberately do not derive `Debug`: they hold URLs,
// header values, and file paths, and their `Debug` output must not exist
// anywhere it could be logged by accident.

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileConfig {
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    delivery: RawDelivery,
    #[serde(default)]
    auth: Option<RawAuth>,
    #[serde(default)]
    storage: Option<RawStorage>,
    #[serde(default)]
    maintenance: Option<RawMaintenance>,
    destinations: Vec<RawDestination>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDelivery {
    #[serde(default)]
    timeout_ms: Option<u32>,
    #[serde(default)]
    max_concurrency: Option<usize>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStorage {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    async_enabled: Option<bool>,
    #[serde(default)]
    retry_enabled: Option<bool>,
    #[serde(default)]
    failover_enabled: Option<bool>,
    #[serde(default)]
    failover: Option<std::collections::BTreeMap<String, String>>,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    fingerprint_key_file: Option<String>,
    #[serde(default)]
    worker_poll_ms: Option<i64>,
    #[serde(default)]
    worker_batch: Option<usize>,
    #[serde(default)]
    lease_ttl_ms: Option<i64>,
    #[serde(default)]
    payload_retention_days: Option<i64>,
    #[serde(default)]
    metadata_retention_days: Option<i64>,
    #[serde(default)]
    rates: Option<RawRates>,
    #[serde(default)]
    retry: Option<RawRetry>,
    #[serde(default)]
    circuit: Option<RawCircuit>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMaintenance {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    prune_payloads_enabled: Option<bool>,
    #[serde(default)]
    archive_prune_enabled: Option<bool>,
    #[serde(default)]
    archive_dir: Option<String>,
    #[serde(default)]
    interval_secs: Option<u64>,
    #[serde(default)]
    batch_limit: Option<usize>,
    #[serde(default)]
    actor: Option<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRates {
    #[serde(default)]
    global_limit: Option<u32>,
    #[serde(default)]
    global_window_ms: Option<i64>,
    #[serde(default)]
    app_limit: Option<u32>,
    #[serde(default)]
    app_window_ms: Option<i64>,
    #[serde(default)]
    destination_limit: Option<u32>,
    #[serde(default)]
    destination_window_ms: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRetry {
    #[serde(default)]
    max_attempts: Option<u32>,
    #[serde(default)]
    base_delay_ms: Option<i64>,
    #[serde(default)]
    max_delay_ms: Option<i64>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCircuit {
    #[serde(default)]
    failure_threshold: Option<u32>,
    #[serde(default)]
    open_duration_ms: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    token_file: Option<String>,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    revoked: Option<bool>,
    #[serde(default)]
    applications: Option<Vec<RawApplication>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawApplication {
    id: String,
    role: String,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    destinations: Vec<String>,
    credentials: Vec<RawCredential>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCredential {
    token_file: String,
    #[serde(default)]
    expires_at: Option<String>,
    #[serde(default)]
    revoked: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestination {
    name: String,
    kind: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    url_file: Option<String>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    header_files: BTreeMap<String, String>,
}

fn parse_bind(value: &str) -> Result<SocketAddr, ConfigLoadError> {
    let addr: SocketAddr = value
        .trim()
        .parse()
        .map_err(|_| ConfigLoadError::new("bind is not a valid ip:port address"))?;
    if !addr.ip().is_loopback() {
        return Err(ConfigLoadError::new(
            "bind must be a loopback address (127.0.0.0/8 or ::1); VaelSend listens on loopback only",
        ));
    }
    Ok(addr)
}

fn read_config_text(path: &Path) -> Result<String, ConfigLoadError> {
    std::fs::read_to_string(path).map_err(|_| ConfigLoadError::new("cannot read config file"))
}

/// Loads and validates configuration from a TOML file.
///
/// `bind_override` (CLI `--bind` / `VAELSEND_BIND`) wins over the file
/// value, which wins over [`DEFAULT_BIND`]. `bind` must be a loopback
/// address; anything else is a startup error, with or without auth.
///
/// File references (`token_file`, `url_file`, `header_files` entries)
/// are resolved once, here at startup, through
/// [`CompositeSecretResolver::for_config_dir`] — plain paths relative
/// to the config file's directory, `vaelkeep:<name>` references under
/// its `vaelkeep/` mount — and the resolved configuration is
/// revalidated as a whole. Any malformed config, including an
/// unresolvable or invalid secret, is a startup error: the server
/// fails closed instead of starting with a partially resolved
/// configuration.
pub fn load_config(
    path: &Path,
    bind_override: Option<&str>,
) -> Result<ServerConfig, ConfigLoadError> {
    let text = read_config_text(path)?;
    let base_dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .map_or_else(|| Path::new(".").to_path_buf(), Path::to_path_buf);
    let resolver = CompositeSecretResolver::for_config_dir(base_dir.clone());
    parse_config_with_resolver(&text, bind_override, &resolver, Some(&base_dir))
}

/// Loads configuration from a TOML file, resolving secret references
/// through a caller-supplied [`SecretReferenceResolver`] instead of
/// the default filesystem resolvers. This is the replacement point for
/// embedders whose secrets come from somewhere other than local files
/// (the resolver contract in [`crate::secrets`] keeps it fail-closed
/// and secret-free); `load_config` is this function with the default
/// composite resolver.
pub fn load_config_with_resolver(
    path: &Path,
    bind_override: Option<&str>,
    resolver: &dyn SecretReferenceResolver,
) -> Result<ServerConfig, ConfigLoadError> {
    let text = read_config_text(path)?;
    parse_config_with_resolver(&text, bind_override, resolver, None)
}

/// Parses and validates configuration from TOML text.
///
/// Because there is no resolver (and no config directory), any file
/// reference — `token_file`, `url_file`, or a `header_files` entry —
/// is rejected as a startup error rather than resolved against the
/// process working directory.
pub fn parse_config_str(
    text: &str,
    bind_override: Option<&str>,
) -> Result<ServerConfig, ConfigLoadError> {
    parse_config_with_resolver(text, bind_override, &RejectingSecretResolver, None)
}

/// Parses configuration from TOML text, resolving secret references
/// through a caller-supplied [`SecretReferenceResolver`].
pub fn parse_config_str_with_resolver(
    text: &str,
    bind_override: Option<&str>,
    resolver: &dyn SecretReferenceResolver,
) -> Result<ServerConfig, ConfigLoadError> {
    parse_config_with_resolver(text, bind_override, resolver, None)
}

fn parse_config_with_resolver(
    text: &str,
    bind_override: Option<&str>,
    resolver: &dyn SecretReferenceResolver,
    storage_base_dir: Option<&Path>,
) -> Result<ServerConfig, ConfigLoadError> {
    let raw: RawFileConfig =
        toml::from_str(text).map_err(|_| ConfigLoadError::new("config file is not valid TOML"))?;
    let bind = match bind_override {
        Some(value) => parse_bind(value)?,
        None => match raw.bind.as_deref() {
            Some(value) => parse_bind(value)?,
            None => parse_bind(DEFAULT_BIND)?,
        },
    };
    let delivery = DeliveryConfig::new(
        raw.delivery.timeout_ms.unwrap_or(3_000),
        raw.delivery.max_concurrency.unwrap_or(4),
    )
    .map_err(|e| ConfigLoadError::new(&e.to_string()))?;
    let mut destinations = Vec::with_capacity(raw.destinations.len());
    for destination in raw.destinations {
        destinations.push(resolve_destination(destination, resolver)?);
    }
    validate_destinations(&destinations).map_err(|e| ConfigLoadError::new(&e.to_string()))?;
    let configured: HashSet<&str> = destinations.iter().map(DestinationConfig::name).collect();
    let auth = resolve_auth(raw.auth, resolver, &configured)?;
    let storage = resolve_storage(raw.storage, resolver, &configured, storage_base_dir)?;
    let maintenance = resolve_maintenance(raw.maintenance, storage.enabled, storage_base_dir)?;
    Ok(ServerConfig {
        bind,
        delivery,
        destinations,
        auth,
        storage,
        maintenance,
    })
}

/// Resolves the optional `[storage]` table into validated
/// [`StorageConfig`]. Absent table = disabled defaults. Any other
/// storage setting present while `enabled` is not true is a startup
/// error (fail closed rather than silently ignoring operator intent).
/// Key files resolve through the same secret resolver as auth secrets;
/// resolver errors are discarded behind static messages.
fn resolve_storage(
    raw: Option<RawStorage>,
    resolver: &dyn SecretReferenceResolver,
    configured: &HashSet<&str>,
    base_dir: Option<&Path>,
) -> Result<StorageConfig, ConfigLoadError> {
    let Some(raw) = raw else {
        return Ok(StorageConfig::default());
    };
    let invalid = |message: &'static str| ConfigLoadError::new(message);
    let any_other_set = raw.path.is_some()
        || raw.async_enabled.is_some()
        || raw.retry_enabled.is_some()
        || raw.failover_enabled.is_some()
        || raw.failover.is_some()
        || raw.key_file.is_some()
        || raw.key_id.is_some()
        || raw.fingerprint_key_file.is_some()
        || raw.worker_poll_ms.is_some()
        || raw.worker_batch.is_some()
        || raw.lease_ttl_ms.is_some()
        || raw.payload_retention_days.is_some()
        || raw.metadata_retention_days.is_some()
        || raw.rates.is_some()
        || raw.retry.is_some()
        || raw.circuit.is_some();
    if !raw.enabled.unwrap_or(false) {
        if any_other_set {
            return Err(invalid("storage settings require enabled = true"));
        }
        return Ok(StorageConfig::default());
    }

    let path_raw = raw
        .path
        .as_deref()
        .ok_or_else(|| invalid("storage path is required when storage is enabled"))?;
    if path_raw.trim().is_empty() {
        return Err(invalid("storage path is required when storage is enabled"));
    }
    let path = base_dir.map_or_else(
        || std::path::PathBuf::from(path_raw),
        |base| DurableRuntime::resolve_storage_path(base, path_raw),
    );

    let failover_map = raw.failover.clone().unwrap_or_default();
    for (from, to) in &failover_map {
        if from == to || !configured.contains(from.as_str()) || !configured.contains(to.as_str()) {
            return Err(invalid(
                "storage failover mappings must name distinct configured destinations",
            ));
        }
    }

    let policies = resolve_storage_policies(&raw)?;
    let rates = policies.rates;
    let retry_policy = policies.retry_policy;
    let circuit_policy = policies.circuit_policy;
    let retention = policies.retention;
    let async_enabled = raw.async_enabled.unwrap_or(false);
    let storage_keys = resolve_storage_keys(&raw, resolver, async_enabled)?;
    let payload_key = storage_keys.payload_key;
    let payload_key_id = storage_keys.payload_key_id;
    let fingerprint_key = storage_keys.fingerprint_key;

    let defaults = StorageConfig::default();
    let config = StorageConfig {
        enabled: true,
        path,
        async_enabled,
        retry_enabled: raw.retry_enabled.unwrap_or(false),
        failover_enabled: raw.failover_enabled.unwrap_or(false),
        failover: collect_failover(&failover_map),
        rates,
        retry_policy,
        circuit_policy,
        retention,
        payload_key,
        payload_key_id,
        fingerprint_key,
        worker_poll_ms: raw.worker_poll_ms.unwrap_or(defaults.worker_poll_ms),
        worker_batch: raw.worker_batch.unwrap_or(defaults.worker_batch),
        lease_ttl_ms: raw.lease_ttl_ms.unwrap_or(defaults.lease_ttl_ms),
    };
    config.validate()?;
    Ok(config)
}

/// Resolves the optional `[maintenance]` table into validated
/// [`MaintenanceConfig`]. Absent table = disabled defaults. Any other
/// maintenance setting present while `enabled` is not true is a
/// startup error, and maintenance requires `[storage]` to be enabled
/// (it operates on the shared ledger + persisted retention settings).
/// `archive_dir` resolves relative to the config directory like the
/// storage path (used as-is by string parsers). These flags are
/// operator-only config-file settings: they cannot be changed through
/// the admin API, environment, or per-request input.
fn resolve_maintenance(
    raw: Option<RawMaintenance>,
    storage_enabled: bool,
    base_dir: Option<&Path>,
) -> Result<MaintenanceConfig, ConfigLoadError> {
    let Some(raw) = raw else {
        return Ok(MaintenanceConfig::default());
    };
    let invalid = |message: &'static str| ConfigLoadError::new(message);
    let any_other_set = raw.prune_payloads_enabled.is_some()
        || raw.archive_prune_enabled.is_some()
        || raw.archive_dir.is_some()
        || raw.interval_secs.is_some()
        || raw.batch_limit.is_some()
        || raw.actor.is_some();
    if !raw.enabled.unwrap_or(false) {
        if any_other_set {
            return Err(invalid("maintenance settings require enabled = true"));
        }
        return Ok(MaintenanceConfig::default());
    }
    if !storage_enabled {
        return Err(invalid("maintenance requires storage to be enabled"));
    }
    let archive_dir = match raw.archive_dir.as_deref() {
        Some(raw_dir) => {
            if raw_dir.trim().is_empty() {
                return Err(invalid("maintenance archive_dir is invalid"));
            }
            Some(base_dir.map_or_else(
                || std::path::PathBuf::from(raw_dir),
                |base| DurableRuntime::resolve_storage_path(base, raw_dir),
            ))
        }
        None => None,
    };
    let defaults = MaintenanceConfig::default();
    let config = MaintenanceConfig {
        enabled: true,
        prune_payloads_enabled: raw.prune_payloads_enabled.unwrap_or(false),
        archive_prune_enabled: raw.archive_prune_enabled.unwrap_or(false),
        archive_dir,
        batch_limit: raw.batch_limit.unwrap_or(defaults.batch_limit),
        interval_secs: raw.interval_secs.unwrap_or(defaults.interval_secs),
        actor: raw.actor.unwrap_or(defaults.actor),
    };
    config
        .validate()
        .map_err(|_| invalid("maintenance configuration is invalid"))?;
    Ok(config)
}

/// Resolved `[storage]` policy bundles (rates/retry/circuit/retention).
struct StoragePolicies {
    rates: vaelsend_ledger::RateBudgets,
    retry_policy: vaelsend_ledger::RetryPolicy,
    circuit_policy: vaelsend_ledger::CircuitPolicy,
    retention: vaelsend_ledger::RetentionPolicy,
}

fn resolve_storage_policies(raw: &RawStorage) -> Result<StoragePolicies, ConfigLoadError> {
    let invalid = |message: &'static str| ConfigLoadError::new(message);
    let mut rates = vaelsend_ledger::RateBudgets::default();
    if let Some(rates_raw) = &raw.rates {
        apply_rate_overrides(
            &mut rates,
            rates_raw.global_limit,
            rates_raw.global_window_ms,
            rates_raw.app_limit,
            rates_raw.app_window_ms,
            rates_raw.destination_limit,
            rates_raw.destination_window_ms,
        );
    }
    let mut retry_policy = vaelsend_ledger::RetryPolicy::default();
    if let Some(retry_raw) = &raw.retry {
        if let Some(max_attempts) = retry_raw.max_attempts {
            retry_policy.max_attempts = max_attempts;
        }
        if let Some(base_delay_ms) = retry_raw.base_delay_ms {
            retry_policy.base_delay_ms = base_delay_ms;
        }
        if let Some(max_delay_ms) = retry_raw.max_delay_ms {
            retry_policy.max_delay_ms = max_delay_ms;
        }
    }
    let mut circuit_policy = vaelsend_ledger::CircuitPolicy::default();
    if let Some(circuit_raw) = &raw.circuit {
        if let Some(failure_threshold) = circuit_raw.failure_threshold {
            circuit_policy.failure_threshold = failure_threshold;
        }
        if let Some(open_duration_ms) = circuit_raw.open_duration_ms {
            circuit_policy.open_duration_ms = open_duration_ms;
        }
    }
    let days_to_ms = |days: i64| -> Result<i64, ConfigLoadError> {
        days.checked_mul(86_400_000)
            .ok_or_else(|| invalid("storage retention is invalid"))
    };
    let retention = vaelsend_ledger::RetentionPolicy::new(
        days_to_ms(raw.metadata_retention_days.unwrap_or(90))?,
        days_to_ms(raw.payload_retention_days.unwrap_or(7))?,
    );

    Ok(StoragePolicies {
        rates,
        retry_policy,
        circuit_policy,
        retention,
    })
}

/// Resolved `[storage]` key material (payload + fingerprint).
struct ResolvedStorageKeys {
    payload_key: Option<vaelsend_ledger::PayloadKey>,
    payload_key_id: Option<String>,
    fingerprint_key: Option<Vec<u8>>,
}

/// Resolves `[storage]` key files (payload + fingerprint) through the
/// secret resolver. Returns `(payload_key, payload_key_id, fingerprint_key)`.
fn resolve_storage_keys(
    raw: &RawStorage,
    resolver: &dyn SecretReferenceResolver,
    async_enabled: bool,
) -> Result<ResolvedStorageKeys, ConfigLoadError> {
    let invalid = |message: &'static str| ConfigLoadError::new(message);
    let (payload_key, payload_key_id) = if async_enabled {
        let key_file = raw
            .key_file
            .as_deref()
            .ok_or_else(|| invalid("storage async requires a payload key file"))?;
        let key_id = raw
            .key_id
            .as_deref()
            .ok_or_else(|| invalid("storage async requires a payload key id"))?;
        validate_storage_key_id(key_id)?;
        let secret_value = resolve_reference(resolver, key_file, "storage payload key file")?;
        (
            Some(payload_key_from_secret(&secret_value)?),
            Some(key_id.to_owned()),
        )
    } else {
        (None, None)
    };
    let fingerprint_key = match &raw.fingerprint_key_file {
        Some(reference) => {
            let secret_value =
                resolve_reference(resolver, reference, "storage fingerprint key file")?;
            Some(fingerprint_key_from_secret(&secret_value)?)
        }
        None => None,
    };

    Ok(ResolvedStorageKeys {
        payload_key,
        payload_key_id,
        fingerprint_key,
    })
}

/// Resolves one reference, discarding the resolver's error entirely:
/// the startup error names only the static `label`, never the
/// reference, a path, or any contents.
fn resolve_reference(
    resolver: &dyn SecretReferenceResolver,
    reference: &str,
    label: &str,
) -> Result<String, ConfigLoadError> {
    resolver
        .resolve_secret(reference)
        .map_err(|_| ConfigLoadError::new(&format!("{label} cannot be resolved")))
}

fn parse_optional_expires(
    value: Option<String>,
) -> Result<Option<std::time::SystemTime>, ConfigLoadError> {
    match value {
        Some(value) => Ok(Some(parse_expires_at(&value)?)),
        None => Ok(None),
    }
}

fn resolve_scopes(values: Option<Vec<String>>, role: Role) -> Result<Vec<Scope>, ConfigLoadError> {
    let Some(values) = values else {
        return Ok(role.scopes().to_vec());
    };
    let mut seen: HashSet<Scope> = HashSet::new();
    let mut scopes = Vec::with_capacity(values.len());
    for value in &values {
        let scope = Scope::parse(value)
            .ok_or_else(|| ConfigLoadError::new("application scopes are invalid"))?;
        if !seen.insert(scope) {
            return Err(ConfigLoadError::new(
                "application scopes must not contain duplicates",
            ));
        }
        scopes.push(scope);
    }
    Ok(scopes)
}

fn resolve_allowlist(
    destinations: &[String],
    configured: &HashSet<&str>,
) -> Result<(), ConfigLoadError> {
    let mut seen: HashSet<&str> = HashSet::new();
    for destination in destinations {
        if !seen.insert(destination.as_str()) || !configured.contains(destination.as_str()) {
            return Err(ConfigLoadError::new(
                "application destinations must be distinct configured destination names",
            ));
        }
    }
    Ok(())
}

fn resolve_auth(
    raw_auth: Option<RawAuth>,
    resolver: &dyn SecretReferenceResolver,
    configured: &HashSet<&str>,
) -> Result<AuthConfig, ConfigLoadError> {
    let Some(raw) = raw_auth else {
        return Ok(AuthConfig::local_trust());
    };
    let RawAuth {
        mode,
        token_file,
        expires_at,
        revoked,
        applications,
    } = raw;
    match mode.as_deref() {
        Some("bearer") => {
            if applications.is_some() {
                return Err(ConfigLoadError::new(
                    "auth applications is only valid when mode is \"applications\"",
                ));
            }
            let Some(reference) = token_file else {
                return Err(ConfigLoadError::new(
                    "auth token_file is required in bearer mode",
                ));
            };
            let expires_at = parse_optional_expires(expires_at)?;
            let token = resolve_reference(resolver, &reference, "auth token file")?;
            Ok(AuthConfig::from_legacy_credential(StoredCredential::new(
                token,
                expires_at,
                revoked.unwrap_or(false),
            )?))
        }
        Some("applications") => {
            if token_file.is_some() || expires_at.is_some() || revoked.is_some() {
                return Err(ConfigLoadError::new(
                    "auth token_file, expires_at, and revoked are only valid in bearer mode",
                ));
            }
            let Some(raw_applications) = applications else {
                return Err(ConfigLoadError::new(
                    "auth applications is required in applications mode",
                ));
            };
            let mut identities = Vec::with_capacity(raw_applications.len());
            for raw_application in raw_applications {
                let RawApplication {
                    id,
                    role: role_value,
                    scopes: scope_values,
                    destinations,
                    credentials,
                } = raw_application;
                let role = Role::parse(&role_value)
                    .ok_or_else(|| ConfigLoadError::new("application role is invalid"))?;
                let scopes = resolve_scopes(scope_values, role)?;
                resolve_allowlist(&destinations, configured)?;
                let mut stored = Vec::with_capacity(credentials.len());
                for raw_credential in credentials {
                    let RawCredential {
                        token_file,
                        expires_at,
                        revoked,
                    } = raw_credential;
                    let expires_at = parse_optional_expires(expires_at)?;
                    let token = resolve_reference(
                        resolver,
                        &token_file,
                        "application credential token file",
                    )?;
                    stored.push(StoredCredential::new(
                        token,
                        expires_at,
                        revoked.unwrap_or(false),
                    )?);
                }
                identities.push(ApplicationIdentity::new(
                    id,
                    role,
                    scopes,
                    destinations,
                    stored,
                )?);
            }
            AuthConfig::from_applications(identities)
        }
        _ => Err(ConfigLoadError::new(
            "auth mode must be \"bearer\" or \"applications\" when [auth] is configured",
        )),
    }
}

fn resolve_destination(
    raw: RawDestination,
    resolver: &dyn SecretReferenceResolver,
) -> Result<DestinationConfig, ConfigLoadError> {
    let RawDestination {
        name,
        kind,
        url,
        url_file,
        headers,
        header_files,
    } = raw;

    // Conflicts are rejected before any file is read: a destination has
    // exactly one URL (inline or file), and its header names — inline and
    // file-backed alike — must not collide case-insensitively, since
    // HTTP header names are case-insensitive.
    let mut seen: HashSet<String> = HashSet::new();
    for header_name in headers.keys().chain(header_files.keys()) {
        if !seen.insert(header_name.to_ascii_lowercase()) {
            return Err(ConfigLoadError::new(
                "destination header names conflict case-insensitively",
            ));
        }
    }

    let resolved_url = match (url, url_file) {
        (Some(url), None) => url,
        (None, Some(reference)) => resolve_reference(resolver, &reference, "destination url file")?,
        (Some(_), Some(_)) => {
            return Err(ConfigLoadError::new(
                "destination must define exactly one of url or url_file, not both",
            ));
        }
        (None, None) => {
            return Err(ConfigLoadError::new(
                "destination must define exactly one of url or url_file",
            ));
        }
    };

    let mut resolved_headers = headers;
    for (header_name, reference) in header_files {
        let value = resolve_reference(resolver, &reference, "destination header file")?;
        resolved_headers.insert(header_name, value);
    }

    // Revalidate the fully resolved destination: URL rules (https for
    // remote hosts, no credentials or fragments) and header rules
    // (names, reserved headers, value bounds, at most 8 headers) apply
    // to file-sourced values exactly as to inline ones.
    DestinationConfig::new(&name, &kind, &resolved_url, resolved_headers)
        .map_err(|e| ConfigLoadError::new(&e.to_string()))
}

/// Whether `ip` is loopback (re-exported convenience for callers holding
/// a bare [`IpAddr`]).
#[must_use]
pub fn is_loopback(ip: &IpAddr) -> bool {
    ip.is_loopback()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const ONE: &str = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
"#;

    const AUTH_AND_ONE: &str = r#"
[auth]
mode = "bearer"
token_file = "auth-token.txt"

[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
"#;

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "vaelsend-config-test-{label}-{}-{serial}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(dir: &Path, relative: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(relative);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(contents).unwrap();
        path
    }

    fn write_config(dir: &Path, text: &str) -> PathBuf {
        write_file(dir, "conf/vaelsend.toml", text.as_bytes())
    }

    fn assert_no_leak(rendered: &str, secrets: &[&str]) {
        for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
            assert!(
                !rendered.contains(secret),
                "rendered text leaked {secret:?}: {rendered}"
            );
        }
    }

    #[test]
    fn valid_minimal_config_uses_defaults() {
        let cfg = parse_config_str(ONE, None).unwrap();
        assert_eq!(cfg.bind.to_string(), DEFAULT_BIND);
        assert_eq!(cfg.delivery.timeout_ms(), 3_000);
        assert_eq!(cfg.destinations.len(), 1);
        assert!(!cfg.auth.is_enabled(), "absent [auth] is local trust");
    }

    #[test]
    fn non_loopback_bind_is_rejected() {
        let text = format!("bind = \"0.0.0.0:8080\"\n{ONE}");
        let e = parse_config_str(&text, None).unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");
        let e = parse_config_str(ONE, Some("192.0.2.1:9000")).unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");
        assert!(parse_config_str(ONE, Some("127.0.0.1:0")).is_ok());
        assert!(parse_config_str(ONE, Some("[::1]:9000")).is_ok());
    }

    #[test]
    fn invalid_toml_and_unknown_keys_do_not_echo_contents() {
        let e = parse_config_str("token = \"super-secret-value\"\n[", None).unwrap_err();
        assert!(!e.to_string().contains("super-secret-value"), "{e}");
        let text = format!("bogus = 1\n{ONE}");
        assert!(parse_config_str(&text, None).is_err());
    }

    #[test]
    fn duplicate_and_bad_destinations_are_rejected() {
        let dup = format!("{ONE}\n{ONE}");
        assert!(parse_config_str(&dup, None).is_err());
        let bad = r#"
[[destinations]]
name = "remote-http"
kind = "webhook"
url = "http://hooks.example.com/secret-token-path"
"#;
        let e = parse_config_str(bad, None).unwrap_err();
        assert!(!e.to_string().contains("secret-token-path"), "{e}");
    }

    #[test]
    fn constant_time_compare_matches_only_identical_bytes() {
        assert!(constant_time_eq(b"", b""));
        assert!(constant_time_eq(b"synthetic-token", b"synthetic-token"));
        assert!(!constant_time_eq(b"synthetic-token", b"synthetic-tokem"));
        assert!(!constant_time_eq(b"synthetic-token", b"synthetic"));
        assert!(!constant_time_eq(b"synthetic", b"synthetic-token"));
        assert!(!constant_time_eq(b"", b"x"));
        // Lengths differing by exactly 256 must not fold to "equal".
        assert!(!constant_time_eq(b"a", &vec![b'a'; 257]));
        assert!(constant_time_eq(&vec![b'a'; 257], &vec![b'a'; 257]));
    }

    #[test]
    fn bearer_token_validation_and_equality() {
        let token = BearerToken::new("synthetic-token").unwrap();
        assert!(token.verify("synthetic-token"));
        assert!(!token.verify("synthetic-toke"));
        assert_eq!(token, BearerToken::new("synthetic-token").unwrap());
        let rendered = format!("{token:?}");
        assert!(!rendered.contains("synthetic-token"), "{rendered}");

        for invalid in [
            "",
            "has space",
            "has\ttab",
            "has\nnewline",
            "snowman-\u{2603}",
        ] {
            let e = BearerToken::new(invalid).unwrap_err();
            assert_no_leak(&e.to_string(), &[invalid]);
        }
    }

    #[test]
    fn malformed_auth_configs_fail_closed_from_strings() {
        let cases: Vec<String> = vec![
            // [auth] present but empty.
            format!("[auth]\n{ONE}"),
            // Unknown mode value (its text must not be echoed either if it
            // happened to look like a token).
            format!("[auth]\nmode = \"synthetic-bogus-mode\"\n{ONE}"),
            format!("[auth]\nmode = \"local\"\ntoken_file = \"t.txt\"\n{ONE}"),
            format!("[auth]\nmode = \"Bearer\"\ntoken_file = \"t.txt\"\n{ONE}"),
            // Bearer without a token file.
            format!("[auth]\nmode = \"bearer\"\n{ONE}"),
            // Token file without a mode.
            format!("[auth]\ntoken_file = \"t.txt\"\n{ONE}"),
            // Inline tokens are not a config shape: unknown key.
            format!("[auth]\nmode = \"bearer\"\ntoken = \"synthetic-inline-token\"\n{ONE}"),
            format!("[auth]\nmode = \"bearer\"\ntoken_file = \"t.txt\"\nextra = 1\n{ONE}"),
            // A reference that a config string can never resolve.
            AUTH_AND_ONE.to_owned(),
        ];
        for text in &cases {
            let e = parse_config_str(text, None).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &[
                    "synthetic-bogus-mode",
                    "synthetic-inline-token",
                    "auth-token.txt",
                    "t.txt",
                ],
            );
            assert_no_leak(&format!("{e:?}"), &["synthetic-inline-token"]);
        }
    }

    #[test]
    fn parse_config_str_rejects_destination_file_references() {
        let url_ref = r#"
[[destinations]]
name = "local"
kind = "webhook"
url_file = "synthetic-url-path.txt"
"#;
        let e = parse_config_str(url_ref, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["synthetic-url-path.txt"]);

        let header_ref = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"

[destinations.header_files]
Authorization = "synthetic-header-path.txt"
"#;
        let e = parse_config_str(header_ref, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["synthetic-header-path.txt"]);
    }

    #[test]
    fn token_file_is_loaded_relative_to_the_config_directory() {
        let dir = temp_dir("token-relative");
        write_file(&dir, "conf/auth-token.txt", b"synthetic-token\n");
        let config_path = write_config(&dir, AUTH_AND_ONE);

        let cfg = load_config(&config_path, None).unwrap();
        assert!(cfg.auth.is_enabled());
        assert!(cfg.auth.authorizes(Some("synthetic-token")));
        assert!(!cfg.auth.authorizes(Some("synthetic-tokem")));
        assert!(!cfg.auth.authorizes(Some("")));
        assert!(!cfg.auth.authorizes(None));

        // Neither the token nor any config path leaks through Debug.
        let rendered = format!("{cfg:?}");
        assert_no_leak(&rendered, &["synthetic-token"]);
        assert_no_leak(&rendered, &[&dir.display().to_string()]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn absolute_token_file_path_is_used_as_is() {
        let dir = temp_dir("token-absolute");
        let token_path = write_file(&dir, "elsewhere/token.txt", b"synthetic-token\n");
        let text = format!(
            "[auth]\nmode = \"bearer\"\ntoken_file = \"{}\"\n\n[[destinations]]\nname = \"local\"\nkind = \"webhook\"\nurl = \"http://127.0.0.1:18081/ok\"\n",
            token_path.display()
        );
        let config_path = write_config(&dir, &text);
        let cfg = load_config(&config_path, None).unwrap();
        assert!(cfg.auth.authorizes(Some("synthetic-token")));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn sample_config_parses_as_local_trust_with_inline_destinations() {
        let sample = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.example.toml");
        let text = std::fs::read_to_string(&sample).unwrap();
        let cfg = parse_config_str(&text, None).unwrap();
        assert!(!cfg.auth.is_enabled());
        assert_eq!(cfg.destinations.len(), 6);
        assert!(cfg.destinations[0].headers().contains_key("Authorization"));
    }

    #[test]
    fn token_file_newline_rules_and_rotation_by_reload() {
        let dir = temp_dir("token-newlines");
        let config_path = write_config(&dir, AUTH_AND_ONE);

        // No trailing newline, one LF, and one CRLF are all accepted and
        // load the same token.
        for (contents, expected) in [
            (&b"synthetic-token"[..], "synthetic-token"),
            (&b"synthetic-token\n"[..], "synthetic-token"),
            (&b"synthetic-token\r\n"[..], "synthetic-token"),
        ] {
            write_file(&dir, "conf/auth-token.txt", contents);
            let cfg = load_config(&config_path, None).unwrap();
            assert!(cfg.auth.authorizes(Some(expected)), "{contents:?}");
        }

        // Startup-only: overwriting the file does not change an already
        // loaded config; reloading (a restart) picks up the rotation.
        write_file(&dir, "conf/auth-token.txt", b"synthetic-token\n");
        let before = load_config(&config_path, None).unwrap();
        write_file(&dir, "conf/auth-token.txt", b"rotated-token\n");
        assert!(before.auth.authorizes(Some("synthetic-token")));
        assert!(!before.auth.authorizes(Some("rotated-token")));
        let after = load_config(&config_path, None).unwrap();
        assert!(after.auth.authorizes(Some("rotated-token")));
        assert!(!after.auth.authorizes(Some("synthetic-token")));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn token_file_failures_fail_closed_without_leaking() {
        let dir = temp_dir("token-failures");
        let config_path = write_config(&dir, AUTH_AND_ONE);
        let dir_text = dir.display().to_string();

        // Missing file.
        let e = load_config(&config_path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["auth-token.txt", &dir_text]);

        // A directory is not a regular file.
        std::fs::create_dir_all(dir.join("conf/auth-token.txt")).unwrap();
        let e = load_config(&config_path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["auth-token.txt", &dir_text]);
        std::fs::remove_dir_all(dir.join("conf/auth-token.txt")).unwrap();

        let bad_contents: Vec<Vec<u8>> = vec![
            Vec::new(),                         // empty
            b"\n".to_vec(),                     // empty after stripping
            b"synthetic-token\n\n".to_vec(),    // second newline is a control
            b"synthetic-token\r".to_vec(),      // bare CR is a control
            b"synthetic-token\r\n\n".to_vec(),  // extra LF after CRLF
            b"synthetic token\n".to_vec(),      // space inside a token
            b"synthetic\ttoken\n".to_vec(),     // tab is a control
            b"synthetic-\xff-token\n".to_vec(), // not UTF-8
            vec![b'a'; 4097],                   // oversized
            b" synthetic-token\n".to_vec(),     // leading space
        ];
        for contents in &bad_contents {
            write_file(&dir, "conf/auth-token.txt", contents);
            let e = load_config(&config_path, None).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &["auth-token.txt", &dir_text, "synthetic-token", "synthetic"],
            );
            assert_no_leak(&format!("{e:?}"), &["synthetic-token"]);
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn applications_mode_loads_named_identities() {
        let dir = temp_dir("applications-valid");
        for (file, value) in [
            ("ci-current.txt", "token-ci-current"),
            ("ci-next.txt", "token-ci-next"),
            ("viewer.txt", "token-viewer"),
            ("operator.txt", "token-operator"),
            ("admin.txt", "token-admin-restricted"),
        ] {
            write_file(
                &dir,
                &format!("conf/{file}"),
                format!("{value}\n").as_bytes(),
            );
        }
        let text = r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "ci"
role = "sender"
destinations = ["local"]

[[auth.applications.credentials]]
token_file = "ci-current.txt"

[[auth.applications.credentials]]
token_file = "ci-next.txt"
expires_at = "2030-01-01T00:00:00Z"

[[auth.applications]]
id = "dashboard"
role = "viewer"
destinations = []

[[auth.applications.credentials]]
token_file = "viewer.txt"

[[auth.applications]]
id = "ops"
role = "operator"
destinations = ["local", "other"]

[[auth.applications.credentials]]
token_file = "operator.txt"

[[auth.applications]]
id = "boss"
role = "admin"
scopes = ["history"]
destinations = []

[[auth.applications.credentials]]
token_file = "admin.txt"

[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"

[[destinations]]
name = "other"
kind = "webhook"
url = "http://127.0.0.1:18081/other"
"#;
        let config_path = write_config(&dir, text);
        let cfg = load_config(&config_path, None).unwrap();
        let now = parse_expires_at("2026-01-01T00:00:00Z").unwrap();
        let auth = &cfg.auth;
        assert!(auth.is_enabled());

        // Overlapping credentials: both ci tokens authenticate as sender.
        for token in ["token-ci-current", "token-ci-next"] {
            let actor = auth.authenticate_at(Some(token), now).unwrap();
            assert_eq!(actor.application_id(), "ci");
            assert_eq!(actor.role(), Role::Sender);
            assert_eq!(actor.scopes(), &[Scope::Send]);
            assert!(actor.allows_destination("local"));
            assert!(!actor.allows_destination("other"));
        }

        let viewer = auth.authenticate_at(Some("token-viewer"), now).unwrap();
        assert_eq!(viewer.role(), Role::Viewer);
        assert!(viewer.can(Scope::History) && !viewer.can(Scope::Send));

        let operator = auth.authenticate_at(Some("token-operator"), now).unwrap();
        assert_eq!(operator.role(), Role::Operator);
        assert!(operator.can(Scope::Send) && operator.can(Scope::History));
        assert!(!operator.can(Scope::Admin));

        // Explicit scopes restrict the admin role: history only, and the
        // admin guard (a scope check) refuses it.
        let boss = auth
            .authenticate_at(Some("token-admin-restricted"), now)
            .unwrap();
        assert_eq!(boss.role(), Role::Admin);
        assert_eq!(boss.scopes(), &[Scope::History]);
        assert!(boss.require_admin().is_err());

        let rendered = format!("{cfg:?}");
        assert_no_leak(
            &rendered,
            &[
                "token-ci-current",
                "token-ci-next",
                "token-viewer",
                "token-operator",
                "token-admin-restricted",
                &dir.display().to_string(),
            ],
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one table of malformed applications configs
    fn applications_mode_malformed_configs_fail_closed() {
        let dir = temp_dir("applications-malformed");
        write_file(&dir, "conf/token.txt", b"token-one-synthetic\n");
        write_file(&dir, "conf/token2.txt", b"token-two-synthetic\n");
        write_file(&dir, "conf/token-dup.txt", b"token-one-synthetic\n");
        let dest = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
"#;
        let app = |id: &str, role: &str, extra: &str, destinations: &str, token: &str| {
            format!(
                "[[auth.applications]]\nid = \"{id}\"\nrole = \"{role}\"\n{extra}\ndestinations = {destinations}\n[[auth.applications.credentials]]\ntoken_file = \"{token}\"\n"
            )
        };
        let valid_app = app("ci", "sender", "", "[\"local\"]", "token.txt");
        let cases: Vec<String> = vec![
            format!("[auth]\nmode = \"applications\"\n{dest}"),
            format!("[auth]\nmode = \"applications\"\napplications = []\n{dest}"),
            format!("[auth]\nmode = \"bearer\"\ntoken_file = \"token.txt\"\n{valid_app}{dest}"),
            format!(
                "[auth]\nmode = \"applications\"\ntoken_file = \"token.txt\"\n{valid_app}{dest}"
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app("ci", "superuser-synthetic", "", "[\"local\"]", "token.txt")
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app(
                    "ci",
                    "sender",
                    "scopes = [\"publish\"]",
                    "[\"local\"]",
                    "token.txt"
                )
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app(
                    "ci",
                    "sender",
                    "scopes = [\"Send\"]",
                    "[\"local\"]",
                    "token.txt"
                )
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app(
                    "ci",
                    "sender",
                    "scopes = [\"send\", \"send\"]",
                    "[\"local\"]",
                    "token.txt"
                )
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app("ci", "sender", "", "[\"local\", \"local\"]", "token.txt")
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app("ci", "sender", "", "[\"ghost-dest\"]", "token.txt")
            ),
            format!(
                "[auth]\nmode = \"applications\"\n{}",
                app("Bad Id", "sender", "", "[\"local\"]", "token.txt")
            ),
            // Missing role field.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\ndestinations = [\"local\"]\n[[auth.applications.credentials]]\ntoken_file = \"token.txt\"\n{dest}"
            ),
            // Missing destinations field.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\nrole = \"sender\"\n[[auth.applications.credentials]]\ntoken_file = \"token.txt\"\n{dest}"
            ),
            // No credentials.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\nrole = \"sender\"\ndestinations = [\"local\"]\ncredentials = []\n{dest}"
            ),
            // Inline token instead of token_file.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\nrole = \"sender\"\ndestinations = [\"local\"]\n[[auth.applications.credentials]]\ntoken = \"token-one-synthetic\"\n{dest}"
            ),
            // Invalid expiry value.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\nrole = \"sender\"\ndestinations = [\"local\"]\n[[auth.applications.credentials]]\ntoken_file = \"token.txt\"\nexpires_at = \"next-tuesday-synthetic\"\n{dest}"
            ),
            // revoked must be a boolean.
            format!(
                "[auth]\nmode = \"applications\"\n[[auth.applications]]\nid = \"ci\"\nrole = \"sender\"\ndestinations = [\"local\"]\n[[auth.applications.credentials]]\ntoken_file = \"token.txt\"\nrevoked = \"yes\"\n{dest}"
            ),
            // Duplicate application ids.
            format!(
                "[auth]\nmode = \"applications\"\n{}{}{dest}",
                app("ci", "sender", "", "[\"local\"]", "token.txt"),
                app("ci", "viewer", "", "[]", "token2.txt")
            ),
            // Two credentials sharing one token value (different apps).
            format!(
                "[auth]\nmode = \"applications\"\n{}{}{dest}",
                app("one", "sender", "", "[\"local\"]", "token.txt"),
                app("two", "sender", "", "[\"local\"]", "token-dup.txt")
            ),
        ];
        for text in &cases {
            let config_path = write_config(&dir, text);
            let e = load_config(&config_path, None).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &[
                    "token-one-synthetic",
                    "token-two-synthetic",
                    "superuser-synthetic",
                    "next-tuesday-synthetic",
                    &dir.display().to_string(),
                ],
            );
            assert_no_leak(&format!("{e:?}"), &["token-one-synthetic"]);
        }

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn legacy_bearer_supports_expiry_and_revocation() {
        let dir = temp_dir("legacy-lifecycle");
        write_file(&dir, "conf/auth-token.txt", b"token-legacy-synthetic\n");
        let now = parse_expires_at("2026-01-01T00:00:00Z").unwrap();

        // Build the variants from AUTH_AND_ONE's destinations-only suffix.
        let suffix = &AUTH_AND_ONE[AUTH_AND_ONE.find("[[destinations]]").unwrap()..];
        for (extra, expected) in [
            (
                "expires_at = \"2000-01-01T00:00:00Z\"\n",
                AuthenticationFailure::ExpiredCredential,
            ),
            ("revoked = true\n", AuthenticationFailure::RevokedCredential),
        ] {
            let text = format!(
                "[auth]\nmode = \"bearer\"\ntoken_file = \"auth-token.txt\"\n{extra}\n{suffix}"
            );
            let config_path = write_config(&dir, &text);
            let cfg = load_config(&config_path, None).unwrap();
            assert_eq!(
                cfg.auth
                    .authenticate_at(Some("token-legacy-synthetic"), now)
                    .unwrap_err(),
                expected,
                "{}",
                expected.as_str()
            );
            assert!(!cfg.auth.authorizes(Some("token-legacy-synthetic")));
        }

        let live = format!(
            "[auth]\nmode = \"bearer\"\ntoken_file = \"auth-token.txt\"\nexpires_at = \"2030-01-01T00:00:00Z\"\n{suffix}"
        );
        let config_path = write_config(&dir, &live);
        let cfg = load_config(&config_path, None).unwrap();
        let actor = cfg
            .auth
            .authenticate_at(Some("token-legacy-synthetic"), now)
            .unwrap();
        assert_eq!(actor.application_id(), "legacy-bearer");
        assert!(actor.require_admin().is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn custom_resolver_replaces_file_resolution_and_its_errors_are_discarded() {
        use crate::secrets::{SecretReferenceResolver, SecretResolveError};

        struct MapResolver {
            values: BTreeMap<String, String>,
        }
        impl SecretReferenceResolver for MapResolver {
            fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
                // Deliberately leaky error text: the config layer must
                // discard it, which the assertions below pin.
                self.values.get(reference).cloned().ok_or_else(|| {
                    SecretResolveError::new(format!("missing reference {reference}"))
                })
            }
        }

        let text = r#"
[auth]
mode = "bearer"
token_file = "memory:legacy"

[[destinations]]
name = "local"
kind = "webhook"
url_file = "memory:url"
[destinations.header_files]
Authorization = "memory:header"
"#;
        let mut values = BTreeMap::new();
        values.insert("memory:legacy".to_owned(), "token-from-resolver".to_owned());
        values.insert(
            "memory:url".to_owned(),
            "http://127.0.0.1:18081/ok".to_owned(),
        );
        values.insert(
            "memory:header".to_owned(),
            "Bearer synthetic-header-from-resolver".to_owned(),
        );
        let resolver = MapResolver { values };
        let cfg = parse_config_str_with_resolver(text, None, &resolver).unwrap();
        assert!(cfg.auth.authorizes(Some("token-from-resolver")));
        assert_eq!(
            cfg.destinations[0].url().as_str(),
            "http://127.0.0.1:18081/ok"
        );
        assert_eq!(
            cfg.destinations[0].headers()["Authorization"],
            "Bearer synthetic-header-from-resolver"
        );

        let empty = MapResolver {
            values: BTreeMap::new(),
        };
        let e = parse_config_str_with_resolver(text, None, &empty).unwrap_err();
        assert_no_leak(
            &e.to_string(),
            &["memory:legacy", "memory:url", "memory:header"],
        );
    }

    #[test]
    fn vaelkeep_reference_loads_from_the_projected_mount() {
        let dir = temp_dir("vaelkeep-config");
        write_file(&dir, "conf/vaelkeep/ci-token", b"token-mounted-one\n");
        let text = r#"
[auth]
mode = "bearer"
token_file = "vaelkeep:ci-token"

[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
"#;
        let config_path = write_config(&dir, text);
        let cfg = load_config(&config_path, None).unwrap();
        assert!(cfg.auth.authorizes(Some("token-mounted-one")));

        // Startup-only: rotating the mounted file needs a reload.
        write_file(&dir, "conf/vaelkeep/ci-token", b"token-mounted-two\n");
        assert!(cfg.auth.authorizes(Some("token-mounted-one")));
        assert!(!cfg.auth.authorizes(Some("token-mounted-two")));
        let reloaded = load_config(&config_path, None).unwrap();
        assert!(reloaded.auth.authorizes(Some("token-mounted-two")));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn destination_file_sources_resolve_and_revalidate() {
        let dir = temp_dir("destination-files");
        write_file(
            &dir,
            "conf/hook-url.txt",
            b"http://127.0.0.1:18081/ok/file-dest\n",
        );
        write_file(
            &dir,
            "conf/auth-header.txt",
            b"Bearer synthetic-header-secret\r\n",
        );
        write_file(&dir, "conf/key-header.txt", b"synthetic-key-secret");
        let text = r#"
[[destinations]]
name = "filedest"
kind = "webhook"
url_file = "hook-url.txt"
[destinations.headers]
X-Inline = "inline-value"

[destinations.header_files]
Authorization = "auth-header.txt"
X-Key = "key-header.txt"
"#;
        let config_path = write_config(&dir, text);
        let cfg = load_config(&config_path, None).unwrap();
        let dest = &cfg.destinations[0];
        assert_eq!(dest.url().as_str(), "http://127.0.0.1:18081/ok/file-dest");
        assert_eq!(
            dest.headers()["Authorization"],
            "Bearer synthetic-header-secret"
        );
        assert_eq!(dest.headers()["X-Key"], "synthetic-key-secret");
        assert_eq!(dest.headers()["X-Inline"], "inline-value");

        // Debug never shows resolved values or the on-disk paths.
        let rendered = format!("{dest:?}");
        assert_no_leak(
            &rendered,
            &[
                "synthetic-header-secret",
                "synthetic-key-secret",
                "hook-url.txt",
                "auth-header.txt",
                "file-dest",
                &dir.display().to_string(),
            ],
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn destination_inline_url_and_headers_still_work() {
        let text = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
[destinations.headers]
Authorization = "Bearer synthetic-inline-secret"
"#;
        let cfg = parse_config_str(text, None).unwrap();
        assert_eq!(
            cfg.destinations[0].headers()["Authorization"],
            "Bearer synthetic-inline-secret"
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // one table of conflict/revalidation cases
    fn destination_conflicts_and_bad_file_values_are_rejected() {
        let dir = temp_dir("destination-conflicts");
        write_file(&dir, "conf/hook-url.txt", b"http://127.0.0.1:18081/ok\n");
        write_file(&dir, "conf/header.txt", b"synthetic-file-secret\n");

        // url and url_file together.
        let both = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
url_file = "hook-url.txt"
"#;
        let path = write_config(&dir, both);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["hook-url.txt"]);

        // Neither url nor url_file.
        let neither = r#"
[[destinations]]
name = "local"
kind = "webhook"
"#;
        let path = write_config(&dir, neither);
        assert!(load_config(&path, None).is_err());

        // Inline header vs file header colliding case-insensitively.
        let collide = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
[destinations.headers]
X-Key = "inline-secret-value"

[destinations.header_files]
x-key = "header.txt"
"#;
        let path = write_config(&dir, collide);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["header.txt", "inline-secret-value"]);

        // Two file headers colliding case-insensitively with each other.
        let collide_files = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"

[destinations.header_files]
X-Key = "header.txt"
x-key = "header.txt"
"#;
        let path = write_config(&dir, collide_files);
        assert!(load_config(&path, None).is_err());

        // Two inline headers colliding case-insensitively.
        let collide_inline = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
[destinations.headers]
X-Key = "one-secret-value"
x-key = "two-secret-value"
"#;
        let path = write_config(&dir, collide_inline);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["one-secret-value", "two-secret-value"]);

        // A url_file resolving to a remote plain-http URL is revalidated
        // and rejected like an inline one.
        write_file(
            &dir,
            "conf/hook-url.txt",
            b"http://hooks.example.com/secret-path\n",
        );
        let url_only = r#"
[[destinations]]
name = "local"
kind = "webhook"
url_file = "hook-url.txt"
"#;
        let path = write_config(&dir, url_only);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["secret-path", "hook-url.txt"]);

        // A header_file resolving to an over-long value is revalidated.
        write_file(
            &dir,
            "conf/header.txt",
            format!("{}\n", "v".repeat(513)).as_bytes(),
        );
        let long_header = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"

[destinations.header_files]
X-Key = "header.txt"
"#;
        let path = write_config(&dir, long_header);
        assert!(load_config(&path, None).is_err());

        // A header_file with an interior control character is rejected by
        // the file reader itself.
        write_file(&dir, "conf/header.txt", b"line1\nline2\n");
        let path = write_config(&dir, long_header);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["line1", "header.txt"]);

        // Missing url_file.
        let missing = r#"
[[destinations]]
name = "local"
kind = "webhook"
url_file = "missing-url.txt"
"#;
        let path = write_config(&dir, missing);
        let e = load_config(&path, None).unwrap_err();
        assert_no_leak(&e.to_string(), &["missing-url.txt"]);

        // Resolved header count over the bound (5 inline + 4 file = 9).
        for i in 0..4 {
            write_file(&dir, &format!("conf/h{i}.txt"), b"v\n");
        }
        let too_many = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
[destinations.headers]
H1 = "v"
H2 = "v"
H3 = "v"
H4 = "v"
H5 = "v"

[destinations.header_files]
H6 = "h0.txt"
H7 = "h1.txt"
H8 = "h2.txt"
H9 = "h3.txt"
"#;
        let path = write_config(&dir, too_many);
        assert!(load_config(&path, None).is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn server_config_debug_redacts_secrets_and_paths() {
        let dir = temp_dir("debug-redaction");
        write_file(&dir, "conf/auth-token.txt", b"synthetic-auth-token\n");
        write_file(
            &dir,
            "conf/hook-url.txt",
            b"http://127.0.0.1:18081/synthetic-url-secret\n",
        );
        let text = r#"
[auth]
mode = "bearer"
token_file = "auth-token.txt"

[[destinations]]
name = "local"
kind = "webhook"
url_file = "hook-url.txt"
[destinations.headers]
Authorization = "Bearer synthetic-header-secret"
"#;
        let config_path = write_config(&dir, text);
        let cfg = load_config(&config_path, None).unwrap();
        let rendered = format!("{cfg:?}");
        assert_no_leak(
            &rendered,
            &[
                "synthetic-auth-token",
                "synthetic-header-secret",
                "synthetic-url-secret",
                "auth-token.txt",
                "hook-url.txt",
                &dir.display().to_string(),
            ],
        );

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn auth_does_not_relax_the_loopback_bind_rule() {
        let dir = temp_dir("auth-loopback");
        write_file(&dir, "conf/auth-token.txt", b"synthetic-token\n");
        // A non-loopback bind is refused even with bearer auth configured;
        // auth is not a licence to expose the port.
        let text = format!("bind = \"0.0.0.0:8080\"\n{AUTH_AND_ONE}");
        let config_path = write_config(&dir, &text);
        let e = load_config(&config_path, None).unwrap_err();
        assert!(e.to_string().contains("loopback"), "{e}");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
