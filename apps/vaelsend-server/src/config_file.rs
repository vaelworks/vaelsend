//! TOML operator configuration for the server.
//!
//! The file names a loopback `bind` address, delivery bounds, and the
//! preconfigured destinations callers may target by name. Parse and
//! validation failures are startup errors with static, secret-free
//! messages: config file contents, URLs, and header values are never
//! echoed (a TOML parse error could otherwise quote a token).

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::Deserialize;
use vaelsend_core::{DeliveryConfig, DestinationConfig, validate_destinations};

/// Default bind when neither file nor override names one (loopback).
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";

/// A configuration loading failure, safe to print at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigLoadError {
    message: String,
}

impl ConfigLoadError {
    fn new(message: &str) -> Self {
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
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Loopback bind address the server listens on.
    pub bind: SocketAddr,
    /// Delivery timeout/concurrency bounds.
    pub delivery: DeliveryConfig,
    /// Preconfigured destinations, by name.
    pub destinations: Vec<DestinationConfig>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFileConfig {
    #[serde(default)]
    bind: Option<String>,
    #[serde(default)]
    delivery: RawDelivery,
    destinations: Vec<RawDestination>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDelivery {
    #[serde(default)]
    timeout_ms: Option<u32>,
    #[serde(default)]
    max_concurrency: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestination {
    name: String,
    kind: String,
    url: String,
    #[serde(default)]
    headers: BTreeMap<String, String>,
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

/// Loads and validates configuration from a TOML file.
///
/// `bind_override` (CLI `--bind` / `VAELSEND_BIND`) wins over the file
/// value, which wins over [`DEFAULT_BIND`]. `bind` must be a loopback
/// address; anything else is a startup error.
pub fn load_config(
    path: &Path,
    bind_override: Option<&str>,
) -> Result<ServerConfig, ConfigLoadError> {
    let text = std::fs::read_to_string(path)
        .map_err(|_| ConfigLoadError::new("cannot read config file"))?;
    parse_config_str(&text, bind_override)
}

/// Parses and validates configuration from TOML text.
pub fn parse_config_str(
    text: &str,
    bind_override: Option<&str>,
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
        let built = DestinationConfig::new(
            &destination.name,
            &destination.kind,
            &destination.url,
            destination.headers,
        )
        .map_err(|e| ConfigLoadError::new(&e.to_string()))?;
        destinations.push(built);
    }
    validate_destinations(&destinations).map_err(|e| ConfigLoadError::new(&e.to_string()))?;
    Ok(ServerConfig {
        bind,
        delivery,
        destinations,
    })
}

/// Whether `ip` is loopback (re-exported convenience for callers holding
/// a bare [`IpAddr`]).
#[must_use]
pub fn is_loopback(ip: &IpAddr) -> bool {
    ip.is_loopback()
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: &str = r#"
[[destinations]]
name = "local"
kind = "webhook"
url = "http://127.0.0.1:18081/ok"
"#;

    #[test]
    fn valid_minimal_config_uses_defaults() {
        let cfg = parse_config_str(ONE, None).unwrap();
        assert_eq!(cfg.bind.to_string(), DEFAULT_BIND);
        assert_eq!(cfg.delivery.timeout_ms(), 3_000);
        assert_eq!(cfg.destinations.len(), 1);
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
}
