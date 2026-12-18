//! Operator-supplied destination and delivery configuration.
//!
//! Destinations are preconfigured by the operator (never by the caller):
//! a name, a driver kind, a URL, and optional static headers. Validation
//! errors here are startup errors for the operator; their messages never
//! contain URLs or header values, and [`DestinationConfig`]'s `Debug`
//! output redacts both for the same reason.

use std::collections::BTreeMap;
use std::net::IpAddr;

use url::{Host, Url};

use crate::driver::DriverKind;
use crate::notification::is_valid_destination_name;

/// Maximum number of static headers on one destination.
pub const MAX_DESTINATION_HEADERS: usize = 8;
/// Maximum size, in bytes, of one static header value.
pub const MAX_HEADER_VALUE_BYTES: usize = 512;
/// Minimum per-send timeout, in milliseconds.
pub const MIN_TIMEOUT_MS: u32 = 100;
/// Maximum per-send timeout, in milliseconds.
pub const MAX_TIMEOUT_MS: u32 = 30_000;
/// Minimum delivery concurrency.
pub const MIN_CONCURRENCY: usize = 1;
/// Maximum delivery concurrency.
pub const MAX_CONCURRENCY: usize = 16;
/// Maximum number of configured destinations.
pub const MAX_DESTINATIONS_CONFIGURED: usize = 256;

/// A configuration failure. The message is safe to show the operator:
/// it names the destination at most, never its URL or header values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    message: String,
}

impl ConfigError {
    /// Creates an error from a static, secret-free reason.
    #[must_use]
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }

    fn for_destination(name: &str, reason: &str) -> Self {
        Self {
            message: format!("destination `{name}`: {reason}"),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// One preconfigured destination.
///
/// The derived `Debug` output would print the URL and every header value,
/// both of which commonly carry webhook tokens, so `Debug` is implemented
/// manually to redact them (only the name, kind, and header count show).
#[derive(Clone)]
pub struct DestinationConfig {
    name: String,
    kind: DriverKind,
    url: Url,
    headers: BTreeMap<String, String>,
}

impl std::fmt::Debug for DestinationConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DestinationConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("url", &"<redacted>")
            .field(
                "headers",
                &format_args!("<{} header(s) redacted>", self.headers.len()),
            )
            .finish()
    }
}

const RESERVED_HEADERS: [&str; 3] = ["host", "content-length", "content-type"];

fn is_header_name_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn validate_headers(name: &str, headers: &BTreeMap<String, String>) -> Result<(), ConfigError> {
    if headers.len() > MAX_DESTINATION_HEADERS {
        return Err(ConfigError::for_destination(
            name,
            "too many static headers",
        ));
    }
    // HTTP header names are case-insensitive: `X-Key` and `x-key` are the
    // same header, so a destination may not carry both spellings. This
    // check runs on the fully resolved header set (inline and file-backed
    // alike), so a collision between the two sources is rejected here too.
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    for header_name in headers.keys() {
        if !seen.insert(header_name.to_ascii_lowercase()) {
            return Err(ConfigError::for_destination(
                name,
                "duplicate static header name (case-insensitive)",
            ));
        }
    }
    for (header_name, value) in headers {
        if header_name.is_empty()
            || !header_name.bytes().all(is_header_name_char)
            || RESERVED_HEADERS.contains(&header_name.to_ascii_lowercase().as_str())
        {
            return Err(ConfigError::for_destination(
                name,
                "invalid static header name",
            ));
        }
        if value.is_empty()
            || value.len() > MAX_HEADER_VALUE_BYTES
            || value.chars().any(char::is_control)
        {
            return Err(ConfigError::for_destination(
                name,
                "invalid static header value",
            ));
        }
    }
    Ok(())
}

fn validate_url(name: &str, url: &Url) -> Result<(), ConfigError> {
    let invalid = |reason: &str| ConfigError::for_destination(name, reason);
    if !matches!(url.scheme(), "http" | "https") {
        return Err(invalid("url scheme must be http or https"));
    }
    if url.host().is_none() {
        return Err(invalid("url must have a host"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid("url must not contain credentials"));
    }
    if url.fragment().is_some() {
        return Err(invalid("url must not contain a fragment"));
    }
    if url.scheme() == "http" && !is_loopback_host(url) {
        return Err(invalid(
            "plain http urls are only allowed for loopback hosts; use https",
        ));
    }
    Ok(())
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => IpAddr::V4(ip).is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).is_loopback(),
        Some(Host::Domain("localhost")) => true,
        _ => false,
    }
}

/// Whether `addr` is a loopback IP address (used for the server bind).
#[must_use]
pub fn is_loopback_ip(addr: &IpAddr) -> bool {
    addr.is_loopback()
}

impl DestinationConfig {
    /// Builds and validates one destination.
    ///
    /// `kind` is `webhook`/`generic`, `slack`, `teams`, or `discord`.
    /// Plain `http` URLs are accepted only for loopback hosts; remote
    /// destinations must use `https` so static header tokens are never
    /// sent in cleartext by accident.
    pub fn new(
        name: &str,
        kind: &str,
        url: &str,
        headers: BTreeMap<String, String>,
    ) -> Result<Self, ConfigError> {
        if !is_valid_destination_name(name) {
            return Err(ConfigError::new(
                "destination name is invalid (1-64 chars: lowercase letters, digits, '-', '_', starting with a letter or digit)",
            ));
        }
        let kind = DriverKind::parse(kind).ok_or_else(|| {
            ConfigError::for_destination(
                name,
                "unknown kind (expected webhook, slack, teams, or discord)",
            )
        })?;
        let url = Url::parse(url)
            .map_err(|_| ConfigError::for_destination(name, "url is not a valid URL"))?;
        validate_url(name, &url)?;
        validate_headers(name, &headers)?;
        Ok(Self {
            name: name.to_owned(),
            kind,
            url,
            headers,
        })
    }

    /// Returns the destination name callers send in `destinations`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Returns the driver kind for this destination.
    #[must_use]
    pub const fn kind(&self) -> DriverKind {
        self.kind
    }

    /// Returns the configured target URL. Never log this value alongside
    /// [`Self::headers`]: URLs and headers commonly carry webhook tokens.
    /// (`Debug` output redacts both.)
    #[must_use]
    pub fn url(&self) -> &Url {
        &self.url
    }

    /// Returns the static headers sent with every delivery to this
    /// destination. Values may be secrets; never log or echo them.
    #[must_use]
    pub fn headers(&self) -> &BTreeMap<String, String> {
        &self.headers
    }
}

/// Validates a whole destination set: count bounds and unique names.
pub fn validate_destinations(destinations: &[DestinationConfig]) -> Result<(), ConfigError> {
    if destinations.is_empty() || destinations.len() > MAX_DESTINATIONS_CONFIGURED {
        return Err(ConfigError::new(
            "configuration must define between 1 and 256 destinations",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for destination in destinations {
        if !seen.insert(destination.name()) {
            return Err(ConfigError::for_destination(
                destination.name(),
                "duplicate destination name",
            ));
        }
    }
    Ok(())
}

/// Delivery tuning shared by all destinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveryConfig {
    timeout_ms: u32,
    max_concurrency: usize,
}

impl Default for DeliveryConfig {
    fn default() -> Self {
        Self {
            timeout_ms: 3_000,
            max_concurrency: 4,
        }
    }
}

impl DeliveryConfig {
    /// Builds and validates delivery bounds.
    pub fn new(timeout_ms: u32, max_concurrency: usize) -> Result<Self, ConfigError> {
        if !(MIN_TIMEOUT_MS..=MAX_TIMEOUT_MS).contains(&timeout_ms) {
            return Err(ConfigError::new(
                "delivery timeout_ms must be between 100 and 30000",
            ));
        }
        if !(MIN_CONCURRENCY..=MAX_CONCURRENCY).contains(&max_concurrency) {
            return Err(ConfigError::new(
                "delivery max_concurrency must be between 1 and 16",
            ));
        }
        Ok(Self {
            timeout_ms,
            max_concurrency,
        })
    }

    /// Returns the per-send timeout in milliseconds.
    #[must_use]
    pub const fn timeout_ms(&self) -> u32 {
        self.timeout_ms
    }

    /// Returns the maximum simultaneous sends within one batch.
    #[must_use]
    pub const fn max_concurrency(&self) -> usize {
        self.max_concurrency
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn loopback_http_is_allowed_and_remote_http_is_not() {
        assert!(
            DestinationConfig::new(
                "local",
                "webhook",
                "http://127.0.0.1:9000/hook",
                BTreeMap::new()
            )
            .is_ok()
        );
        assert!(
            DestinationConfig::new("local6", "slack", "http://[::1]:9000/hook", BTreeMap::new())
                .is_ok()
        );
        let remote = DestinationConfig::new(
            "remote",
            "webhook",
            "http://hooks.example.com/hook",
            BTreeMap::new(),
        )
        .unwrap_err();
        assert!(!remote.to_string().contains("hooks.example.com"));
        assert!(
            DestinationConfig::new(
                "remote",
                "webhook",
                "https://hooks.example.com/hook",
                BTreeMap::new()
            )
            .is_ok()
        );
    }

    #[test]
    fn credentials_fragments_and_bad_schemes_are_rejected_safely() {
        for url in [
            "https://user:pass@hooks.example.com/hook",
            "https://hooks.example.com/hook#frag",
            "ftp://hooks.example.com/hook",
            "not a url",
        ] {
            let e = DestinationConfig::new("x", "webhook", url, BTreeMap::new()).unwrap_err();
            assert!(!e.to_string().contains("pass"), "{e}");
            assert!(!e.to_string().contains('#'), "{e}");
        }
    }

    #[test]
    fn header_rules() {
        assert!(
            DestinationConfig::new(
                "x",
                "webhook",
                "https://hooks.example.com/h",
                headers(&[("Authorization", "Bearer fake")])
            )
            .is_ok()
        );
        for bad in [
            headers(&[("Content-Type", "text/plain")]),
            headers(&[("Bad Name", "v")]),
            headers(&[("X-Ok", "line\nbreak")]),
            headers(&[("X-Ok", "")]),
        ] {
            assert!(
                DestinationConfig::new("x", "webhook", "https://hooks.example.com/h", bad).is_err()
            );
        }
    }

    #[test]
    fn header_names_colliding_case_insensitively_are_rejected() {
        let colliding = headers(&[("X-Key", "one-value"), ("x-key", "two-value")]);
        let e = DestinationConfig::new("x", "webhook", "https://hooks.example.com/h", colliding)
            .unwrap_err();
        assert!(!e.to_string().contains("one-value"), "{e}");
        assert!(!e.to_string().contains("two-value"), "{e}");

        // Same spelling differing only in case is the same HTTP header even
        // when it arrives through one source; distinct names still pass.
        assert!(
            DestinationConfig::new(
                "x",
                "webhook",
                "https://hooks.example.com/h",
                headers(&[("X-Key", "v"), ("X-Other", "v")]),
            )
            .is_ok()
        );
    }

    #[test]
    fn debug_output_redacts_url_and_header_values() {
        let dest = DestinationConfig::new(
            "x",
            "webhook",
            "https://hooks.example.com/synthetic-url-secret",
            headers(&[("Authorization", "Bearer synthetic-header-secret")]),
        )
        .unwrap();
        let rendered = format!("{dest:?}");
        assert!(rendered.contains("\"x\""), "{rendered}");
        assert!(!rendered.contains("synthetic-url-secret"), "{rendered}");
        assert!(!rendered.contains("hooks.example.com"), "{rendered}");
        assert!(!rendered.contains("synthetic-header-secret"), "{rendered}");
        assert!(!rendered.contains("Bearer"), "{rendered}");
    }

    #[test]
    fn names_kinds_and_sets_are_validated() {
        assert!(
            DestinationConfig::new(
                "Bad Name",
                "webhook",
                "https://h.example/x",
                BTreeMap::new()
            )
            .is_err()
        );
        assert!(
            DestinationConfig::new("ok", "email", "https://h.example/x", BTreeMap::new()).is_err()
        );
        let a =
            DestinationConfig::new("a", "webhook", "https://h.example/x", BTreeMap::new()).unwrap();
        let dup =
            DestinationConfig::new("a", "slack", "https://h.example/y", BTreeMap::new()).unwrap();
        assert!(validate_destinations(&[a.clone(), dup]).is_err());
        assert!(validate_destinations(&[]).is_err());
        assert!(validate_destinations(&[a]).is_ok());
        assert!(DeliveryConfig::new(99, 4).is_err());
        assert!(DeliveryConfig::new(3_000, 17).is_err());
        assert!(DeliveryConfig::new(3_000, 4).is_ok());
    }
}
