//! TOML operator configuration for the server.
//!
//! The file names a loopback `bind` address, delivery bounds, the
//! preconfigured destinations callers may target by name, and an optional
//! `[auth]` bearer gate. Parse and validation failures are startup errors
//! with static, secret-free messages: config file contents, file paths,
//! URLs, and header values are never echoed (a TOML parse error could
//! otherwise quote a token).
//!
//! Secret values may live in files instead of the TOML itself:
//! `[auth] token_file`, a destination's `url_file`, and a destination's
//! `header_files` (a map of header name to file path, next to the inline
//! `headers` map). References are resolved at startup only, relative to
//! the config file's directory (absolute paths are used as-is), and the
//! resolved values are revalidated exactly like inline ones. Rotating a
//! secret file therefore takes effect only after a restart, which loads
//! a fresh snapshot. [`parse_config_str`] rejects file references
//! outright because it has no config directory to resolve them against.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use serde::Deserialize;
use vaelsend_core::{DeliveryConfig, DestinationConfig, validate_destinations};

/// Default bind when neither file nor override names one (loopback).
pub const DEFAULT_BIND: &str = "127.0.0.1:8080";

/// Maximum raw size, in bytes, of a startup secret file (`token_file`,
/// `url_file`, or a `header_files` entry), before its trailing newline is
/// stripped. Resolved values are additionally revalidated by their normal
/// rules (for example a header value is at most 512 bytes).
pub const MAX_SECRET_FILE_BYTES: u64 = 4096;

/// Compares two byte strings without early exit: the loop always runs to
/// the longer length and folds both the length difference and every byte
/// difference into one accumulator, so the comparison does not
/// short-circuit on the first mismatch. Used for the bearer token, where
/// an early-exit compare would leak the matching prefix through timing.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut accumulator = a.len() ^ b.len();
    let longest = a.len().max(b.len());
    for index in 0..longest {
        let left = if index < a.len() { a[index] } else { 0 };
        let right = if index < b.len() { b[index] } else { 0 };
        accumulator |= usize::from(left ^ right);
    }
    accumulator == 0
}

/// A validated bearer token. The token is a secret: it is never logged,
/// and its `Debug` output is redacted.
#[derive(Clone)]
pub struct BearerToken(String);

impl BearerToken {
    /// Builds a bearer token from an already-resolved (non-file) value,
    /// validating it exactly like a token read from `token_file`: it must
    /// be non-empty, bounded, and contain only visible ASCII other than
    /// space (the characters legal inside an `Authorization: Bearer …`
    /// header).
    pub fn new(token: impl Into<String>) -> Result<Self, ConfigLoadError> {
        let token = token.into();
        let valid = !token.is_empty()
            && (token.len() as u64) <= MAX_SECRET_FILE_BYTES
            && token.bytes().all(|byte| (0x21..=0x7e).contains(&byte));
        if !valid {
            return Err(ConfigLoadError::new("auth bearer token is invalid"));
        }
        Ok(Self(token))
    }

    /// Returns the token value. Sensitive: never log, echo, or format this
    /// into an error message.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether `presented` matches this token, compared in constant time
    /// (see [`constant_time_eq`]).
    #[must_use]
    pub fn verify(&self, presented: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), presented.as_bytes())
    }
}

impl fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BearerToken(REDACTED)")
    }
}

impl PartialEq for BearerToken {
    fn eq(&self, other: &Self) -> bool {
        // Equality on tokens goes through the constant-time compare too,
        // so no caller can accidentally use a short-circuiting comparison.
        self.verify(other.as_str())
    }
}

impl Eq for BearerToken {}

/// Caller authentication for `POST /v1/notifications`.
///
/// Absent `[auth]` in the config file yields [`AuthConfig::local_trust`]:
/// no credential is checked and any local process that can reach the
/// loopback port may post (the historical local-trust boundary). When
/// `[auth]` is present it must name exactly `mode = "bearer"` plus a
/// `token_file`; anything else is a startup error and the server refuses
/// to start rather than silently running unauthenticated.
#[derive(Clone, PartialEq, Eq)]
pub struct AuthConfig {
    token: Option<BearerToken>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self::local_trust()
    }
}

impl AuthConfig {
    /// Authentication disabled: the local-trust model applies.
    #[must_use]
    pub const fn local_trust() -> Self {
        Self { token: None }
    }

    /// Bearer-token authentication with an already-resolved token value
    /// (for example one read from a `token_file` at startup, or a test
    /// fixture). The token is validated like a file-backed one.
    pub fn bearer(token: impl Into<String>) -> Result<Self, ConfigLoadError> {
        Ok(Self {
            token: Some(BearerToken::new(token)?),
        })
    }

    /// Whether a bearer token is configured (and therefore required).
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.token.is_some()
    }

    /// Whether a request presenting `presented` may proceed. Local trust
    /// admits everything; bearer mode admits only an exact (constant-time
    /// compared) token match. The HTTP handler extracts `presented` from
    /// the `Authorization` header before calling this.
    #[must_use]
    pub fn authorizes(&self, presented: Option<&str>) -> bool {
        match (&self.token, presented) {
            (None, _) => true,
            (Some(expected), Some(presented)) => expected.verify(presented),
            (Some(_), None) => false,
        }
    }
}

impl fmt::Debug for AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_enabled() {
            f.debug_struct("AuthConfig")
                .field("mode", &"bearer")
                .field("token", &"<redacted>")
                .finish()
        } else {
            f.debug_struct("AuthConfig")
                .field("mode", &"local-trust")
                .finish()
        }
    }
}

/// A configuration loading failure, safe to print at startup. Messages
/// are static: they never contain file paths or file contents.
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
}

impl ServerConfig {
    /// Builds a server configuration from already-validated parts.
    #[must_use]
    pub fn new(
        bind: SocketAddr,
        delivery: DeliveryConfig,
        destinations: Vec<DestinationConfig>,
        auth: AuthConfig,
    ) -> Self {
        Self {
            bind,
            delivery,
            destinations,
            auth,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuth {
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    token_file: Option<String>,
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

/// Loads and validates configuration from a TOML file.
///
/// `bind_override` (CLI `--bind` / `VAELSEND_BIND`) wins over the file
/// value, which wins over [`DEFAULT_BIND`]. `bind` must be a loopback
/// address; anything else is a startup error, with or without auth.
///
/// File references (`token_file`, `url_file`, `header_files`) are read
/// once, here at startup, relative to the config file's directory, and
/// the resolved configuration is revalidated as a whole. Any malformed
/// config — including an unreadable, oversized, or invalid secret file —
/// is a startup error: the server fails closed instead of starting with
/// a partially resolved configuration.
pub fn load_config(
    path: &Path,
    bind_override: Option<&str>,
) -> Result<ServerConfig, ConfigLoadError> {
    let text = std::fs::read_to_string(path)
        .map_err(|_| ConfigLoadError::new("cannot read config file"))?;
    let base_dir = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parse_config_with_base(&text, bind_override, Some(base_dir))
}

/// Parses and validates configuration from TOML text.
///
/// Because there is no config file (and therefore no config directory),
/// any file reference — `token_file`, `url_file`, or a `header_files`
/// entry — is rejected as a startup error rather than resolved against
/// the process working directory.
pub fn parse_config_str(
    text: &str,
    bind_override: Option<&str>,
) -> Result<ServerConfig, ConfigLoadError> {
    parse_config_with_base(text, bind_override, None)
}

fn parse_config_with_base(
    text: &str,
    bind_override: Option<&str>,
    base_dir: Option<&Path>,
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
    let auth = resolve_auth(raw.auth, base_dir)?;
    let mut destinations = Vec::with_capacity(raw.destinations.len());
    for destination in raw.destinations {
        destinations.push(resolve_destination(destination, base_dir)?);
    }
    validate_destinations(&destinations).map_err(|e| ConfigLoadError::new(&e.to_string()))?;
    Ok(ServerConfig {
        bind,
        delivery,
        destinations,
        auth,
    })
}

fn resolve_auth(
    raw_auth: Option<RawAuth>,
    base_dir: Option<&Path>,
) -> Result<AuthConfig, ConfigLoadError> {
    let Some(RawAuth { mode, token_file }) = raw_auth else {
        return Ok(AuthConfig::local_trust());
    };
    if mode.as_deref() != Some("bearer") {
        return Err(ConfigLoadError::new(
            "auth mode must be \"bearer\" when [auth] is configured",
        ));
    }
    let Some(reference) = token_file else {
        return Err(ConfigLoadError::new(
            "auth token_file is required when [auth] is configured",
        ));
    };
    let Some(base_dir) = base_dir else {
        return Err(ConfigLoadError::new(
            "auth token_file requires a config file (it cannot be resolved from a config string)",
        ));
    };
    let token = read_secret_file(base_dir, &reference, "auth token file")?;
    AuthConfig::bearer(token)
}

fn resolve_destination(
    raw: RawDestination,
    base_dir: Option<&Path>,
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
        (None, Some(reference)) => {
            let Some(base_dir) = base_dir else {
                return Err(ConfigLoadError::new(
                    "destination url_file requires a config file (it cannot be resolved from a config string)",
                ));
            };
            read_secret_file(base_dir, &reference, "destination url file")?
        }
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
        let Some(base_dir) = base_dir else {
            return Err(ConfigLoadError::new(
                "destination header_files require a config file (they cannot be resolved from a config string)",
            ));
        };
        let value = read_secret_file(base_dir, &reference, "destination header file")?;
        resolved_headers.insert(header_name, value);
    }

    // Revalidate the fully resolved destination: URL rules (https for
    // remote hosts, no credentials or fragments) and header rules
    // (names, reserved headers, value bounds, at most 8 headers) apply
    // to file-sourced values exactly as to inline ones.
    DestinationConfig::new(&name, &kind, &resolved_url, resolved_headers)
        .map_err(|e| ConfigLoadError::new(&e.to_string()))
}

/// Reads one startup secret file: a bounded, regular, UTF-8 file whose
/// contents have exactly one trailing LF or CRLF stripped (editors add
/// one; a second one is a control character in the value and rejected,
/// as are tabs and any other control characters anywhere in the value).
///
/// `reference` is resolved against `base_dir` (the config file's
/// directory); an absolute reference is used as-is. Every failure is a
/// static error naming only `label` (a fixed internal string): the path
/// and the file contents never appear in the message.
fn read_secret_file(
    base_dir: &Path,
    reference: &str,
    label: &str,
) -> Result<String, ConfigLoadError> {
    let invalid = |reason: &str| ConfigLoadError::new(&format!("{label} {reason}"));
    if reference.is_empty() || reference.chars().any(char::is_control) {
        return Err(invalid("reference is invalid"));
    }
    let path = base_dir.join(reference);
    let file = std::fs::File::open(&path).map_err(|_| invalid("cannot be read"))?;
    let metadata = file.metadata().map_err(|_| invalid("cannot be read"))?;
    if !metadata.is_file() {
        return Err(invalid("is not a regular file"));
    }
    if metadata.len() > MAX_SECRET_FILE_BYTES {
        return Err(invalid("exceeds the maximum size"));
    }
    // Read at most one byte past the bound so a file that grows between
    // the metadata check and the read is still rejected, never loaded
    // unbounded.
    let mut bytes = Vec::new();
    file.take(MAX_SECRET_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid("cannot be read"))?;
    if bytes.len() as u64 > MAX_SECRET_FILE_BYTES {
        return Err(invalid("exceeds the maximum size"));
    }
    let text = String::from_utf8(bytes).map_err(|_| invalid("is not valid UTF-8"))?;
    let value = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    if value.is_empty() {
        return Err(invalid("is empty"));
    }
    if value.chars().any(char::is_control) || value.contains('\u{feff}') {
        return Err(invalid("contains invalid characters"));
    }
    Ok(value.to_owned())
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
