//! Startup secret-file resolution behind a replaceable interface.
//!
//! Config file references (`token_file`, `url_file`, `header_files`
//! entries) name secrets indirectly; a [`SecretReferenceResolver`]
//! turns a reference into its resolved value once, at config load. The
//! resolvers shipped here read only local files:
//!
//! - [`LocalFileSecretResolver`] resolves a plain path relative to the
//!   config file's directory (absolute paths are used as-is). This is
//!   the historical `*_file` behaviour.
//! - [`VaelKeepMountResolver`] resolves a logical name under an
//!   operator-projected mount directory. `VaelKeep` secrets reach the
//!   server as files projected into that mount (for example by the
//!   operator's deployment tooling); no `VaelKeep` network API is called
//!   or assumed — there is no invented remote interface to get wrong.
//! - [`CompositeSecretResolver`] dispatches on the reference: a
//!   `vaelkeep:<name>` reference goes to the mount resolver, anything
//!   else to the local file resolver. `load_config` uses it with the
//!   mount rooted at `<config-dir>/vaelkeep/`.
//! - [`RejectingSecretResolver`] resolves nothing; `parse_config_str`
//!   uses it so config strings reject every file reference.
//!
//! All file-backed resolvers share [`read_bounded_secret_file`] rules:
//! a regular UTF-8 file of at most [`MAX_SECRET_FILE_BYTES`] bytes, with
//! exactly one trailing LF or CRLF stripped and every other control
//! character rejected. Failures are always closed: an unresolvable
//! reference is a startup error, and neither resolver errors nor the
//! config layer's errors ever contain the reference, a path, or file
//! contents.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Maximum raw size, in bytes, of a startup secret file, before its
/// trailing newline is stripped. Resolved values are additionally
/// revalidated by their normal rules (for example a header value is at
/// most 512 bytes).
pub const MAX_SECRET_FILE_BYTES: u64 = 4096;

/// A secret resolution failure. Messages are static and secret-free:
/// implementations must never include the reference, a filesystem path,
/// or file contents in an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretResolveError {
    message: String,
}

impl SecretResolveError {
    /// Creates an error from a static, secret-free reason.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for SecretResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for SecretResolveError {}

/// Resolves one config secret reference to its value at startup.
///
/// Implementations must fail closed (an `Err` for anything they cannot
/// resolve exactly) and must not leak the reference, paths, or contents
/// into errors. The config layer discards resolver error details and
/// substitutes its own static message, so even a careless implementation
/// cannot leak through startup errors.
pub trait SecretReferenceResolver: Send + Sync {
    /// Resolves `reference` to the secret value it names.
    ///
    /// # Errors
    /// Returns an error when the reference cannot be resolved.
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError>;
}

/// Reads one bounded secret file (see the module docs for the rules).
///
/// # Errors
/// Returns a static, secret-free error for a missing, non-regular,
/// oversized, non-UTF-8, empty, or control-character-bearing file.
pub fn read_bounded_secret_file(path: &Path) -> Result<String, SecretResolveError> {
    let invalid = |reason: &str| SecretResolveError::new(format!("secret file {reason}"));
    let file = std::fs::File::open(path).map_err(|_| invalid("cannot be read"))?;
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

fn invalid_reference() -> SecretResolveError {
    SecretResolveError::new("secret reference is invalid")
}

/// Resolves plain file paths relative to a base directory (the config
/// file's directory for `load_config`); absolute paths are used as-is.
pub struct LocalFileSecretResolver {
    base_dir: PathBuf,
}

impl LocalFileSecretResolver {
    /// Creates a resolver rooted at `base_dir`.
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    /// Returns the directory relative references resolve against.
    #[must_use]
    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
}

impl fmt::Debug for LocalFileSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The base directory is a filesystem path: never printed.
        f.debug_struct("LocalFileSecretResolver")
            .field("base_dir", &"<redacted>")
            .finish()
    }
}

impl SecretReferenceResolver for LocalFileSecretResolver {
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
        if reference.is_empty() || reference.chars().any(char::is_control) {
            return Err(invalid_reference());
        }
        let path = self.base_dir.join(reference);
        read_bounded_secret_file(&path)
    }
}

/// Whether `name` is a safe logical name inside a projected secret
/// mount: non-empty `/`-separated segments of letters, digits, `-`,
/// `_`, and `.`, with no empty, `.` or `..` segment (so the resolved
/// path cannot escape the mount) and no absolute or backslash form.
fn is_valid_mounted_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.starts_with('/')
        && !name.contains('\\')
        && name.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        })
}

/// Resolves logical names under an operator-projected secret mount.
///
/// This is the `VaelKeep` integration point: the operator (or their
/// deployment tooling) projects VaelKeep-held secrets as files under
/// the mount root — a directory like `<config-dir>/vaelkeep/` — and
/// config references name them as `vaelkeep:<name>` (through
/// [`CompositeSecretResolver`]). Nothing here calls a `VaelKeep` service;
/// if a future `VaelKeep` API is adopted, it would slot in as another
/// [`SecretReferenceResolver`] implementation behind the same fail-closed
/// startup resolution.
pub struct VaelKeepMountResolver {
    mount_root: PathBuf,
}

impl VaelKeepMountResolver {
    /// Creates a resolver rooted at the projected mount directory.
    pub fn new(mount_root: impl Into<PathBuf>) -> Self {
        Self {
            mount_root: mount_root.into(),
        }
    }

    /// Returns the mount directory logical names resolve under.
    #[must_use]
    pub fn mount_root(&self) -> &Path {
        &self.mount_root
    }
}

impl fmt::Debug for VaelKeepMountResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaelKeepMountResolver")
            .field("mount_root", &"<redacted>")
            .finish()
    }
}

impl SecretReferenceResolver for VaelKeepMountResolver {
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
        if !is_valid_mounted_name(reference) {
            return Err(invalid_reference());
        }
        let path = self.mount_root.join(reference);
        read_bounded_secret_file(&path)
    }
}

/// Dispatches references: `vaelkeep:<name>` to the mount resolver,
/// everything else to the local file resolver.
pub struct CompositeSecretResolver {
    local: LocalFileSecretResolver,
    vaelkeep: VaelKeepMountResolver,
}

impl CompositeSecretResolver {
    /// Creates a composite from its two parts.
    #[must_use]
    pub const fn new(local: LocalFileSecretResolver, vaelkeep: VaelKeepMountResolver) -> Self {
        Self { local, vaelkeep }
    }

    /// The `load_config` default: plain paths relative to the config
    /// file's directory, `VaelKeep` mounts under its `vaelkeep/`
    /// subdirectory.
    #[must_use]
    pub fn for_config_dir(config_dir: impl Into<PathBuf>) -> Self {
        let base_dir = config_dir.into();
        let mount_root = base_dir.join("vaelkeep");
        Self::new(
            LocalFileSecretResolver::new(base_dir),
            VaelKeepMountResolver::new(mount_root),
        )
    }
}

impl fmt::Debug for CompositeSecretResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompositeSecretResolver")
            .field("local", &self.local)
            .field("vaelkeep", &self.vaelkeep)
            .finish()
    }
}

impl SecretReferenceResolver for CompositeSecretResolver {
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
        if let Some(name) = reference.strip_prefix("vaelkeep:") {
            self.vaelkeep.resolve_secret(name)
        } else {
            self.local.resolve_secret(reference)
        }
    }
}

/// A resolver that rejects every reference. `parse_config_str` uses it
/// so config strings fail closed on any file reference.
#[derive(Debug, Clone, Copy, Default)]
pub struct RejectingSecretResolver;

impl SecretReferenceResolver for RejectingSecretResolver {
    fn resolve_secret(&self, _reference: &str) -> Result<String, SecretResolveError> {
        Err(SecretResolveError::new(
            "secret references require a config file",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let serial = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "vaelsend-secrets-test-{label}-{}-{serial}",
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

    fn assert_no_leak(rendered: &str, secrets: &[&str]) {
        for secret in secrets.iter().filter(|secret| !secret.is_empty()) {
            assert!(
                !rendered.contains(secret),
                "rendered text leaked {secret:?}: {rendered}"
            );
        }
    }

    #[test]
    fn local_resolver_reads_relative_and_absolute_and_fails_closed() {
        let dir = temp_dir("local");
        write_file(&dir, "secrets/token.txt", b"synthetic-value\r\n");
        write_file(&dir, "elsewhere.txt", b"absolute-value\n");
        let resolver = LocalFileSecretResolver::new(&dir);

        assert_eq!(
            resolver.resolve_secret("secrets/token.txt").unwrap(),
            "synthetic-value"
        );
        let absolute = dir.join("elsewhere.txt");
        assert_eq!(
            resolver.resolve_secret(absolute.to_str().unwrap()).unwrap(),
            "absolute-value"
        );

        for reference in ["missing.txt", "", "secrets", "with\ttab"] {
            let e = resolver.resolve_secret(reference).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &[&dir.display().to_string(), "synthetic-value", reference],
            );
        }

        // Resolver Debug never prints the base path.
        let rendered = format!("{resolver:?}");
        assert_no_leak(&rendered, &[&dir.display().to_string()]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn mounted_resolver_reads_projected_names_and_rejects_escapes() {
        let dir = temp_dir("vaelkeep-mount");
        write_file(&dir, "vaelkeep/ci-token", b"synthetic-mounted-token\n");
        write_file(&dir, "vaelkeep/team/api-key.v2", b"synthetic-nested\n");
        write_file(&dir, "outside.txt", b"outside-value\n");
        let resolver = VaelKeepMountResolver::new(dir.join("vaelkeep"));

        assert_eq!(
            resolver.resolve_secret("ci-token").unwrap(),
            "synthetic-mounted-token"
        );
        assert_eq!(
            resolver.resolve_secret("team/api-key.v2").unwrap(),
            "synthetic-nested"
        );
        for reference in [
            "../outside.txt",
            "team/../../outside.txt",
            "/etc/passwd",
            "team//api-key.v2",
            "..",
            ".",
            "with space",
            "with:colon",
            "",
        ] {
            let e = resolver.resolve_secret(reference).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &["outside-value", &dir.display().to_string()],
            );
        }
        let rendered = format!("{resolver:?}");
        assert_no_leak(&rendered, &[&dir.display().to_string()]);

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn composite_dispatches_vaelkeep_references_to_the_mount() {
        let dir = temp_dir("composite");
        write_file(&dir, "plain.txt", b"plain-value\n");
        write_file(&dir, "vaelkeep/mounted", b"mounted-value\n");
        let resolver = CompositeSecretResolver::for_config_dir(&dir);

        assert_eq!(resolver.resolve_secret("plain.txt").unwrap(), "plain-value");
        assert_eq!(
            resolver.resolve_secret("vaelkeep:mounted").unwrap(),
            "mounted-value"
        );
        assert!(resolver.resolve_secret("vaelkeep:missing").is_err());
        assert!(resolver.resolve_secret("vaelkeep:../plain.txt").is_err());

        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rejecting_resolver_resolves_nothing() {
        let resolver = RejectingSecretResolver;
        assert!(resolver.resolve_secret("anything.txt").is_err());
        assert!(resolver.resolve_secret("vaelkeep:token").is_err());
    }

    #[test]
    fn bounded_reader_enforces_the_file_rules() {
        let dir = temp_dir("bounded");
        let path = write_file(&dir, "value.txt", b"one\ntwo\n");
        let e = read_bounded_secret_file(&path).unwrap_err();
        assert_no_leak(&e.to_string(), &["one", "two"]);

        write_file(&dir, "value.txt", b"two-newlines\n\n");
        assert!(read_bounded_secret_file(&path).is_err());

        write_file(&dir, "value.txt", vec![b'a'; 4097].as_slice());
        assert!(read_bounded_secret_file(&path).is_err());

        write_file(&dir, "value.txt", b"not-utf8-\xff\n");
        assert!(read_bounded_secret_file(&path).is_err());

        write_file(&dir, "value.txt", b"clean-value\r\n");
        assert_eq!(read_bounded_secret_file(&path).unwrap(), "clean-value");

        std::fs::remove_dir_all(&dir).unwrap();
    }
}
