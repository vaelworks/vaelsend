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
//!
//! Opening is FIFO-safe on Unix: files are opened with
//! `O_RDONLY|O_NONBLOCK` (via `OpenOptionsExt::custom_flags`) and the
//! *opened handle's* metadata must prove a regular file before anything
//! is read, so a FIFO/device/directory at a secret path is rejected
//! promptly instead of blocking forever in `open(2)`. (On non-Unix
//! targets `File::open` is used as-is; the metadata-before-read check
//! still applies, but the open itself follows that platform's blocking
//! behaviour for special files — the supported deployment target is
//! Unix/Linux.) Mounted references additionally enforce containment:
//! the canonicalized target must stay under the canonicalized mount
//! root, and the opened file itself is revalidated against the mount
//! before it is read (see [`VaelKeepMountResolver`]).

use std::fmt;
use std::fs::File;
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

/// `O_NONBLOCK` flag values for the Unix open path (Linux/Android use
/// `0o4000`; macOS and the BSDs use `0x0004`). Other Unix targets have
/// no entry here and fail to compile rather than silently falling back
/// to a blocking open.
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
    target_os = "freebsd",
    target_os = "netbsd",
    target_os = "openbsd",
    target_os = "dragonfly"
))]
const SECRET_OPEN_FLAGS: i32 = 0x0004;
#[cfg(any(target_os = "linux", target_os = "android"))]
const SECRET_OPEN_FLAGS: i32 = 0o4000;

/// Opens a secret file without ever blocking on a FIFO: on Unix the
/// open uses `O_NONBLOCK` (see the module docs), so the caller can
/// inspect the opened handle and reject non-regular files before
/// reading. On non-Unix targets this is a plain `File::open`.
fn open_secret_file(path: &Path) -> Result<File, SecretResolveError> {
    let invalid = SecretResolveError::new("secret file cannot be read");
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(SECRET_OPEN_FLAGS)
            .open(path)
            .map_err(|_| invalid)
    }
    #[cfg(not(unix))]
    {
        File::open(path).map_err(|_| invalid)
    }
}

/// Reads one bounded secret file (see the module docs for the rules).
///
/// # Errors
/// Returns a static, secret-free error for a missing, non-regular,
/// oversized, non-UTF-8, empty, or control-character-bearing file.
pub fn read_bounded_secret_file(path: &Path) -> Result<String, SecretResolveError> {
    let file = open_secret_file(path)?;
    read_open_secret_file(file)
}

/// Applies the bounded-file rules to an already-opened handle: its
/// metadata must prove a regular file within the size bound before any
/// bytes are read from it.
fn read_open_secret_file(file: File) -> Result<String, SecretResolveError> {
    let invalid = |reason: &str| SecretResolveError::new(format!("secret file {reason}"));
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
///
/// Containment is enforced on the opened file, not just on names:
/// the canonicalized candidate must stay under the canonicalized mount
/// root, and after opening, the handle itself is revalidated against
/// the mount (on Linux via its `/proc/self/fd` canonical target, on
/// other Unix via opened-vs-contained device/inode identity) before
/// any bytes are read. Projected symlinks that resolve *inside* the
/// mount (the usual versioned-secret projection shape) are accepted;
/// any symlink escape — final component or intermediate directory —
/// fails closed.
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

fn escapes_mount() -> SecretResolveError {
    SecretResolveError::new("secret reference escapes mount")
}

/// Whether the already-opened `file` is the contained target it was
/// opened as. On Linux the handle's canonical `/proc/self/fd` target
/// must remain under `canonical_mount`; on other Unix the opened
/// handle's device/inode must match the contained canonical candidate;
/// elsewhere only the caller's canonical pre-check applies (see the
/// module docs on platform behaviour).
fn opened_file_is_contained(
    file: &File,
    canonical_mount: &Path,
    canonical_candidate: &Path,
) -> bool {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsFd, AsRawFd};
        let _ = canonical_candidate;
        let fd_path = PathBuf::from(format!("/proc/self/fd/{}", file.as_fd().as_raw_fd()));
        std::fs::canonicalize(&fd_path).is_ok_and(|opened| opened.starts_with(canonical_mount))
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        use std::os::unix::fs::MetadataExt;
        let identity_matches = match (file.metadata(), std::fs::metadata(canonical_candidate)) {
            (Ok(opened), Ok(candidate)) => {
                opened.dev() == candidate.dev() && opened.ino() == candidate.ino()
            }
            _ => false,
        };
        identity_matches && canonical_candidate.starts_with(canonical_mount)
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        canonical_candidate.starts_with(canonical_mount)
    }
}

impl SecretReferenceResolver for VaelKeepMountResolver {
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
        if !is_valid_mounted_name(reference) {
            return Err(invalid_reference());
        }
        let cannot_read = || SecretResolveError::new("secret file cannot be read");
        let canonical_mount = std::fs::canonicalize(&self.mount_root).map_err(|_| cannot_read())?;
        let candidate = self.mount_root.join(reference);
        let canonical_candidate = std::fs::canonicalize(&candidate).map_err(|_| cannot_read())?;
        if !canonical_candidate.starts_with(&canonical_mount) {
            return Err(escapes_mount());
        }
        let file = open_secret_file(&candidate)?;
        if !opened_file_is_contained(&file, &canonical_mount, &canonical_candidate) {
            return Err(escapes_mount());
        }
        read_open_secret_file(file)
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

    #[cfg(unix)]
    fn make_fifo(path: &Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("mkfifo should run");
        assert!(status.success(), "mkfifo failed: {status}");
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

    /// A FIFO with no writer: a blocking open would hang here, so the
    /// whole test completing (promptly) is the assertion that the
    /// non-blocking Unix open + opened-handle regular check works.
    #[cfg(unix)]
    #[test]
    fn bounded_reader_rejects_fifo_without_blocking() {
        let dir = temp_dir("fifo");
        let fifo = dir.join("value.pipe");
        make_fifo(&fifo);
        let started = std::time::Instant::now();
        let e = read_bounded_secret_file(&fifo).unwrap_err();
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "FIFO rejection blocked for {:?}",
            started.elapsed()
        );
        assert!(e.to_string().contains("not a regular file"), "{e}");

        // Same through the local resolver.
        let resolver = LocalFileSecretResolver::new(&dir);
        let e = resolver.resolve_secret("value.pipe").unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e}");

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Projected symlinks resolving inside the mount are accepted;
    /// escapes through a final-component symlink, an intermediate
    /// directory symlink, or a loop fail closed with no content read.
    #[cfg(unix)]
    #[test]
    fn mounted_resolver_checks_symlink_containment_on_the_opened_file() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("vaelkeep-symlinks");
        let mount = dir.join("vaelkeep");
        write_file(&dir, "vaelkeep/sub/real-token", b"internal-value\n");
        write_file(&dir, "outside.txt", b"outside-value\n");
        write_file(&dir, "outside-dir/secret", b"outside-dir-value\n");
        symlink("sub/real-token", mount.join("link-relative")).unwrap();
        symlink(mount.join("sub/real-token"), mount.join("link-absolute")).unwrap();
        symlink("sub", mount.join("team-link")).unwrap();
        symlink("../outside.txt", mount.join("escape-relative")).unwrap();
        symlink(dir.join("outside.txt"), mount.join("escape-absolute")).unwrap();
        symlink("../outside-dir", mount.join("out-link")).unwrap();
        symlink("loop2", mount.join("loop1")).unwrap();
        symlink("loop1", mount.join("loop2")).unwrap();
        make_fifo(&mount.join("mounted.pipe"));

        let resolver = VaelKeepMountResolver::new(&mount);
        for reference in ["link-relative", "link-absolute", "team-link/real-token"] {
            assert_eq!(
                resolver.resolve_secret(reference).unwrap(),
                "internal-value",
                "{reference}"
            );
        }
        for reference in [
            "escape-relative",
            "escape-absolute",
            "out-link/secret",
            "loop1",
        ] {
            let e = resolver.resolve_secret(reference).unwrap_err();
            assert_no_leak(
                &e.to_string(),
                &[
                    "outside-value",
                    "outside-dir-value",
                    &dir.display().to_string(),
                ],
            );
        }
        // A FIFO inside the mount is contained but not regular: rejected
        // from the opened handle, without blocking.
        let e = resolver.resolve_secret("mounted.pipe").unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e}");

        std::fs::remove_dir_all(&dir).unwrap();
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
