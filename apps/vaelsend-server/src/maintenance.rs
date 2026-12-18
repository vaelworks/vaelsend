//! Opt-in retention maintenance over the shared ledger + persisted
//! admin retention settings.
//!
//! [`Maintenance::run_once`] is the API the future delivery-runtime
//! branch calls at startup and periodically; this module owns no
//! scheduler, no dispatcher, and no HTTP surface. Every destructive
//! action is off unless explicitly configured:
//!
//! - `MaintenanceConfig::enabled` is the master switch (default off).
//! - Payload pruning additionally requires `prune_payloads_enabled`.
//! - Archive export requires the persisted retention setting
//!   `archive_enabled` **and** an operator-selected archive directory
//!   from construction config (never a caller-supplied path —
//!   `run_once` takes no path arguments). Metadata deletion
//!   (`prune_archived`) additionally requires the separate explicit
//!   `archive_prune_enabled` opt-in; without it a run may still write
//!   and verify an archive file but deletes nothing.
//!
//! Archive flow per run, in order:
//! 1. Read the persisted retention settings from the [`AdminStore`]
//!    (failure aborts the run before any destructive action).
//! 2. Optionally prune expired payloads via the ledger (its own
//!    leased-job protection applies: notifications with a leased
//!    delivery are skipped wholesale, so active jobs never lose their
//!    payload mid-flight).
//! 3. Compute the eligibility cutoff from the persisted retention
//!    days, floored by the ledger's metadata-retention window (the
//!    idempotency minimum age): `min(now - max(history, audit) days,
//!    now - ledger metadata retention)`. Nothing younger is exported.
//! 4. Export a metadata-only archive batch (ledger-enforced terminal
//!    eligibility), write it to the archive directory under a stable
//!    digest-derived name using a create-new temp file + fsync +
//!    hard-link publish (never overwrites), fsync the directory, and
//!    read it back verifying the recorded digest against the file
//!    contents. Only a verified readback may proceed.
//! 5. Only with the prune opt-in, call the ledger's exact prune with
//!    the read-back batch (the ledger re-verifies digest, retention
//!    floor, and byte-exact current records; any drift aborts the
//!    whole prune with no partial deletion).
//!
//! Errors are a closed, secret-free set: no paths or contents in
//! messages. If anything fails before the prune step, nothing is
//! deleted.

use std::fmt;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use vaelsend_ledger::{ArchiveBatch, Ledger, LedgerError};

use crate::admin_store::{AdminStore, AdminStoreError};

/// Maximum archive file size read back for verification (128 MiB).
const MAX_ARCHIVE_READBACK_BYTES: u64 = 128 * 1024 * 1024;
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Operator configuration for [`Maintenance`]. Everything destructive
/// defaults to off. `Debug` is manual and redacted (the archive
/// directory path never appears).
#[derive(Clone, PartialEq, Eq)]
pub struct MaintenanceConfig {
    /// Master switch: when false, `run_once` is a no-op report.
    pub enabled: bool,
    /// Opt in to pruning expired payloads (ledger-protected against
    /// leased/active jobs).
    pub prune_payloads_enabled: bool,
    /// Opt in to deleting archived metadata after a verified archive
    /// write. Without it, runs may export/write archives but never
    /// delete ledger rows.
    pub archive_prune_enabled: bool,
    /// Operator-selected protected local archive directory. The only
    /// source of archive paths; per-run callers cannot supply paths.
    pub archive_dir: Option<PathBuf>,
    /// Bounded work per run (payload prune limit and archive batch
    /// limit), 1–1000.
    pub batch_limit: usize,
    /// Periodic interval in seconds for `spawn_periodic`, 1–86400.
    pub interval_secs: u64,
    /// Actor recorded on destructive ledger operations.
    pub actor: String,
}

impl fmt::Debug for MaintenanceConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MaintenanceConfig")
            .field("enabled", &self.enabled)
            .field("prune_payloads_enabled", &self.prune_payloads_enabled)
            .field("archive_prune_enabled", &self.archive_prune_enabled)
            .field("archive_dir", &"<redacted>")
            .field("batch_limit", &self.batch_limit)
            .field("interval_secs", &self.interval_secs)
            .field("actor", &self.actor)
            .finish()
    }
}

impl MaintenanceConfig {
    /// Validates bounds. Errors are static and path-free.
    pub fn validate(&self) -> Result<(), MaintenanceError> {
        let valid = (1..=1000).contains(&self.batch_limit)
            && (1..=86_400).contains(&self.interval_secs)
            && vaelsend_ledger::validate_actor(&self.actor).is_ok()
            && self
                .archive_dir
                .as_ref()
                .is_none_or(|dir| !dir.as_os_str().is_empty());
        if valid {
            Ok(())
        } else {
            Err(MaintenanceError::InvalidConfig)
        }
    }
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            prune_payloads_enabled: false,
            archive_prune_enabled: false,
            archive_dir: None,
            batch_limit: 100,
            interval_secs: 3600,
            actor: "maintenance".to_owned(),
        }
    }
}

/// Why a maintenance step was skipped in a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceSkip {
    /// Master switch off.
    Disabled,
    /// Payload pruning opt-in off.
    PayloadPruneDisabled,
    /// Persisted retention settings have archival disabled.
    ArchiveNotEnabledInSettings,
    /// No archive directory configured.
    ArchiveDirNotConfigured,
    /// Archive deletion opt-in off (export/write may still have run).
    ArchivePruneDisabled,
    /// Nothing was eligible (empty batch or non-positive cutoff).
    NothingEligible,
}

/// Payload-prune counts for one run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PayloadPruneCounts {
    /// Payloads whose ciphertext was cleared.
    pub payloads_pruned: usize,
    /// Pending deliveries dead-lettered because their payload expired.
    pub deliveries_dead_lettered: usize,
}

/// Archive outcome for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveReport {
    /// Effective eligibility cutoff (Unix ms) after both floors.
    pub eligible_before_ms: i64,
    /// Notifications in the exported batch.
    pub notifications: usize,
    /// Deliveries in the exported batch.
    pub deliveries: usize,
    /// Attempts in the exported batch.
    pub attempts: usize,
    /// Audit events in the exported batch.
    pub audits: usize,
    /// Batch digest (stable integrity identifier).
    pub digest: String,
    /// Archive file name only (never a path), when a file was written
    /// or verified from a previous run.
    pub archive_file_name: Option<String>,
    /// Rows deleted by the exact prune, when the prune opt-in ran.
    pub pruned_notifications: Option<usize>,
}

/// Outcome of one [`Maintenance::run_once`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceReport {
    /// Run instant (ledger clock, Unix ms).
    pub ran_at_ms: i64,
    /// Payload-prune counts, when that step ran.
    pub payload_prune: Option<PayloadPruneCounts>,
    /// Archive outcome, when the archive step ran.
    pub archive: Option<ArchiveReport>,
    /// Steps skipped and why (in step order).
    pub skipped: Vec<MaintenanceSkip>,
}

/// A maintenance failure. Closed and secret-free: variants carry no
/// paths, file contents, or database details.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaintenanceError {
    /// Invalid construction configuration.
    InvalidConfig,
    /// The persisted retention settings could not be read (fail closed:
    /// no destructive action was taken).
    StoreUnavailable,
    /// The ledger rejected the operation (fail closed for that step).
    LedgerUnavailable,
    /// Archive directory/file I/O failed.
    ArchiveIo,
    /// Archive readback verification failed (digest/content mismatch).
    ArchiveVerify,
}

impl std::fmt::Display for MaintenanceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidConfig => "maintenance configuration is invalid",
            Self::StoreUnavailable => "admin store unavailable",
            Self::LedgerUnavailable => "ledger unavailable",
            Self::ArchiveIo => "archive io failed",
            Self::ArchiveVerify => "archive verification failed",
        })
    }
}

impl std::error::Error for MaintenanceError {}

fn map_admin_error(_error: &AdminStoreError) -> MaintenanceError {
    MaintenanceError::StoreUnavailable
}

fn map_ledger_error(_error: &LedgerError) -> MaintenanceError {
    MaintenanceError::LedgerUnavailable
}

/// Bounded, opt-in retention maintenance over a shared [`Ledger`] and
/// the persisted [`AdminStore`] retention settings. Construct once
/// (async constructor applies directory preparation), then call
/// [`Maintenance::run_once`] at startup and periodically from the
/// runtime branch.
pub struct Maintenance {
    store: Arc<dyn AdminStore>,
    ledger: Arc<Ledger>,
    config: MaintenanceConfig,
    archive_root: Option<PathBuf>,
}

impl Maintenance {
    /// Builds maintenance over the shared ledger/store. Validates the
    /// config and prepares the archive directory (created if absent,
    /// then canonicalized; it must be a directory).
    pub fn new(
        store: Arc<dyn AdminStore>,
        ledger: Arc<Ledger>,
        config: MaintenanceConfig,
    ) -> Result<Arc<Self>, MaintenanceError> {
        config.validate()?;
        let archive_root = match &config.archive_dir {
            Some(dir) => {
                std::fs::create_dir_all(dir).map_err(|_| MaintenanceError::ArchiveIo)?;
                let canonical =
                    std::fs::canonicalize(dir).map_err(|_| MaintenanceError::ArchiveIo)?;
                if !canonical.is_dir() {
                    return Err(MaintenanceError::InvalidConfig);
                }
                Some(canonical)
            }
            None => None,
        };
        Ok(Arc::new(Self {
            store,
            ledger,
            config,
            archive_root,
        }))
    }

    /// Runs one bounded maintenance pass. See the module docs for the
    /// step order and the failure rules (any error before the prune
    /// step deletes nothing).
    pub async fn run_once(&self) -> Result<MaintenanceReport, MaintenanceError> {
        let now_ms = self.ledger.config().now_ms();
        let mut report = MaintenanceReport {
            ran_at_ms: now_ms,
            payload_prune: None,
            archive: None,
            skipped: Vec::new(),
        };
        if !self.config.enabled {
            report.skipped.push(MaintenanceSkip::Disabled);
            return Ok(report);
        }
        // Persisted settings gate the whole run: fail closed before any
        // destructive action if they cannot be read.
        let retention = self
            .store
            .retention()
            .await
            .map_err(|error| map_admin_error(&error))?;

        if self.config.prune_payloads_enabled {
            let counts = self
                .ledger
                .prune_expired_payloads(self.config.batch_limit)
                .await
                .map_err(|error| map_ledger_error(&error))?;
            report.payload_prune = Some(PayloadPruneCounts {
                payloads_pruned: counts.payloads_pruned,
                deliveries_dead_lettered: counts.deliveries_dead_lettered,
            });
        } else {
            report.skipped.push(MaintenanceSkip::PayloadPruneDisabled);
        }

        let Some(archive_root) = &self.archive_root else {
            report
                .skipped
                .push(MaintenanceSkip::ArchiveDirNotConfigured);
            return Ok(report);
        };
        if !retention.archive_enabled {
            report
                .skipped
                .push(MaintenanceSkip::ArchiveNotEnabledInSettings);
            return Ok(report);
        }

        // Eligibility floor: persisted retention (history and audit
        // both honoured — archive pruning deletes a notification's
        // audit rows with it) and the ledger's metadata-retention
        // (idempotency) floor. The effective cutoff is the older of
        // the two, so nothing younger than either window is eligible.
        let settings_days = i64::from(
            retention
                .history_retention_days
                .max(retention.audit_retention_days),
        );
        let settings_floor = now_ms.saturating_sub(settings_days.saturating_mul(86_400_000));
        let ledger_floor =
            now_ms.saturating_sub(self.ledger.config().retention.metadata_retention_ms);
        let eligible_before_ms = settings_floor.min(ledger_floor);
        if eligible_before_ms <= 0 {
            report.skipped.push(MaintenanceSkip::NothingEligible);
            return Ok(report);
        }

        let batch = self
            .ledger
            .export_archive(eligible_before_ms, self.config.batch_limit)
            .await
            .map_err(|error| map_ledger_error(&error))?;
        if batch.notifications.is_empty() {
            report.archive = Some(ArchiveReport {
                eligible_before_ms,
                notifications: 0,
                deliveries: 0,
                attempts: 0,
                audits: 0,
                digest: batch.digest.clone(),
                archive_file_name: None,
                pruned_notifications: None,
            });
            report.skipped.push(MaintenanceSkip::NothingEligible);
            return Ok(report);
        }

        let (file_name, readback) = Self::write_archive_verified(archive_root, &batch)?;
        let mut archive_report = ArchiveReport {
            eligible_before_ms,
            notifications: readback.notifications.len(),
            deliveries: readback.deliveries.len(),
            attempts: readback.attempts.len(),
            audits: readback.audits.len(),
            digest: readback.digest.clone(),
            archive_file_name: Some(file_name),
            pruned_notifications: None,
        };
        if self.config.archive_prune_enabled {
            let pruned = self
                .ledger
                .prune_archived(&readback, &readback.digest, &self.config.actor)
                .await
                .map_err(|error| map_ledger_error(&error))?;
            archive_report.pruned_notifications = Some(pruned.notifications);
        } else {
            report.skipped.push(MaintenanceSkip::ArchivePruneDisabled);
        }
        report.archive = Some(archive_report);
        Ok(report)
    }

    /// Writes `batch` under its stable digest-derived name if absent
    /// (atomic publish via temp file + fsync + hard link; never
    /// overwrites), then reads it back and verifies integrity. Returns
    /// the file name and the parsed readback batch. On any failure the
    /// caller must not prune.
    /// Spawns the periodic maintenance loop: a run immediately at
    /// startup, then one every `interval_secs`. The runtime branch
    /// owns scheduling policy beyond this loop (abort the handle at
    /// shutdown). Failures are logged by static code only and never
    /// stop the loop.
    #[must_use]
    pub fn spawn_periodic(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                match this.run_once().await {
                    Ok(report) => {
                        tracing::info!(
                            payloads_pruned = report
                                .payload_prune
                                .map_or(0, |counts| counts.payloads_pruned),
                            deliveries_dead_lettered = report
                                .payload_prune
                                .map_or(0, |counts| counts.deliveries_dead_lettered),
                            archived_notifications = report
                                .archive
                                .as_ref()
                                .map_or(0, |archive| archive.notifications),
                            pruned_notifications = report
                                .archive
                                .as_ref()
                                .and_then(|archive| archive.pruned_notifications)
                                .unwrap_or(0),
                            skipped = report.skipped.len(),
                            "maintenance run completed"
                        );
                    }
                    Err(error) => {
                        tracing::warn!(error_code = %error, "maintenance run failed; continuing");
                    }
                }
                tokio::time::sleep(Duration::from_secs(this.config.interval_secs)).await;
            }
        })
    }

    fn write_archive_verified(
        root: &Path,
        batch: &ArchiveBatch,
    ) -> Result<(String, ArchiveBatch), MaintenanceError> {
        let bytes = serde_json::to_vec(batch).map_err(|_| MaintenanceError::ArchiveIo)?;
        let file_name = format!(
            "vaelsend-archive-{}-{}.json",
            batch.eligible_before_ms, batch.digest
        );
        let final_path = root.join(&file_name);
        if final_path.symlink_metadata().is_ok() {
            // Already published (e.g. a previous run crashed before
            // pruning): reuse only if it verifies against this batch.
            let readback = read_archive_verified(&final_path, &batch.digest)?;
            return Ok((file_name, readback));
        }
        let serial = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp_name = format!(
            ".vaelsend-archive-{}-{}-{}-{}.tmp",
            batch.eligible_before_ms,
            batch.digest,
            std::process::id(),
            serial
        );
        let temp_path = root.join(&temp_name);
        let write_result = (|| -> Result<(), MaintenanceError> {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(&temp_path)
                .map_err(|_| MaintenanceError::ArchiveIo)?;
            file.write_all(&bytes)
                .map_err(|_| MaintenanceError::ArchiveIo)?;
            file.sync_all().map_err(|_| MaintenanceError::ArchiveIo)?;
            drop(file);
            match std::fs::hard_link(&temp_path, &final_path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    // Lost a publish race: fall through to readback.
                }
                Err(_) => return Err(MaintenanceError::ArchiveIo),
            }
            let _ = std::fs::remove_file(&temp_path);
            Ok(())
        })();
        if let Err(error) = write_result {
            let _ = std::fs::remove_file(&temp_path);
            return Err(error);
        }
        // Durable directory entry before trusting the file.
        if let Ok(dir_file) = std::fs::File::open(root) {
            let _ = dir_file.sync_all();
        }
        let readback = read_archive_verified(&final_path, &batch.digest)?;
        Ok((file_name, readback))
    }
}

/// Reads an archive file back (bounded) and verifies its recorded
/// digest against both the expected digest and its recomputed digest.
fn read_archive_verified(
    path: &Path,
    expected_digest: &str,
) -> Result<ArchiveBatch, MaintenanceError> {
    let file = std::fs::File::open(path).map_err(|_| MaintenanceError::ArchiveIo)?;
    let mut bytes = Vec::new();
    file.take(MAX_ARCHIVE_READBACK_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| MaintenanceError::ArchiveIo)?;
    if bytes.len() as u64 > MAX_ARCHIVE_READBACK_BYTES {
        return Err(MaintenanceError::ArchiveVerify);
    }
    let parsed: ArchiveBatch =
        serde_json::from_slice(&bytes).map_err(|_| MaintenanceError::ArchiveVerify)?;
    if parsed.digest != expected_digest
        || !parsed.verify_digest()
        || parsed.compute_digest() != parsed.digest
    {
        return Err(MaintenanceError::ArchiveVerify);
    }
    Ok(parsed)
}

impl std::fmt::Debug for Maintenance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The archive directory is a filesystem path: never printed.
        f.debug_struct("Maintenance")
            .field("enabled", &self.config.enabled)
            .field("archive_configured", &self.archive_root.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vaelsend_ledger::{Ledger, LedgerConfig};

    use super::*;
    use crate::ledger_admin::{LedgerAdminStore, LedgerAdminStoreConfig};

    #[tokio::test]
    async fn disabled_by_default_and_config_validation() {
        let ledger = Arc::new(
            Ledger::open_sqlite(":memory:", LedgerConfig::default())
                .await
                .unwrap(),
        );
        let adapter = LedgerAdminStore::new(Arc::clone(&ledger), LedgerAdminStoreConfig::default())
            .await
            .unwrap();
        let store: Arc<dyn AdminStore> = adapter;
        // Default config: a run is a no-op disabled report, and the
        // store is never consulted for destructive work.
        let maintenance = Maintenance::new(
            store.clone(),
            Arc::clone(&ledger),
            MaintenanceConfig::default(),
        )
        .unwrap();
        let report = maintenance.run_once().await.unwrap();
        assert_eq!(report.skipped, vec![MaintenanceSkip::Disabled]);
        assert_eq!(report.payload_prune, None);
        assert_eq!(report.archive, None);

        // Invalid batch limits are construction errors.
        let bad_limit = MaintenanceConfig {
            enabled: true,
            batch_limit: 0,
            ..MaintenanceConfig::default()
        };
        assert!(matches!(
            Maintenance::new(store, Arc::clone(&ledger), bad_limit).unwrap_err(),
            MaintenanceError::InvalidConfig
        ));
    }
}
