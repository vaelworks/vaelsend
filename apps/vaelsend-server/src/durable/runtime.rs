//! The shared durable runtime: one opened ledger, the current
//! dispatcher/auth/destination snapshot, storage settings, and the
//! durable audit sink.
//!
//! Exactly one runtime is built per process (when `[storage]` is
//! enabled) and shared by the HTTP handlers and the background worker
//! through the Laravel container as a [`DurableRuntimeHandle`]. The
//! durable `AdminStore` adapter wraps the same handle's
//! `runtime.ledger()` and is attached back via
//! [`DurableRuntime::with_admin_store`] so dispatch enablement checks
//! consult persisted settings.
//!
//! Opening the runtime recovers expired leases (crash recovery) before
//! the server accepts work, and records a `durable_started` ledger audit
//! event. The worker is spawned explicitly ([`DurableRuntime::spawn_worker`])
//! by the binary so router-building tests stay deterministic.

use std::collections::BTreeMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;

use serde_json::json;
use tokio::task::JoinHandle;
use vaelsend_core::{Dispatcher, DriverKind};
use vaelsend_ledger::{Ledger, LedgerConfig, RetryPolicy};

use crate::admin_store::AdminStoreHandle;
use crate::audit::AuditSinkHandle;
use crate::auth::AuthConfig;
use crate::config_file::ServerConfig;
use crate::durable::audit_sink::DurableAuditSink;
use crate::durable::config::StorageConfig;
use crate::durable::worker;

/// Worker identity recorded as the lease owner / audit actor for
/// background-work attempts.
pub const WORKER_ID: &str = "durable-worker";
/// Worker identity recorded for coordinator (HTTP-request) attempts.
pub const COORDINATOR_ID: &str = "vaelsend-server";

/// The opened durable runtime shared by handlers and the worker.
pub struct DurableRuntime {
    /// Shared ledger (the `AdminStore` adapter handoff point).
    pub ledger: Arc<Ledger>,
    /// Dispatcher built from the current destination configuration.
    pub dispatcher: Dispatcher,
    /// Current auth configuration (for worker-side revalidation).
    pub auth: AuthConfig,
    /// Current destination kinds by alias name.
    pub destinations: BTreeMap<String, DriverKind>,
    /// Validated storage settings.
    pub storage: StorageConfig,
    /// Server audit sink handle (auth lifecycle etc.).
    pub audit: AuditSinkHandle,
    /// Durable audit sink persisting server events into the ledger.
    pub audit_sink: Arc<DurableAuditSink>,
    /// Persisted admin settings consulted for dispatch enablement
    /// (absent when no `AdminStore` is wired, preserving legacy
    /// behaviour for embedders that open a runtime without one).
    pub admin_store: AdminStoreHandle,
}

impl fmt::Debug for DurableRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableRuntime")
            .field("storage_enabled", &self.storage.enabled)
            .field("async_enabled", &self.storage.async_enabled)
            .field("destinations", &self.destinations.len())
            .field("admin_store_present", &self.admin_store.is_present())
            .finish_non_exhaustive()
    }
}

/// Opens a runtime for `config` and returns it with the durable audit
/// sink to wire as the application's [`AuditSink`](crate::audit::AuditSink).
///
/// Must be called inside a Tokio runtime (the sink spawns its writer).
/// Errors are static and secret-free; the database path is never echoed.
///
/// # Errors
/// Returns an error when storage is disabled, its settings are invalid,
/// or the ledger cannot be opened/recovered.
pub async fn open_runtime(
    config: &ServerConfig,
    audit: AuditSinkHandle,
) -> Result<(Arc<DurableRuntime>, Arc<DurableAuditSink>), Box<dyn std::error::Error + Send + Sync>>
{
    let storage = config.storage.clone();
    storage.validate().map_err(|e| {
        Box::<dyn std::error::Error + Send + Sync>::from(std::io::Error::other(e.to_string()))
    })?;
    if !storage.enabled {
        return Err(Box::new(std::io::Error::other("storage is not enabled")));
    }
    let ledger_config = ledger_config_for(&storage);
    let ledger = Arc::new(
        Ledger::open_sqlite(storage.path.clone(), ledger_config)
            .await
            .map_err(|_| std::io::Error::other("storage ledger could not be opened"))?,
    );
    let audit_sink = Arc::new(DurableAuditSink::new(Arc::clone(&ledger)));
    let destinations: BTreeMap<String, DriverKind> = config
        .destinations
        .iter()
        .map(|destination| (destination.name().to_owned(), destination.kind()))
        .collect();
    let runtime = Arc::new(DurableRuntime {
        ledger: Arc::clone(&ledger),
        dispatcher: Dispatcher::new(config.destinations.clone(), &config.delivery)
            .map_err(|_| std::io::Error::other("invalid destination configuration"))?,
        auth: config.auth.clone(),
        destinations,
        storage: storage.clone(),
        audit,
        audit_sink: Arc::clone(&audit_sink),
        admin_store: AdminStoreHandle::absent(),
    });
    // Startup crash recovery before accepting work: expired leases
    // become unknown (never resent), then the startup itself is audited
    // durably. Failure to recover/audit fails startup closed.
    let recovered = ledger
        .recover_expired_leases(storage.worker_batch)
        .await
        .map_err(|_| std::io::Error::other("storage lease recovery failed"))?;
    ledger
        .append_audit_event(
            "system",
            "durable_started",
            None,
            json!({
                "recovered_leases": recovered.len(),
                "async_enabled": storage.async_enabled,
                "retry_enabled": storage.retry_enabled,
                "failover_enabled": storage.failover_enabled,
            }),
        )
        .await
        .map_err(|_| std::io::Error::other("storage startup audit failed"))?;
    tracing::info!(
        recovered_leases = recovered.len(),
        async_enabled = storage.async_enabled,
        "durable ledger opened"
    );
    Ok((runtime, audit_sink))
}

/// Builds the `vaelsend-ledger` configuration from `[storage]` settings.
///
/// Retry is honored only when explicitly enabled: otherwise admissions
/// are recorded single-attempt. The ambiguous-5xx duplicate-risk opt-in
/// is deliberately *not* exposed in this slice (always the safe default).
#[must_use]
pub fn ledger_config_for(storage: &StorageConfig) -> LedgerConfig {
    let retry_policy = if storage.retry_enabled {
        storage.retry_policy
    } else {
        RetryPolicy {
            max_attempts: 1,
            base_delay_ms: storage.retry_policy.base_delay_ms,
            max_delay_ms: storage.retry_policy.max_delay_ms,
        }
    };
    LedgerConfig {
        budgets: storage.rates,
        retry_policy,
        allow_ambiguous_5xx_retry: false,
        circuit_policy: storage.circuit_policy,
        retention: storage.retention,
        fingerprint_key: storage.fingerprint_key.clone(),
        default_lease_ttl_ms: storage.lease_ttl_ms,
        ..LedgerConfig::default()
    }
}

impl DurableRuntime {
    /// Returns the shared ledger (`AdminStore` adapter handoff point).
    #[must_use]
    pub fn ledger(&self) -> &Arc<Ledger> {
        &self.ledger
    }

    /// Returns the storage settings in effect.
    #[must_use]
    pub fn storage(&self) -> &StorageConfig {
        &self.storage
    }

    /// Returns the auth configuration for actor revalidation.
    #[must_use]
    pub fn auth(&self) -> &AuthConfig {
        &self.auth
    }

    /// Returns the current driver kind for a configured destination.
    #[must_use]
    pub fn destination_kind(&self, destination: &str) -> Option<DriverKind> {
        self.destinations.get(destination).copied()
    }

    /// Returns a copy of this runtime sharing the same ledger and
    /// dispatcher, with the persisted admin settings store consulted
    /// for dispatch enablement checks. The production binary wires
    /// this via `build_*_with_durable_and_admin_store`; runtimes opened
    /// without it keep the legacy always-enabled behaviour.
    #[must_use]
    pub fn with_admin_store(self: &Arc<Self>, admin_store: AdminStoreHandle) -> Arc<Self> {
        Arc::new(Self {
            ledger: Arc::clone(&self.ledger),
            dispatcher: self.dispatcher.clone(),
            auth: self.auth.clone(),
            destinations: self.destinations.clone(),
            storage: self.storage.clone(),
            audit: self.audit.clone(),
            audit_sink: Arc::clone(&self.audit_sink),
            admin_store,
        })
    }

    /// Fails with a `destination_disabled` validation error unless
    /// every named destination (and its provider) is enabled in the
    /// persisted admin settings. A no-op when no admin store is wired.
    /// Called before sync admission, async enqueue, failover planning,
    /// and worker dispatch so disabled destinations are never sent to
    /// (and never fail over).
    pub async fn check_destinations_enabled(
        &self,
        destinations: &[String],
    ) -> vaelsend_ledger::LedgerResult<()> {
        let Some(store) = self.admin_store.store() else {
            return Ok(());
        };
        for destination in destinations {
            let ready = store
                .destination_enabled(destination)
                .await
                .map_err(|_| vaelsend_ledger::LedgerError::Database { kind: None })?;
            if ready != Some(true) {
                return Err(vaelsend_ledger::LedgerError::validation(
                    "destination_disabled",
                    "destination is disabled in admin settings",
                ));
            }
        }
        Ok(())
    }

    /// Spawns the background worker loop (recovery sweeps + due async
    /// deliveries) on the current runtime. The handle is aborted by the
    /// binary at shutdown; tests abort it explicitly.
    #[must_use]
    pub fn spawn_worker(self: &Arc<Self>) -> JoinHandle<()> {
        worker::spawn(Arc::clone(self))
    }

    /// Resolves a configured storage path the way `load_config` does:
    /// relative paths join the config file's directory. Exposed for the
    /// config loader and embedders; the path is never logged.
    #[must_use]
    pub fn resolve_storage_path(base_dir: &std::path::Path, raw: &str) -> PathBuf {
        let path = PathBuf::from(raw);
        if path.is_absolute() {
            path
        } else {
            base_dir.join(path)
        }
    }
}

/// The clonable container form of the runtime: always registered (as
/// absent when storage is disabled) so handlers can inject it
/// unconditionally and branch on presence.
#[derive(Clone, Default)]
pub struct DurableRuntimeHandle {
    inner: Option<Arc<DurableRuntime>>,
}

impl DurableRuntimeHandle {
    /// Wraps an opened runtime.
    #[must_use]
    pub const fn present(runtime: Arc<DurableRuntime>) -> Self {
        Self {
            inner: Some(runtime),
        }
    }

    /// The absent handle (storage disabled / no runtime wired).
    #[must_use]
    pub const fn absent() -> Self {
        Self { inner: None }
    }

    /// Whether a runtime is wired.
    #[must_use]
    pub const fn is_present(&self) -> bool {
        self.inner.is_some()
    }

    /// Returns the wired runtime, when any.
    #[must_use]
    pub fn runtime(&self) -> Option<&Arc<DurableRuntime>> {
        self.inner.as_ref()
    }
}

impl fmt::Debug for DurableRuntimeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DurableRuntimeHandle")
            .field("present", &self.is_present())
            .finish_non_exhaustive()
    }
}
