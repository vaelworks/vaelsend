//! Durable ledger integration for the `VaelSend` server (phase 2).
//!
//! When `[storage]` is enabled, the sync endpoint admits batches
//! transactionally into the `vaelsend-ledger` SQLite ledger and
//! dispatches them under per-destination leases; the scheduling
//! endpoint stores encrypted-at-rest jobs for the background worker;
//! and a status endpoint exposes ordered deliveries/attempts to
//! history-authorized owners. Auth audit events are persisted through
//! [`DurableAuditSink`] alongside the ledger's own lifecycle events.
//!
//! The shared [`DurableRuntime`] is registered in the Laravel
//! container as a [`DurableRuntimeHandle`] (absent when storage is
//! disabled). The durable `AdminStore` adapter
//! (`crate::ledger_admin::LedgerAdminStore`) wraps the same
//! `runtime.ledger()`, is attached back via
//! `DurableRuntime::with_admin_store` for dispatch enablement checks,
//! and is wired by the binary through
//! `build_*_with_durable_and_admin_store` whenever storage is enabled.

pub mod audit_sink;
pub mod config;
pub mod coordinator;
pub mod handlers;
pub mod runtime;
pub mod worker;

pub use audit_sink::DurableAuditSink;
pub use config::StorageConfig;
pub use runtime::{DurableRuntime, DurableRuntimeHandle, open_runtime};
