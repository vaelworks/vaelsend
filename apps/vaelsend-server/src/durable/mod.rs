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
//! disabled) so later admin-store adapters can wrap
//! `runtime.ledger()` without new wiring. This module ships no
//! `AdminStore` implementation and no admin settings persistence.

pub mod audit_sink;
pub mod config;
pub mod coordinator;
pub mod handlers;
pub mod runtime;
pub mod worker;

pub use audit_sink::DurableAuditSink;
pub use config::StorageConfig;
pub use runtime::{DurableRuntime, DurableRuntimeHandle, open_runtime};
