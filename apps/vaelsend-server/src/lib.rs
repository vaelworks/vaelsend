//! `vaelsend-server` — Laravel Rust HTTP server for `VaelSend`.
//!
//! The server is a [`laravel::Application`] (laravel-rust): routing,
//! middleware, and the service container come from the framework, and the
//! single API handler is a Laravel handler. It deliberately takes no
//! direct `axum` dependency — `laravel::axum` is only re-exported by the
//! framework for serving and raw request types.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod admin;
pub mod admin_store;
pub mod application;
pub mod audit;
pub mod auth;
pub mod config_file;
pub mod durable;
pub mod handler;
pub mod ledger_admin;
pub mod maintenance;
pub mod secrets;

pub use admin_store::{
    AdminAuditQuery, AdminDestinationQuery, AdminProviderQuery, AdminStore, AdminStoreError,
    AdminStoreErrorKind, AdminStoreHandle, AdminWindow, AuditRecord, DEFAULT_ADMIN_LIST_LIMIT,
    DestinationRecord, DestinationScope, DestinationUpdate, HistoryRecord, HistoryStatus,
    MAX_ADMIN_LIST_LIMIT, MAX_ADMIN_LIST_OFFSET, ProviderRecord, ProviderUpdate, QueueRecord,
    QueueStatus, RetentionRecord, RetentionUpdate, TemplateFormat, TemplateRecord, TemplateUpdate,
    TimelineRecord, format_rfc3339,
};
pub use application::{
    build_application, build_application_with_admin_store, build_application_with_audit,
    build_application_with_audit_and_admin_store, build_application_with_durable,
    build_application_with_durable_and_admin_store, build_router, build_router_with_admin_store,
    build_router_with_audit, build_router_with_audit_and_admin_store, build_router_with_durable,
    build_router_with_durable_and_admin_store,
};
pub use audit::{AuditEvent, AuditSink, AuditSinkHandle, NoopAuditSink, TracingAuditSink};
pub use auth::{
    Actor, AdminRole, AuthConfig, AuthenticationFailure, AuthorizationError, BearerToken,
    DestinationAllowlist, Role, Scope, constant_time_eq,
};
pub use config_file::{
    ConfigLoadError, ServerConfig, load_config, load_config_with_resolver, parse_config_str,
    parse_config_str_with_resolver,
};
<pub use ledger_admin::{LedgerAdminStore, LedgerAdminStoreConfig, OperatorDestinationSeed};
pub use maintenance::{
    ArchiveReport, Maintenance, MaintenanceConfig, MaintenanceError, MaintenanceReport,
    MaintenanceSkip, PayloadPruneCounts,
};
pub use durable::runtime::open_runtime;
pub use durable::{DurableAuditSink, DurableRuntime, DurableRuntimeHandle, StorageConfig};
pub use secrets::{
    CompositeSecretResolver, LocalFileSecretResolver, MAX_SECRET_FILE_BYTES,
    RejectingSecretResolver, SecretReferenceResolver, SecretResolveError, VaelKeepMountResolver,
    read_bounded_secret_file,
};
