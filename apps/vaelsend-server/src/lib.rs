//! `vaelsend-server` — Laravel Rust HTTP server for `VaelSend`.
//!
//! The server is a [`laravel::Application`] (laravel-rust): routing,
//! middleware, and the service container come from the framework, and the
//! single API handler is a Laravel handler. It deliberately takes no
//! direct `axum` dependency — `laravel::axum` is only re-exported by the
//! framework for serving and raw request types.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod application;
pub mod audit;
pub mod auth;
pub mod config_file;
pub mod handler;
pub mod secrets;

pub use application::{
    build_application, build_application_with_audit, build_router, build_router_with_audit,
};
pub use audit::{AuditEvent, AuditSink, AuditSinkHandle, NoopAuditSink, TracingAuditSink};
pub use auth::{
    Actor, AuthConfig, AuthenticationFailure, AuthorizationError, BearerToken,
    DestinationAllowlist, Role, Scope, constant_time_eq,
};
pub use config_file::{
    ConfigLoadError, ServerConfig, load_config, load_config_with_resolver, parse_config_str,
    parse_config_str_with_resolver,
};
pub use secrets::{
    CompositeSecretResolver, LocalFileSecretResolver, MAX_SECRET_FILE_BYTES,
    RejectingSecretResolver, SecretReferenceResolver, SecretResolveError, VaelKeepMountResolver,
    read_bounded_secret_file,
};
