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
pub mod config_file;
pub mod handler;

pub use application::{build_application, build_router};
pub use config_file::{
    AuthConfig, BearerToken, ConfigLoadError, MAX_SECRET_FILE_BYTES, ServerConfig,
    constant_time_eq, load_config, parse_config_str,
};
