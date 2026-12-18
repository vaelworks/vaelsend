//! `laravel-rust` application assembly for `vaelsend-server`.
//!
//! `VaelSend` is a Laravel application: routing, middleware, and the
//! service container come from `laravel-rust`, and the notification
//! endpoint is a Laravel handler. The framework's conveniences that
//! would mutate JSON input (`TrimStrings`,
//! `ConvertEmptyStringsToNull`), spoof form methods, or answer CORS
//! preflights are removed so request bodies reach the
//! handler byte-for-byte and strict validation decides validity.
//!
//! The framework body limit is explicitly disabled (`LimitBody::none()`):
//! Laravel checks a declared `Content-Length` against that limit at
//! routing time, before middleware or the handler run, which would
//! answer oversized unauthenticated requests with a framework `413`
//! instead of the handler's uniform `401`. With it disabled, the
//! handler gates authentication first and only then reads the body
//! under its own 1 MiB transport cap (before the 16 KiB notification
//! limit). The `/up` health route stays public either way: only the
//! `POST /v1/notifications` handler checks credentials.

use laravel::Application;
use laravel::axum::Router as AxumRouter;
use laravel::config::Env;
use laravel::http::middleware::{
    ConvertEmptyStringsToNull, HandleCors, LimitBody, SpoofMethods, TrimStrings, TrustHosts,
};
use vaelsend_core::Dispatcher;

use crate::config_file::ServerConfig;
use crate::handler;

/// Builds the Laravel application for `config`, registering the
/// [`Dispatcher`] and [`AuthConfig`](crate::config_file::AuthConfig)
/// services the notification handler injects.
///
/// # Errors
/// Returns an error when the configured destinations cannot build a
/// dispatcher (the message is static and contains no URLs or secrets).
pub fn build_application(
    config: ServerConfig,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    let bind = config.bind;
    let app_url = format!("http://{bind}");
    let auth = config.auth;
    let dispatcher = Dispatcher::new(config.destinations, &config.delivery)
        .map_err(|_| std::io::Error::other("invalid destination configuration"))?;

    Ok(Application::configure()
        .replace_env(Env::default())
        .with_envs([
            ("APP_ENV", "local"),
            ("APP_DEBUG", "false"),
            ("APP_URL", app_url.as_str()),
        ])
        .with_middleware(|middleware, _config| {
            middleware.remove::<TrustHosts>();
            middleware.remove::<HandleCors>();
            middleware.remove::<SpoofMethods>();
            middleware.remove::<TrimStrings>();
            middleware.remove::<ConvertEmptyStringsToNull>();
            // No framework body limit (see the module docs): the handler
            // authenticates first, then reads under its own 1 MiB cap.
            middleware.append(LimitBody::none());
        })
        .with_services(move |services| {
            services.instance(dispatcher);
            services.instance(auth);
        })
        .with_routing(|routing, _config| {
            routing.health("/up");
            routing.routes(|route| {
                route.post("/v1/notifications", handler::create);
            });
        })
        .create())
}

/// Builds the full HTTP router for `config` (Laravel application router,
/// served over a loopback listener by the binary and by tests).
///
/// # Errors
/// Returns an error when the application cannot be built; see
/// [`build_application`].
pub fn build_router(
    config: ServerConfig,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(build_application(config)?.into_router())
}
