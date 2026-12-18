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

use std::sync::Arc;
use std::time::SystemTime;

use laravel::Application;
use laravel::axum::Router as AxumRouter;
use laravel::config::Env;
use laravel::http::middleware::{
    ConvertEmptyStringsToNull, HandleCors, LimitBody, SpoofMethods, TrimStrings, TrustHosts,
};
use vaelsend_core::Dispatcher;

use crate::admin;
use crate::admin_store::{AdminStore, AdminStoreHandle};
use crate::audit::{AuditSink, AuditSinkHandle, TracingAuditSink};
use crate::config_file::ServerConfig;
use crate::durable::{DurableRuntime, DurableRuntimeHandle};
use crate::handler;

/// Builds the Laravel application for `config` with the default
/// tracing audit sink, registering the [`Dispatcher`],
/// [`AuthConfig`](crate::auth::AuthConfig), and audit-sink services
/// the notification handler injects.
///
/// # Errors
/// Returns an error when the configured destinations cannot build a
/// dispatcher (the message is static and contains no URLs or secrets).
pub fn build_application(
    config: ServerConfig,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_with_audit(config, Arc::new(TracingAuditSink))
}

/// Builds the Laravel application for `config`, emitting audit events
/// to `audit_sink` (the ledger integration point; see
/// [`crate::audit`]). Credential-lifecycle events for the loaded
/// credentials are emitted once the application has been created.
pub fn build_application_with_audit(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_inner(
        config,
        audit_sink,
        AdminStoreHandle::absent(),
        DurableRuntimeHandle::absent(),
    )
}

/// Builds the Laravel application for `config` with a wired
/// [`AdminStore`] (the durable-ledger adapter handoff point) and the
/// default tracing audit sink. Without a store (see
/// [`build_application`]) every `/v1/admin` endpoint fails closed with
/// `503` after authentication/authorization.
pub fn build_application_with_admin_store(
    config: ServerConfig,
    admin_store: Arc<dyn AdminStore>,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_with_audit_and_admin_store(
        config,
        Arc::new(TracingAuditSink),
        AdminStoreHandle::from_shared(admin_store),
    )
}

/// Builds the Laravel application for `config` with both an audit sink
/// and an [`AdminStore`] wired. See [`build_application_with_audit`]
/// and [`build_application_with_admin_store`].
pub fn build_application_with_audit_and_admin_store(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    admin_store: AdminStoreHandle,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_inner(
        config,
        audit_sink,
        admin_store,
        DurableRuntimeHandle::absent(),
    )
}

/// Builds the Laravel application for `config` with the durable
/// ledger runtime wired (or absent when `runtime` is `None`, preserving
/// the legacy direct-dispatch behaviour exactly). See
/// [`crate::durable`].
pub fn build_application_with_durable(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    runtime: Option<Arc<DurableRuntime>>,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_inner(
        config,
        audit_sink,
        AdminStoreHandle::absent(),
        runtime.map_or_else(DurableRuntimeHandle::absent, DurableRuntimeHandle::present),
    )
}

/// Builds the Laravel application for `config` with both the durable
/// runtime and an [`AdminStore`](crate::admin_store::AdminStore) wired.
pub fn build_application_with_durable_and_admin_store(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    runtime: Option<Arc<DurableRuntime>>,
    admin_store: AdminStoreHandle,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    build_application_inner(
        config,
        audit_sink,
        admin_store,
        runtime.map_or_else(DurableRuntimeHandle::absent, DurableRuntimeHandle::present),
    )
}

fn build_application_inner(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    admin_store: AdminStoreHandle,
    durable_runtime: DurableRuntimeHandle,
) -> Result<Application, Box<dyn std::error::Error + Send + Sync>> {
    let bind = config.bind;
    let app_url = format!("http://{bind}");
    let lifecycle_events = config.auth.lifecycle_events_at(SystemTime::now());
    let auth = config.auth;
    let audit_handle = AuditSinkHandle::from_arc(audit_sink);
    let audit_for_services = audit_handle.clone();
    let dispatcher = Dispatcher::new(config.destinations, &config.delivery)
        .map_err(|_| std::io::Error::other("invalid destination configuration"))?;

    let app = Application::configure()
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
            services.instance(audit_for_services);
            services.instance(admin_store);
            services.instance(durable_runtime);
        })
        .with_routing(|routing, _config| {
            routing.health("/up");
            routing.routes(|route| {
                route.post("/v1/notifications", handler::create);
                route.post(
                    "/v1/notifications/async",
                    crate::durable::handlers::create_async,
                );
                route.get(
                    "/v1/notifications/{id}",
                    crate::durable::handlers::get_status,
                );
                route.get("/v1/admin/session", admin::session);
                route.get("/v1/admin/history", admin::history);
                route.get("/v1/admin/queue", admin::queue);
                route.get("/v1/admin/providers", admin::providers);
                route.get("/v1/admin/destinations", admin::destinations);
                route.get("/v1/admin/templates", admin::templates);
                route.get("/v1/admin/retention", admin::retention);
                route.get("/v1/admin/audit", admin::audit_list);
                route.post("/v1/admin/queue/{id}/replay", admin::replay_queue_item);
                route.put("/v1/admin/providers/{id}", admin::update_provider);
                route.put("/v1/admin/destinations/{id}", admin::update_destination);
                route.put("/v1/admin/templates/{id}", admin::update_template);
                route.put("/v1/admin/retention", admin::update_retention);
            });
        })
        .create();
    for event in &lifecycle_events {
        audit_handle.emit(event);
    }
    Ok(app)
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

/// Builds the full HTTP router for `config`, emitting audit events to
/// `audit_sink` instead of the default tracing sink. See
/// [`build_application_with_audit`].
///
/// # Errors
/// Returns an error when the application cannot be built; see
/// [`build_application_with_audit`].
pub fn build_router_with_audit(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(build_application_with_audit(config, audit_sink)?.into_router())
}

/// Builds the full HTTP router for `config` with a wired
/// [`AdminStore`]. See [`build_application_with_admin_store`].
///
/// # Errors
/// Returns an error when the application cannot be built; see
/// [`build_application_with_admin_store`].
pub fn build_router_with_admin_store(
    config: ServerConfig,
    admin_store: Arc<dyn AdminStore>,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(build_application_with_admin_store(config, admin_store)?.into_router())
}

/// Builds the full HTTP router for `config` with both an audit sink and
/// an [`AdminStore`] wired. See
/// [`build_application_with_audit_and_admin_store`].
///
/// # Errors
/// Returns an error when the application cannot be built; see
/// [`build_application_with_audit_and_admin_store`].
pub fn build_router_with_audit_and_admin_store(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    admin_store: AdminStoreHandle,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(
        build_application_with_audit_and_admin_store(config, audit_sink, admin_store)?
            .into_router(),
    )
}

/// Builds the full HTTP router with the durable runtime wired. See
/// [`build_application_with_durable`].
///
/// # Errors
/// Returns an error when the application cannot be built.
pub fn build_router_with_durable(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    runtime: Option<Arc<DurableRuntime>>,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(build_application_with_durable(config, audit_sink, runtime)?.into_router())
}

/// Builds the full HTTP router with both the durable runtime and an
/// [`AdminStore`](crate::admin_store::AdminStore) wired. See
/// [`build_application_with_durable_and_admin_store`].
///
/// # Errors
/// Returns an error when the application cannot be built.
pub fn build_router_with_durable_and_admin_store(
    config: ServerConfig,
    audit_sink: Arc<dyn AuditSink>,
    runtime: Option<Arc<DurableRuntime>>,
    admin_store: AdminStoreHandle,
) -> Result<AxumRouter, Box<dyn std::error::Error + Send + Sync>> {
    Ok(
        build_application_with_durable_and_admin_store(config, audit_sink, runtime, admin_store)?
            .into_router(),
    )
}
