//! Binary entrypoint for `vaelsend-server`.
//!
//! Usage: `vaelsend-server [--config PATH] [--bind IP:PORT]`
//!
//! Config resolution: `--config`, then `VAELSEND_CONFIG`, then
//! `./vaelsend.toml` if it exists, else `./config.example.toml`.
//! `VAELSEND_BIND` / `--bind` override the file's `bind`. The bind
//! address must be loopback; the server refuses to start otherwise.

use std::net::SocketAddr;
use std::path::PathBuf;

use tracing_subscriber::EnvFilter;
use vaelsend_server::{
    AdminStoreHandle, AuditSinkHandle, LedgerAdminStore, Maintenance, build_application,
    build_application_with_durable_and_admin_store, load_config, open_runtime,
};

const USAGE: &str = "usage: vaelsend-server [--config PATH] [--bind IP:PORT]

Routes:
  POST /v1/notifications        validate and fan out one notification batch
  POST /v1/notifications/async  schedule an encrypted durable job ([storage])
  GET  /v1/notifications/{id}   own-notification status + attempts ([storage])
  GET  /up                 health check
  /v1/admin/*              admin API ([storage] durable store; 503
                           when storage is disabled)

Config: --config PATH, else $VAELSEND_CONFIG, else ./vaelsend.toml if
present, else ./config.example.toml. --bind / $VAELSEND_BIND override
the file bind; the address must be loopback (e.g. 127.0.0.1:8080).";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let mut config_path: Option<PathBuf> = None;
    let mut bind_override: Option<String> = std::env::var("VAELSEND_BIND").ok();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--config" => {
                let value = args
                    .next()
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, USAGE))?;
                config_path = Some(PathBuf::from(value));
            }
            "--bind" => {
                let value = args
                    .next()
                    .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, USAGE))?;
                bind_override = Some(value);
            }
            "--help" | "-h" => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => {
                eprintln!("{USAGE}");
                std::process::exit(2);
            }
        }
    }
    let config_path = match config_path {
        Some(path) => path,
        None => match std::env::var_os("VAELSEND_CONFIG") {
            Some(value) => PathBuf::from(value),
            None if PathBuf::from("vaelsend.toml").exists() => PathBuf::from("vaelsend.toml"),
            None => PathBuf::from("config.example.toml"),
        },
    };

    let config = load_config(&config_path, bind_override.as_deref())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let bind = config.bind;

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,vaelsend_server=info"));
    let _ = tracing_subscriber::fmt().with_env_filter(filter).try_init();

    // Durable path (opt-in via [storage]): open the shared ledger
    // (with startup lease recovery), attach the durable admin store
    // to this same runtime (dispatch enablement + admin settings),
    // wire its audit sink, and spawn the worker plus (when configured
    // in [maintenance]) periodic retention maintenance. Without
    // [storage] the legacy path is unchanged and admin fails closed.
    let (app, worker_handle, maintenance_handle) = if config.storage.enabled {
        let (runtime, audit_sink) = open_runtime(&config, AuditSinkHandle::tracing()).await?;
        let adapter = LedgerAdminStore::from_ledger_and_destinations(
            runtime.ledger().clone(),
            &config.destinations,
        )
        .await
        .map_err(|_| std::io::Error::other("admin store could not be opened"))?;
        let admin_handle = AdminStoreHandle::from_shared(adapter.clone());
        let runtime = runtime.with_admin_store(admin_handle.clone());
        let worker_handle = runtime.spawn_worker();
        let maintenance_handle = if config.maintenance.enabled {
            let maintenance = Maintenance::new(
                adapter,
                runtime.ledger().clone(),
                config.maintenance.clone(),
            )
            .map_err(|_| std::io::Error::other("maintenance configuration is invalid"))?;
            Some(maintenance.spawn_periodic())
        } else {
            None
        };
        let app = build_application_with_durable_and_admin_store(
            config,
            audit_sink.as_arc(),
            Some(runtime),
            admin_handle,
        )?;
        (app, Some(worker_handle), maintenance_handle)
    } else {
        (build_application(config)?, None, None)
    };
    app.boot()
        .await
        .map_err(|_| std::io::Error::other("laravel boot failed"))?;
    let router = app.into_router();

    let listener = tokio::net::TcpListener::bind(bind).await?;
    let local_addr = listener.local_addr()?;
    tracing::info!(%local_addr, "vaelsend-server listening (loopback only)");

    laravel::axum::serve(
        listener,
        router.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    if let Some(worker_handle) = worker_handle {
        worker_handle.abort();
    }
    if let Some(maintenance_handle) = maintenance_handle {
        maintenance_handle.abort();
    }
    tracing::info!("vaelsend-server stopped");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }
    tracing::info!("shutdown signal received");
}
