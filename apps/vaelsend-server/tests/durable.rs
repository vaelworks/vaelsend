//! Phase-2 durable integration tests: real HTTP server + raw-TCP
//! fixture receivers on loopback, synthetic tokens/keys only.
//!
//! Fixture behavior by path suffix: `/ok` -> 200, `/gone` -> 404,
//! `/fail` -> 500, `/limited` -> 429. Captured requests prove exactly
//! how many sends reached each destination.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use vaelsend_server::{
    AdminStoreHandle, AuditSinkHandle, DurableRuntime, LedgerAdminStore, SecretReferenceResolver,
    SecretResolveError, ServerConfig, build_router_with_durable,
    build_router_with_durable_and_admin_store, open_runtime, parse_config_str_with_resolver,
};

const SENDER_TOKEN: &str = "synthetic-sender-token";
const OPERATOR_TOKEN: &str = "synthetic-operator-token";
const ADMIN_TOKEN: &str = "synthetic-admin-token";
const LEGACY_TOKEN: &str = "synthetic-legacy-token";
const PAYLOAD_KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

#[derive(Debug, Clone)]
struct Captured {
    path: String,
    body: String,
    at: Instant,
}

struct MapResolver {
    values: HashMap<String, String>,
}

impl MapResolver {
    fn new() -> Self {
        let mut values = HashMap::new();
        values.insert("memory:sender-token".to_owned(), SENDER_TOKEN.to_owned());
        values.insert(
            "memory:operator-token".to_owned(),
            OPERATOR_TOKEN.to_owned(),
        );
        values.insert("memory:admin-token".to_owned(), ADMIN_TOKEN.to_owned());
        values.insert("memory:legacy-token".to_owned(), LEGACY_TOKEN.to_owned());
        values.insert("memory:payload-key".to_owned(), PAYLOAD_KEY_HEX.to_owned());
        values.insert(
            "memory:fingerprint-key".to_owned(),
            "synthetic-fingerprint-key-material".to_owned(),
        );
        Self { values }
    }
}

impl SecretReferenceResolver for MapResolver {
    fn resolve_secret(&self, reference: &str) -> Result<String, SecretResolveError> {
        self.values
            .get(reference)
            .cloned()
            .ok_or_else(|| SecretResolveError::new("unresolved synthetic reference"))
    }
}

fn temp_storage_path(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vaelsend-durable-test-{label}-{}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.sqlite3")
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Builds a parsed config with applications-mode auth (sender /
/// operator / admin, all allowlisted for every destination) and a
/// `[storage]` table pointing at `storage_path`.
fn make_config(
    fixture_port: u16,
    destinations: &[(&str, &str)],
    storage_path: &std::path::Path,
    storage_extra: &str,
) -> ServerConfig {
    let typed: Vec<(&str, &str, &str)> = destinations
        .iter()
        .map(|(name, path)| (*name, "webhook", *path))
        .collect();
    make_typed_config(fixture_port, &typed, storage_path, storage_extra)
}

fn make_typed_config(
    fixture_port: u16,
    destinations: &[(&str, &str, &str)],
    storage_path: &std::path::Path,
    storage_extra: &str,
) -> ServerConfig {
    let destinations_toml: Vec<String> = destinations
        .iter()
        .map(|(name, kind, path)| {
            format!(
                "[[destinations]]\nname = \"{name}\"\nkind = \"{kind}\"\nurl = \"http://127.0.0.1:{fixture_port}{path}\"\n"
            )
        })
        .collect();
    let names: Vec<String> = destinations
        .iter()
        .map(|(name, _, _)| format!("\"{name}\""))
        .collect();
    let allowlist = names.join(", ");
    let text = format!(
        "{destinations_toml}\n[auth]\nmode = \"applications\"\n\n\
         [[auth.applications]]\nid = \"sender-app\"\nrole = \"sender\"\ndestinations = [{allowlist}]\n\n\
         [[auth.applications.credentials]]\ntoken_file = \"memory:sender-token\"\n\n\
         [[auth.applications]]\nid = \"operator-app\"\nrole = \"operator\"\ndestinations = [{allowlist}]\n\n\
         [[auth.applications.credentials]]\ntoken_file = \"memory:operator-token\"\n\n\
         [[auth.applications]]\nid = \"admin-app\"\nrole = \"admin\"\ndestinations = [{allowlist}]\n\n\
         [[auth.applications.credentials]]\ntoken_file = \"memory:admin-token\"\n\n\
         [storage]\nenabled = true\npath = \"{path}\"\n{storage_extra}\n",
        destinations_toml = destinations_toml.join("\n"),
        allowlist = allowlist,
        path = storage_path.display(),
        storage_extra = storage_extra,
    );
    parse_config_str_with_resolver(&text, None, &MapResolver::new()).unwrap()
}

fn make_legacy_config(
    fixture_port: u16,
    destinations: &[(&str, &str)],
    storage_path: &std::path::Path,
    storage_extra: &str,
) -> ServerConfig {
    let destinations_toml: Vec<String> = destinations
        .iter()
        .map(|(name, path)| {
            format!(
                "[[destinations]]\nname = \"{name}\"\nkind = \"webhook\"\nurl = \"http://127.0.0.1:{fixture_port}{path}\"\n"
            )
        })
        .collect();
    let text = format!(
        "{destinations_toml}\n[auth]\nmode = \"bearer\"\ntoken_file = \"memory:legacy-token\"\n\n\
         [storage]\nenabled = true\npath = \"{path}\"\n{storage_extra}\n",
        destinations_toml = destinations_toml.join("\n"),
        path = storage_path.display(),
        storage_extra = storage_extra,
    );
    parse_config_str_with_resolver(&text, None, &MapResolver::new()).unwrap()
}

async fn start_fixture() -> (u16, Arc<Mutex<Vec<Captured>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
    let store = Arc::clone(&captured);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            let store = Arc::clone(&store);
            tokio::spawn(async move {
                let _ = handle_fixture_connection(socket, store).await;
            });
        }
    });
    (port, captured)
}

async fn handle_fixture_connection(
    mut socket: TcpStream,
    captured: Arc<Mutex<Vec<Captured>>>,
) -> std::io::Result<()> {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = find_subsequence(&buffer, b"\r\n\r\n") {
            break pos + 4;
        }
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
    };
    let headers_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut path = String::new();
    let mut content_length = 0usize;
    for line in headers_text.lines() {
        if let Some(rest) = line.strip_prefix("POST ") {
            path = rest
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_owned();
        }
        if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = rest.trim().parse().unwrap_or(0);
        }
    }
    while buffer.len() < header_end + content_length {
        let read = socket.read(&mut chunk).await?;
        if read == 0 {
            break;
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
    let body = String::from_utf8_lossy(&buffer[header_end..]).into_owned();
    captured.lock().unwrap().push(Captured {
        path: path.clone(),
        body: body.clone(),
        at: Instant::now(),
    });
    let status = if path.contains("/fail") {
        "500 Internal Server Error"
    } else if path.contains("/limited") {
        "429 Too Many Requests"
    } else if path.contains("/gone") {
        "404 Not Found"
    } else {
        "200 OK"
    };
    let retry_header = if path.contains("/limited-seconds") {
        "Retry-After: 2\r\n".to_owned()
    } else if path.contains("/limited-date") {
        format!(
            "Retry-After: {}\r\n",
            format_imf_fixdate(now_ms() / 1_000 + 3)
        )
    } else if path.contains("/limited-long") {
        "Retry-After: 999999999\r\n".to_owned()
    } else if path.contains("/limited-bad") {
        "Retry-After: garbage\r\n".to_owned()
    } else {
        String::new()
    };
    let response = format!(
        "HTTP/1.1 {status}\r\n{retry_header}content-length: 2\r\nconnection: close\r\n\r\n{{}}"
    );
    socket.write_all(response.as_bytes()).await?;
    Ok(())
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn hits(captured: &Arc<Mutex<Vec<Captured>>>, path_suffix: &str) -> usize {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter(|entry| entry.path.ends_with(path_suffix))
        .count()
}

fn hit_times(captured: &Arc<Mutex<Vec<Captured>>>, suffix: &str) -> Vec<Instant> {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter(|entry| entry.path.ends_with(suffix))
        .map(|entry| entry.at)
        .collect()
}

/// Formats an IMF-fixdate (`Wed, 01 Jan 2025 00:00:00 GMT`) for the
/// fixture's HTTP-date Retry-After header.
fn format_imf_fixdate(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    let weekday = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"]
        [usize::try_from(days.rem_euclid(7)).unwrap_or(0)];
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year_base = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year_base + 1 } else { year_base };
    let month_name = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ][usize::try_from(month - 1).unwrap_or(0)];
    format!(
        "{weekday}, {day:02} {month_name} {year:04} {:02}:{:02}:{:02} GMT",
        secs / 3_600,
        (secs % 3_600) / 60,
        secs % 60
    )
}

struct StartedServer {
    base: String,
    runtime: Arc<DurableRuntime>,
    worker: JoinHandle<()>,
    server: JoinHandle<()>,
}

async fn start_durable(mut config: ServerConfig) -> StartedServer {
    let (runtime, sink) = open_runtime(&config, AuditSinkHandle::noop())
        .await
        .unwrap();
    let worker = runtime.spawn_worker();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    config.bind = bind;
    let router =
        build_router_with_durable(config, sink.as_arc(), Some(Arc::clone(&runtime))).unwrap();
    let server = tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    StartedServer {
        base: format!("http://{bind}"),
        runtime,
        worker,
        server,
    }
}

/// Starts a durable server with the persisted `LedgerAdminStore`
/// wired into the runtime (mirroring the binary), so dispatch
/// enablement checks consult real SQLite admin settings.
async fn start_durable_with_admin_store(mut config: ServerConfig) -> StartedServer {
    let (runtime, sink) = open_runtime(&config, AuditSinkHandle::noop())
        .await
        .unwrap();
    let adapter = LedgerAdminStore::from_ledger_and_destinations(
        Arc::clone(runtime.ledger()),
        &config.destinations,
    )
    .await
    .unwrap();
    let admin_handle = AdminStoreHandle::from_shared(adapter);
    let runtime = runtime.with_admin_store(admin_handle.clone());
    let worker = runtime.spawn_worker();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    config.bind = bind;
    let router = build_router_with_durable_and_admin_store(
        config,
        sink.as_arc(),
        Some(Arc::clone(&runtime)),
        admin_handle,
    )
    .unwrap();
    let server = tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    StartedServer {
        base: format!("http://{bind}"),
        runtime,
        worker,
        server,
    }
}

async fn admin_put(base: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let response = client
        .put(format!("{base}{path}"))
        .bearer_auth(token)
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

async fn post_json(
    base: &str,
    path: &str,
    token: Option<&str>,
    body: &Value,
    extra_headers: &[(&str, &str)],
) -> (u16, reqwest::header::HeaderMap, Value) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut request = client.post(format!("{base}{path}")).json(body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    (status, headers, value)
}

async fn get_json(base: &str, path: &str, token: Option<&str>) -> (u16, Value) {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mut request = client.get(format!("{base}{path}"));
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let value: Value = response.json().await.unwrap_or(Value::Null);
    (status, value)
}

fn webhook_body(destination: &str, marker: &str) -> Value {
    json!({
        "destinations": [destination],
        "webhook": {"payload": {"marker": marker}},
    })
}

async fn wait_for_hits(captured: &Arc<Mutex<Vec<Captured>>>, suffix: &str, at_least: usize) {
    for _ in 0..160 {
        if hits(captured, suffix) >= at_least {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for {at_least} hits on {suffix}");
}

async fn wait_for_status(base: &str, token: &str, notification_id: &str, wanted: &str) -> Value {
    for _ in 0..160 {
        let (status, value) = get_json(
            base,
            &format!("/v1/notifications/{notification_id}"),
            Some(token),
        )
        .await;
        if status == 200 && value["notification"]["status"] == wanted {
            return value;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for notification status {wanted}");
}

const ASYNC_STORAGE: &str = r#"
async_enabled = true
retry_enabled = true
key_file = "memory:payload-key"
key_id = "test-2026"
fingerprint_key_file = "memory:fingerprint-key"
worker_poll_ms = 50
[storage.retry]
max_attempts = 3
base_delay_ms = 100
max_delay_ms = 1000
"#;

#[tokio::test]
async fn sync_durable_admission_dispatch_replay_and_status() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("sync");
    let config = make_config(port, &[("hook-a", "/ok")], &path, "worker_poll_ms = 50\n");
    let server = start_durable(config).await;
    let body = webhook_body("hook-a", "sync-marker");

    // Unauthenticated: uniform 401, zero sends.
    let (status, _, value) = post_json(&server.base, "/v1/notifications", None, &body, &[]).await;
    assert_eq!(status, 401);
    assert_eq!(value["error"]["code"], "unauthorized");
    assert_eq!(hits(&captured, "/ok"), 0);

    let (status, _, value) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &body,
        &[("Idempotency-Key", "sync-key-1")],
    )
    .await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["results"][0]["status"], "accepted");
    assert_eq!(value["results"][0]["selected_format"], "webhook");
    assert_eq!(hits(&captured, "/ok"), 1);

    // Idempotent replay: stored result, no second send.
    let (status, _, replay) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &body,
        &[("Idempotency-Key", "sync-key-1")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(replay, value);
    assert_eq!(hits(&captured, "/ok"), 1);

    // Same key, different request: conflict, still no send.
    let other = webhook_body("hook-a", "different-marker");
    let (status, _, conflict) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &other,
        &[("Idempotency-Key", "sync-key-1")],
    )
    .await;
    assert_eq!(status, 409);
    assert_eq!(conflict["error"]["code"], "idempotency_conflict");
    assert_eq!(hits(&captured, "/ok"), 1);

    // Status lookup: operator (history scope) sees ordered attempts;
    // sender (no history) is refused.
    let stored = server
        .runtime
        .ledger()
        .get_by_idempotency("operator-app", "sync-key-1")
        .await
        .unwrap()
        .unwrap();
    let notification_id = stored.notification_id.clone();
    let (status, _status_body) = get_json(
        &server.base,
        &format!("/v1/notifications/{notification_id}"),
        Some(SENDER_TOKEN),
    )
    .await;
    assert_eq!(status, 403);
    let (status, status_body) = get_json(
        &server.base,
        &format!("/v1/notifications/{notification_id}"),
        Some(OPERATOR_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{status_body}");
    assert_eq!(status_body["notification"]["status"], "completed");
    assert_eq!(status_body["notification"]["has_payload"], false);
    assert_eq!(status_body["deliveries"][0]["status"], "accepted");
    assert_eq!(status_body["attempts"].as_array().unwrap().len(), 1);
    assert_eq!(status_body["attempts"][0]["state"], "accepted");

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn rate_limit_returns_429_retry_after_and_stores_nothing() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("rate");
    let config = make_config(
        port,
        &[("hook-a", "/ok")],
        &path,
        "worker_poll_ms = 50\n\
         [storage.rates]\nglobal_limit = 0\napp_limit = 0\ndestination_limit = 1\ndestination_window_ms = 60000\n",
    );
    let server = start_durable(config).await;

    let (status, _, _) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &webhook_body("hook-a", "first"),
        &[("Idempotency-Key", "rate-1")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(hits(&captured, "/ok"), 1);

    let (status, headers, value) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &webhook_body("hook-a", "second"),
        &[("Idempotency-Key", "rate-2")],
    )
    .await;
    assert_eq!(status, 429, "{value}");
    assert_eq!(value["error"]["code"], "rate_limited");
    let retry_after = headers
        .get("retry-after")
        .map_or_default(|v| v.to_str().unwrap().to_owned());
    let seconds: u64 = retry_after.parse().unwrap_or(0);
    assert!((1..=60).contains(&seconds), "retry-after={retry_after}");
    assert_eq!(hits(&captured, "/ok"), 1);
    assert!(
        server
            .runtime
            .ledger()
            .get_by_idempotency("operator-app", "rate-2")
            .await
            .unwrap()
            .is_none(),
        "rate-limited admission must store no notification"
    );

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn durable_state_survives_restart_without_resending() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("restart");
    let body = webhook_body("hook-a", "restart-marker");

    let notification_id;
    {
        let config = make_config(port, &[("hook-a", "/ok")], &path, "worker_poll_ms = 50\n");
        let server = start_durable(config).await;
        let (status, _, value) = post_json(
            &server.base,
            "/v1/notifications",
            Some(OPERATOR_TOKEN),
            &body,
            &[("Idempotency-Key", "restart-1")],
        )
        .await;
        assert_eq!(status, 200, "{value}");
        assert_eq!(hits(&captured, "/ok"), 1);
        notification_id = server
            .runtime
            .ledger()
            .get_by_idempotency("operator-app", "restart-1")
            .await
            .unwrap()
            .unwrap()
            .notification_id;
        server.worker.abort();
        server.server.abort();
        server.runtime.ledger().close();
    }

    // Restart against the same database file.
    let config = make_config(port, &[("hook-a", "/ok")], &path, "worker_poll_ms = 50\n");
    let server = start_durable(config).await;
    let (status, value) = get_json(
        &server.base,
        &format!("/v1/notifications/{notification_id}"),
        Some(OPERATOR_TOKEN),
    )
    .await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["notification"]["status"], "completed");

    // Replay after restart returns the stored result; still one hit.
    let (status, _, replay) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &body,
        &[("Idempotency-Key", "restart-1")],
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(replay["results"][0]["status"], "accepted");
    assert_eq!(hits(&captured, "/ok"), 1);

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_scheduling_encrypts_and_worker_delivers() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("async");
    let config = make_config(port, &[("hook-a", "/ok")], &path, ASYNC_STORAGE);
    let server = start_durable(config).await;

    let wrapper = json!({
        "notification": {
            "destinations": ["hook-a"],
            "webhook": {"payload": {"marker": "scheduled-secret-marker"}},
        },
        "idempotency_key": "async-1",
        "scheduled_at_ms": now_ms() - 1_000,
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let notification_id = accepted["notification_id"].as_str().unwrap().to_owned();

    wait_for_hits(&captured, "/ok", 1).await;
    assert!(
        captured
            .lock()
            .unwrap()
            .iter()
            .any(|entry| entry.body.contains("scheduled-secret-marker")),
        "worker must deliver the decrypted payload content"
    );
    let status_body =
        wait_for_status(&server.base, OPERATOR_TOKEN, &notification_id, "completed").await;
    assert_eq!(status_body["notification"]["has_payload"], true);
    assert_eq!(status_body["attempts"].as_array().unwrap().len(), 1);

    // Plaintext never reaches the database file or its WAL.
    for candidate in [
        path.clone(),
        PathBuf::from(format!("{}-wal", path.display())),
    ] {
        if let Ok(bytes) = std::fs::read(&candidate) {
            assert!(
                !bytes
                    .windows(b"scheduled-secret-marker".len())
                    .any(|w| w == b"scheduled-secret-marker"),
                "plaintext leaked into {}",
                candidate.display()
            );
        }
    }

    // Duplicate scheduling replays the stored admission; no resend.
    let (status, _, duplicate) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{duplicate}");
    assert_eq!(duplicate["notification_id"], notification_id);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(hits(&captured, "/ok"), 1);

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_429_retries_to_dead_letter_and_5xx_stays_unknown() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("retry");
    let config = make_config(
        port,
        &[("dest-limited", "/limited"), ("dest-fail", "/fail")],
        &path,
        ASYNC_STORAGE,
    );
    let server = start_durable(config).await;

    // 429: definitive rejection -> bounded retries -> dead letter.
    let wrapper = json!({
        "notification": {"destinations": ["dest-limited"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "retry-429",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let limited_id = accepted["notification_id"].as_str().unwrap().to_owned();
    let body = wait_for_status(&server.base, OPERATOR_TOKEN, &limited_id, "dead_letter").await;
    assert_eq!(body["deliveries"][0]["status"], "dead_letter");
    assert_eq!(body["attempts"].as_array().unwrap().len(), 3);
    assert_eq!(hits(&captured, "/limited"), 3);

    // 500: ambiguous by default -> exactly one attempt, unknown, even
    // though retries are enabled in storage config.
    let wrapper = json!({
        "notification": {"destinations": ["dest-fail"], "webhook": {"payload": {"n": 2}}},
        "idempotency_key": "amb-500",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let fail_id = accepted["notification_id"].as_str().unwrap().to_owned();
    let body = wait_for_status(&server.base, OPERATOR_TOKEN, &fail_id, "unknown").await;
    assert_eq!(body["deliveries"][0]["status"], "unknown");
    assert_eq!(body["deliveries"][0]["last_http_status"], 500);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(hits(&captured, "/fail"), 1, "ambiguous 5xx must not retry");

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_failover_requires_admin_and_never_reroutes_on_5xx() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("failover");
    let storage = ASYNC_STORAGE.replace(
        "retry_enabled = true\n",
        "retry_enabled = true\nfailover_enabled = true\n",
    );
    let config = make_config(
        port,
        &[
            ("dest-gone", "/gone"),
            ("dest-fail", "/fail"),
            ("dest-ok", "/ok"),
        ],
        &path,
        &storage,
    );
    let server = start_durable(config).await;

    let wrapper = json!({
        "notification": {"destinations": ["dest-gone"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "fo-1",
        "failover": {"dest-gone": "dest-ok"},
    });
    // Operator (no admin scope) may not approve its own failover.
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 403, "{denied}");
    assert_eq!(hits(&captured, "/gone"), 0);

    // Admin approves: primary 404 (definitive) -> backup accepted.
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let notification_id = accepted["notification_id"].as_str().unwrap().to_owned();
    // Admin reads wide? Status is actor-scoped to the owning app; the
    // admin app owns this notification.
    let body = wait_for_status(&server.base, ADMIN_TOKEN, &notification_id, "completed").await;
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 2);
    assert_eq!(body["deliveries"][0]["status"], "failed_over");
    assert_eq!(body["deliveries"][1]["status"], "accepted");
    assert_eq!(body["deliveries"][1]["destination"], "dest-ok");
    assert_eq!(hits(&captured, "/gone"), 1);
    assert_eq!(hits(&captured, "/ok"), 1);

    // 5xx primary with approved failover: ambiguous -> no reroute.
    let wrapper500 = json!({
        "notification": {"destinations": ["dest-fail"], "webhook": {"payload": {"n": 2}}},
        "idempotency_key": "fo-500",
        "failover": {"dest-fail": "dest-ok"},
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &wrapper500,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let fail_id = accepted["notification_id"].as_str().unwrap().to_owned();
    let body = wait_for_status(&server.base, ADMIN_TOKEN, &fail_id, "unknown").await;
    assert_eq!(body["deliveries"].as_array().unwrap().len(), 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(hits(&captured, "/fail"), 1);
    assert_eq!(
        hits(&captured, "/ok"),
        1,
        "no failover send on ambiguous 5xx"
    );

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_requires_named_application() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("named");
    let config = make_legacy_config(port, &[("hook-a", "/ok")], &path, ASYNC_STORAGE);
    let server = start_durable(config).await;

    let wrapper = json!({
        "notification": {"destinations": ["hook-a"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "legacy-async",
    });
    // Legacy bearer authenticates as a sender-only synthetic actor,
    // not a named application: async scheduling is refused.
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(LEGACY_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 403, "{denied}");
    // Unauthenticated is still the uniform 401.
    let (status, _, _) =
        post_json(&server.base, "/v1/notifications/async", None, &wrapper, &[]).await;
    assert_eq!(status, 401);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(hits(&captured, "/ok"), 0);

    // Sync legacy dispatch still works on the same server.
    let (status, _, value) = post_json(
        &server.base,
        "/v1/notifications",
        Some(LEGACY_TOKEN),
        &webhook_body("hook-a", "legacy-sync"),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(hits(&captured, "/ok"), 1);

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn durable_routes_fail_closed_when_storage_disabled() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("disabled");
    let config = make_config(port, &[("hook-a", "/ok")], &path, "");
    // Storage table present but not enabled would be a config error;
    // use the default (no [storage] behaviour) via a plain router:
    // rebuild a config without storage by parsing minimal TOML through
    // the resolver-less path is not possible with applications auth,
    // so instead start the durable router with an absent runtime.
    let (runtime, sink) = open_runtime(&config, AuditSinkHandle::noop())
        .await
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    let mut config = config;
    config.bind = bind;
    let router = build_router_with_durable(config, sink.as_arc(), None).unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });
    tokio::time::sleep(Duration::from_millis(20)).await;
    let base = format!("http://{bind}");
    drop(runtime);

    let wrapper = json!({
        "notification": {"destinations": ["hook-a"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "disabled-1",
    });
    let (status, _, denied) = post_json(
        &base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 503, "{denied}");
    assert_eq!(denied["error"]["code"], "durable_disabled");
    assert_eq!(hits(&captured, "/ok"), 0);
    server_handle.abort();
}

#[tokio::test]
async fn async_retry_after_delta_and_date_are_honoured() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("retry-after");
    let storage = ASYNC_STORAGE.replace("max_attempts = 3", "max_attempts = 2");
    let config = make_config(
        port,
        &[
            ("dest-seconds", "/limited-seconds"),
            ("dest-date", "/limited-date"),
        ],
        &path,
        &storage,
    );
    let server = start_durable(config).await;

    // Delta-seconds: no retry before the indicated 2s, despite the
    // 100ms configured backoff.
    let wrapper = json!({
        "notification": {"destinations": ["dest-seconds"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "ra-delta",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let delta_id = accepted["notification_id"].as_str().unwrap().to_owned();
    wait_for_hits(&captured, "/limited-seconds", 1).await;
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(
        hits(&captured, "/limited-seconds"),
        1,
        "retry fired too early"
    );
    wait_for_hits(&captured, "/limited-seconds", 2).await;
    let times = hit_times(&captured, "/limited-seconds");
    assert!(
        times[1].duration_since(times[0]) >= Duration::from_millis(1_900),
        "delta-seconds retry fired early: {:?}",
        times[1].duration_since(times[0])
    );
    let body = wait_for_status(&server.base, OPERATOR_TOKEN, &delta_id, "dead_letter").await;
    assert_eq!(body["attempts"].as_array().unwrap().len(), 2);

    // HTTP-date: same honouring through the date form (~3s ahead,
    // second-truncated, so >= ~2s of actual delay).
    let wrapper = json!({
        "notification": {"destinations": ["dest-date"], "webhook": {"payload": {"n": 2}}},
        "idempotency_key": "ra-date",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let date_id = accepted["notification_id"].as_str().unwrap().to_owned();
    wait_for_hits(&captured, "/limited-date", 1).await;
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    assert_eq!(
        hits(&captured, "/limited-date"),
        1,
        "date retry fired too early"
    );
    wait_for_hits(&captured, "/limited-date", 2).await;
    let times = hit_times(&captured, "/limited-date");
    assert!(
        times[1].duration_since(times[0]) >= Duration::from_millis(1_800),
        "HTTP-date retry fired early: {:?}",
        times[1].duration_since(times[0])
    );
    wait_for_status(&server.base, OPERATOR_TOKEN, &date_id, "dead_letter").await;

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_retry_after_overlong_dead_letters_and_bad_header_ignored() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("retry-after-long");
    let config = make_config(
        port,
        &[("dest-long", "/limited-long"), ("dest-bad", "/limited-bad")],
        &path,
        ASYNC_STORAGE,
    );
    let server = start_durable(config).await;

    // Overlong indicated delay (999999999s): dead-letter after one
    // attempt instead of clamping to an early retry.
    let wrapper = json!({
        "notification": {"destinations": ["dest-long"], "webhook": {"payload": {"n": 1}}},
        "idempotency_key": "ra-long",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let long_id = accepted["notification_id"].as_str().unwrap().to_owned();
    let body = wait_for_status(&server.base, OPERATOR_TOKEN, &long_id, "dead_letter").await;
    assert_eq!(
        body["deliveries"][0]["last_error_code"],
        "retry_after_too_long"
    );
    assert_eq!(body["attempts"].as_array().unwrap().len(), 1);
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(hits(&captured, "/limited-long"), 1);

    // Malformed header is ignored: ordinary bounded backoff applies.
    let wrapper = json!({
        "notification": {"destinations": ["dest-bad"], "webhook": {"payload": {"n": 2}}},
        "idempotency_key": "ra-bad",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(OPERATOR_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    wait_for_hits(&captured, "/limited-bad", 2).await;
    let times = hit_times(&captured, "/limited-bad");
    assert!(
        times[1].duration_since(times[0]) < Duration::from_millis(1_500),
        "malformed Retry-After must not delay beyond normal backoff: {:?}",
        times[1].duration_since(times[0])
    );

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn sync_429_never_retries_and_result_json_is_unchanged() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("sync-429");
    let config = make_config(
        port,
        &[("dest-seconds", "/limited-seconds")],
        &path,
        "worker_poll_ms = 50\n",
    );
    let server = start_durable(config).await;

    let (status, _, value) = post_json(
        &server.base,
        "/v1/notifications",
        Some(OPERATOR_TOKEN),
        &webhook_body("dest-seconds", "sync-429"),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{value}");
    assert_eq!(value["results"][0]["status"], "rejected");
    assert_eq!(value["results"][0]["http_status"], 429);
    assert!(
        value["results"][0].get("retry_after_ms").is_none(),
        "retry hint must not alter public result JSON: {value}"
    );
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    assert_eq!(
        hits(&captured, "/limited-seconds"),
        1,
        "sync must never auto-retry"
    );

    server.worker.abort();
    server.server.abort();
}

#[tokio::test]
async fn async_explicit_failover_collision_and_incompatible_rejected_before_admission() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("failover-reject");
    let storage = ASYNC_STORAGE.replace(
        "retry_enabled = true\n",
        "retry_enabled = true\nfailover_enabled = true\n",
    );
    let config = make_config(
        port,
        &[("dest-gone", "/gone"), ("dest-ok", "/ok")],
        &path,
        &storage,
    );
    let server = start_durable(config).await;

    // Collision: fallback is itself a requested destination.
    let wrapper = json!({
        "notification": {
            "destinations": ["dest-gone", "dest-ok"],
            "webhook": {"payload": {"n": 1}},
        },
        "idempotency_key": "fo-collide",
        "failover": {"dest-gone": "dest-ok"},
    });
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 422, "{denied}");
    assert_eq!(denied["error"]["code"], "validation_failed");
    assert_eq!(denied["error"]["field"], "failover");

    // Incompatible: webhook-only fallback cannot represent a
    // markdown-only notification.
    let wrapper = json!({
        "notification": {
            "destinations": ["dest-gone"],
            "markdown": "# heading",
        },
        "idempotency_key": "fo-incompat",
        "failover": {"dest-gone": "dest-ok"},
    });
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &wrapper,
        &[],
    )
    .await;
    assert_eq!(status, 422, "{denied}");
    assert_eq!(denied["error"]["code"], "validation_failed");
    assert_eq!(denied["error"]["field"], "failover");

    // Rejected before admission: nothing stored, nothing sent.
    for key in ["fo-collide", "fo-incompat"] {
        assert!(
            server
                .runtime
                .ledger()
                .get_by_idempotency("admin-app", key)
                .await
                .unwrap()
                .is_none(),
            "{key} must not be admitted"
        );
    }
    assert_eq!(hits(&captured, "/gone"), 0);
    assert_eq!(hits(&captured, "/ok"), 0);

    server.worker.abort();
    server.server.abort();
}

async fn assert_provider_disabled_rejected(
    server: &StartedServer,
    captured: &Arc<Mutex<Vec<Captured>>>,
) {
    let schedule = |key: &str| {
        json!({
            "notification": {
                "title": "t",
                "body": "b",
                "destinations": ["dest-primary"],
            },
            "idempotency_key": key,
            "failover": {"dest-primary": "dest-backup"},
        })
    };
    // Re-enable the destination, then disable its provider instead.
    let (status, body) = admin_put(
        &server.base,
        "/v1/admin/destinations/dest-dest-backup",
        ADMIN_TOKEN,
        &json!({
            "name": "dest-backup",
            "kind": "slack",
            "provider_id": "prov-slack",
            "routing_ref": "vault:destinations/dest-backup",
            "enabled": true,
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = admin_put(
        &server.base,
        "/v1/admin/providers/prov-slack",
        ADMIN_TOKEN,
        &json!({
            "name": "Slack provider",
            "kind": "slack",
            "credential_ref": "vault:providers/slack",
            "enabled": false,
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], false);
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &schedule("fo-disabled-provider"),
        &[],
    )
    .await;
    assert_eq!(status, 422, "{denied}");
    assert_eq!(denied["error"]["code"], "destination_disabled");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        hits(captured, "/gone"),
        1,
        "provider-disabled batch must send nothing"
    );
    assert_eq!(
        hits(captured, "/ok"),
        1,
        "provider-disabled batch must send nothing"
    );
    assert!(
        server
            .runtime
            .ledger()
            .get_by_idempotency("admin-app", "fo-disabled-provider")
            .await
            .unwrap()
            .is_none(),
        "provider-disabled batch must not be stored"
    );

    // The primary (different provider) is unaffected: a plain schedule
    // to it is still admitted and attempted.
    let plain = json!({
        "notification": {
            "title": "t",
            "body": "b",
            "destinations": ["dest-primary"],
        },
        "idempotency_key": "fo-primary-still-enabled",
    });
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &plain,
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    wait_for_hits(captured, "/gone", 2).await;
}

#[tokio::test]
async fn explicit_failover_to_disabled_target_rejected_before_admission() {
    let (port, captured) = start_fixture().await;
    let path = temp_storage_path("disabled-backup");
    let storage = ASYNC_STORAGE.replace(
        "retry_enabled = true\n",
        "retry_enabled = true\nfailover_enabled = true\n",
    );
    // Primary (webhook) and backup (slack) use different providers, so
    // disabling the backup provider cannot gate the primary check.
    let config = make_typed_config(
        port,
        &[
            ("dest-primary", "webhook", "/gone"),
            ("dest-backup", "slack", "/ok"),
        ],
        &path,
        &storage,
    );
    let server = start_durable_with_admin_store(config).await;
    let schedule = |key: &str| {
        json!({
            "notification": {
                "title": "t",
                "body": "b",
                "destinations": ["dest-primary"],
            },
            "idempotency_key": key,
            "failover": {"dest-primary": "dest-backup"},
        })
    };

    // Baseline: both enabled, explicit failover admitted and completed.
    let (status, _, accepted) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &schedule("fo-enabled-1"),
        &[],
    )
    .await;
    assert_eq!(status, 202, "{accepted}");
    let enabled_id = accepted["notification_id"].as_str().unwrap().to_owned();
    wait_for_status(&server.base, ADMIN_TOKEN, &enabled_id, "completed").await;
    assert_eq!(hits(&captured, "/gone"), 1);
    assert_eq!(hits(&captured, "/ok"), 1);

    // Class 1: backup destination disabled in persisted settings.
    let (status, body) = admin_put(
        &server.base,
        "/v1/admin/destinations/dest-dest-backup",
        ADMIN_TOKEN,
        &json!({
            "name": "dest-backup",
            "kind": "slack",
            "provider_id": "prov-slack",
            "routing_ref": "vault:destinations/dest-backup",
            "enabled": false,
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], false);
    let (status, _, denied) = post_json(
        &server.base,
        "/v1/notifications/async",
        Some(ADMIN_TOKEN),
        &schedule("fo-disabled-dest"),
        &[],
    )
    .await;
    assert_eq!(status, 422, "{denied}");
    assert_eq!(denied["error"]["code"], "destination_disabled");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        hits(&captured, "/gone"),
        1,
        "rejected batch must send nothing"
    );
    assert_eq!(
        hits(&captured, "/ok"),
        1,
        "rejected batch must send nothing"
    );
    assert!(
        server
            .runtime
            .ledger()
            .get_by_idempotency("admin-app", "fo-disabled-dest")
            .await
            .unwrap()
            .is_none(),
        "disabled-target batch must not be stored"
    );

    assert_provider_disabled_rejected(&server, &captured).await;

    server.worker.abort();
    server.server.abort();
}
