//! Loopback integration tests: the real Laravel server and raw-TCP
//! fixture receivers on ephemeral ports, driven by a real HTTP client.
//!
//! Fixture behavior is keyed by path suffix: `/ok` → 200, `/created` →
//! 201, `/fail` → 500, `/gone` → 404, `/redirect` → 302 to `/ok`, `/slow`
//! → 200 after 400 ms, `/hang` → 200 after 2 s. Captured requests let
//! tests assert driver payloads, header forwarding, and — crucially —
//! that rejected requests cause zero sends.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vaelsend_core::{
    DeliveryConfig, DestinationConfig, Dispatcher, Notification, NotificationFormat, Severity,
};
use vaelsend_server::{
    AuditEvent, AuditSink, AuthConfig, AuthenticationFailure, Role, Scope, ServerConfig,
    TracingAuditSink, build_router_with_audit, load_config,
};

#[derive(Debug, Clone)]
struct Captured {
    path: String,
    body: String,
    header_names: Vec<String>,
    /// Lowercased header names with their values, as received.
    headers: Vec<(String, String)>,
}

struct Fixture {
    base: String,
    captured: Arc<Mutex<Vec<Captured>>>,
}

impl Fixture {
    fn count(&self) -> usize {
        self.captured.lock().unwrap().len()
    }

    fn find(&self, path_suffix: &str) -> Option<Captured> {
        self.captured
            .lock()
            .unwrap()
            .iter()
            .find(|c| c.path.ends_with(path_suffix))
            .cloned()
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

async fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<(String, String)>, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0_u8; 4096];
    let header_end;
    let content_length;
    loop {
        if let Some(pos) = find_subsequence(&buffer, b"\r\n\r\n") {
            header_end = pos + 4;
            let head = String::from_utf8_lossy(&buffer[..pos]).to_lowercase();
            content_length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            break;
        }
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => return None,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
        if buffer.len() > 1024 * 1024 {
            return None;
        }
    }
    while buffer.len() < header_end + content_length {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut chunk)).await {
            Ok(Ok(0) | Err(_)) | Err(_) => break,
            Ok(Ok(n)) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buffer[..header_end.min(buffer.len())]);
    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let headers: Vec<(String, String)> = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_owned()))
        .collect();
    let body = String::from_utf8_lossy(&buffer[header_end.min(buffer.len())..]).to_string();
    Some((path, headers, body))
}

async fn start_fixture() -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let captured: Arc<Mutex<Vec<Captured>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_sink = captured.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let captured = captured_sink.clone();
            tokio::spawn(async move {
                let Some((path, headers, body)) = read_request(&mut stream).await else {
                    return;
                };
                captured.lock().unwrap().push(Captured {
                    path: path.clone(),
                    body,
                    header_names: headers.iter().map(|(n, _)| n.clone()).collect(),
                    headers: headers.clone(),
                });
                let segment = |name: &str| path.split('/').any(|s| s == name);
                let (status, reason, response_body, delay, location) = if segment("drop") {
                    // status 0 = close without responding (transport-drop fixture)
                    (0, "", "", Duration::ZERO, None)
                } else if segment("redirect") {
                    (302, "Found", "{}", Duration::ZERO, Some("/ok"))
                } else if segment("ok") {
                    (200, "OK", r#"{"ok":true}"#, Duration::ZERO, None)
                } else if segment("created") {
                    (201, "Created", r#"{"ok":true}"#, Duration::ZERO, None)
                } else if segment("fail") {
                    (
                        500,
                        "Internal Server Error",
                        r#"{"error":"fixture failure"}"#,
                        Duration::ZERO,
                        None,
                    )
                } else if segment("slow") {
                    (
                        200,
                        "OK",
                        r#"{"ok":true}"#,
                        Duration::from_millis(400),
                        None,
                    )
                } else if segment("hang") {
                    (200, "OK", r#"{"ok":true}"#, Duration::from_secs(2), None)
                } else {
                    (404, "Not Found", "{}", Duration::ZERO, None)
                };
                if status == 0 {
                    // Drop the connection without any response (stream
                    // closes at scope exit) to exercise transport retry
                    // behavior: the client must make at most one attempt.
                    return;
                }
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let mut response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
                    response_body.len()
                );
                if let Some(location) = location {
                    let _ = std::fmt::Write::write_fmt(
                        &mut response,
                        format_args!("location: {location}\r\n"),
                    );
                }
                response.push_str("\r\n");
                response.push_str(response_body);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.flush().await;
            });
        }
    });
    Fixture { base, captured }
}

/// Audit sink that records events for assertions (events are sanitized
/// by construction; this also lets tests pin that no token or path is
/// present in them).
#[derive(Default)]
struct CaptureSink {
    events: Mutex<Vec<AuditEvent>>,
}

impl AuditSink for CaptureSink {
    fn emit(&self, event: &AuditEvent) {
        self.events.lock().unwrap().push(event.clone());
    }
}

async fn start_server(destinations: Vec<DestinationConfig>, delivery: DeliveryConfig) -> String {
    start_server_with_auth(destinations, delivery, AuthConfig::local_trust()).await
}

async fn start_server_with_auth(
    destinations: Vec<DestinationConfig>,
    delivery: DeliveryConfig,
    auth: AuthConfig,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    let config = ServerConfig {
        bind,
        delivery,
        destinations,
        auth,
    };
    start_loaded_server_on(listener, bind, config, Arc::new(TracingAuditSink)).await
}

/// Serves an already-loaded [`ServerConfig`] on an ephemeral loopback
/// port (the config's own `bind` is replaced by the listener's address).
async fn start_loaded_server(config: ServerConfig) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(listener, bind, config, Arc::new(TracingAuditSink)).await
}

async fn start_loaded_server_with_audit(config: ServerConfig, sink: Arc<CaptureSink>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(listener, bind, config, sink).await
}

async fn start_loaded_server_on(
    listener: TcpListener,
    bind: SocketAddr,
    mut config: ServerConfig,
    sink: Arc<dyn AuditSink>,
) -> String {
    let base = format!("http://{bind}");
    config.bind = bind;
    let router = build_router_with_audit(config, sink).unwrap();
    tokio::spawn(async move {
        let _ = laravel::axum::serve(listener, router).await;
    });
    // Give the listener a moment to accept (it is already bound, so the
    // kernel queues connections; this only avoids a cold-start race).
    tokio::time::sleep(Duration::from_millis(20)).await;
    base
}

fn temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let serial = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "vaelsend-server-test-{label}-{}-{serial}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_file(dir: &Path, relative: &str, contents: &str) -> PathBuf {
    let path = dir.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&path, contents).unwrap();
    path
}

#[allow(clippy::needless_pass_by_value)]
fn destination(name: &str, kind: &str, url: String) -> DestinationConfig {
    DestinationConfig::new(name, kind, &url, BTreeMap::new()).unwrap()
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn post_raw(
    client: &reqwest::Client,
    base: &str,
    body: &str,
    content_type: &str,
) -> (u16, Value) {
    let response = client
        .post(format!("{base}/v1/notifications"))
        .header("content-type", content_type)
        .body(body.to_owned())
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let text = response.text().await.unwrap();
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("response was not JSON: {text}"));
    (status, value)
}

async fn post_json(client: &reqwest::Client, base: &str, body: &Value) -> (u16, Value) {
    post_raw(client, base, &body.to_string(), "application/json").await
}

fn error_code(body: &Value) -> &str {
    body["error"]["code"].as_str().expect("error.code")
}

/// Synthetic bearer token for the auth integration tests. It is a public
/// fixture value, not a credential.
const TEST_TOKEN: &str = "synthetic-bearer-token-for-tests";

fn bearer_auth() -> AuthConfig {
    AuthConfig::bearer(TEST_TOKEN).unwrap()
}

async fn post_raw_with_authorization(
    client: &reqwest::Client,
    base: &str,
    body: &str,
    content_type: &str,
    authorization: Option<&str>,
) -> (u16, Value, Option<String>) {
    let mut request = client
        .post(format!("{base}/v1/notifications"))
        .header("content-type", content_type);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = request.body(body.to_owned()).send().await.unwrap();
    let status = response.status().as_u16();
    let www_authenticate = response
        .headers()
        .get("www-authenticate")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let text = response.text().await.unwrap();
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("response was not JSON: {text}"));
    (status, value, www_authenticate)
}

async fn post_json_with_authorization(
    client: &reqwest::Client,
    base: &str,
    body: &Value,
    authorization: Option<&str>,
) -> (u16, Value, Option<String>) {
    post_raw_with_authorization(
        client,
        base,
        &body.to_string(),
        "application/json",
        authorization,
    )
    .await
}

/// Sends one raw HTTP POST over TCP, with caller-chosen `Authorization`
/// header values (possibly several, to exercise duplicate handling that
/// a normal client API might not reproduce). Returns the status, the
/// response headers (lowercased names), and the parsed JSON body.
async fn raw_post_with_authorizations(
    base: &str,
    authorization_values: &[&str],
    body: &str,
) -> (u16, Vec<(String, String)>, Value) {
    let port: u16 = base
        .strip_prefix("http://127.0.0.1:")
        .expect("test base is a loopback URL")
        .parse()
        .unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let mut request = format!(
        "POST /v1/notifications HTTP/1.1\r\nhost: 127.0.0.1:{port}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
        body.len()
    );
    for value in authorization_values {
        let _ =
            std::fmt::Write::write_fmt(&mut request, format_args!("authorization: {value}\r\n"));
    }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();
    // No write-shutdown: the `connection: close` request header makes the
    // server close after responding, which ends the read below. (Half-
    // closing here can make the server drop a request whose body it has
    // not read yet.)
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut raw))
        .await
        .expect("timed out waiting for the raw response")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (head, body_text) = text
        .split_once("\r\n\r\n")
        .unwrap_or_else(|| panic!("response has no head: {raw:?}"));
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or_else(|| panic!("bad status line in response: {text}"));
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_lowercase(), value.trim().to_owned()))
        .collect();
    let value: Value = serde_json::from_str(body_text)
        .unwrap_or_else(|_| panic!("raw response body was not JSON: {text}"));
    (status, headers, value)
}

#[tokio::test]
async fn health_route_answers() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "ok-webhook",
            "webhook",
            format!("{}/ok", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let response = client().get(format!("{base}/up")).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
}

#[tokio::test]
async fn all_driver_kinds_accept_and_payloads_are_shaped() {
    let fixture = start_fixture().await;
    let mut with_header = BTreeMap::new();
    with_header.insert(
        "Authorization".to_owned(),
        "Bearer fake-test-token".to_owned(),
    );
    let webhook = DestinationConfig::new(
        "ops-webhook",
        "webhook",
        &format!("{}/ok/webhook", fixture.base),
        with_header,
    )
    .unwrap();
    let base = start_server(
        vec![
            webhook,
            destination("team-slack", "slack", format!("{}/ok/slack", fixture.base)),
            destination("team-teams", "teams", format!("{}/ok/teams", fixture.base)),
            destination(
                "team-discord",
                "discord",
                format!("{}/ok/discord", fixture.base),
            ),
        ],
        DeliveryConfig::default(),
    )
    .await;

    let (status, body) = post_json(
        &client(),
        &base,
        &json!({
            "title": "Deploy finished",
            "body": "Build 42 is live.",
            "destinations": ["ops-webhook", "team-slack", "team-teams", "team-discord"],
            "severity": "warning",
            "tags": ["prod", "ci"]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let results = body["results"].as_array().unwrap();
    let names: Vec<&str> = results
        .iter()
        .map(|r| r["destination"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        ["ops-webhook", "team-slack", "team-teams", "team-discord"]
    );
    let kinds: Vec<&str> = results
        .iter()
        .map(|r| r["kind"].as_str().unwrap())
        .collect();
    assert_eq!(kinds, ["webhook", "slack", "teams", "discord"]);
    for result in results {
        assert_eq!(result["status"], "accepted", "{result}");
        assert_eq!(result["http_status"], 200, "{result}");
        assert_eq!(result["selected_format"], "text", "{result}");
        assert!(result.get("error_code").is_none(), "{result}");
    }
    // No secrets or configured URLs leak into the response.
    let rendered = body.to_string();
    assert!(!rendered.contains("fake-test-token"), "{rendered}");
    assert!(!rendered.contains("127.0.0.1"), "{rendered}");

    let webhook_body: Value =
        serde_json::from_str(&fixture.find("/ok/webhook").unwrap().body).unwrap();
    assert_eq!(webhook_body["title"], "Deploy finished");
    assert_eq!(webhook_body["severity"], "warning");
    assert_eq!(webhook_body["tags"], json!(["prod", "ci"]));
    assert!(
        fixture
            .find("/ok/webhook")
            .unwrap()
            .header_names
            .iter()
            .any(|n| n == "authorization"),
        "configured Authorization header must be forwarded"
    );

    let slack_body: Value = serde_json::from_str(&fixture.find("/ok/slack").unwrap().body).unwrap();
    assert_eq!(
        slack_body["text"],
        "[WARNING] Deploy finished\nBuild 42 is live.\nTags: prod, ci"
    );

    let teams_body: Value = serde_json::from_str(&fixture.find("/ok/teams").unwrap().body).unwrap();
    assert_eq!(teams_body["@type"], "MessageCard");
    assert_eq!(
        teams_body["sections"][0]["activityTitle"],
        "Deploy finished"
    );

    let discord_body: Value =
        serde_json::from_str(&fixture.find("/ok/discord").unwrap().body).unwrap();
    assert_eq!(discord_body["embeds"][0]["title"], "Deploy finished");
    assert_eq!(
        discord_body["embeds"][0]["description"],
        "Build 42 is live."
    );
}

#[tokio::test]
async fn mixed_batch_is_200_with_ordered_results_and_no_redirect_follow() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![
            destination("good", "webhook", format!("{}/ok/direct", fixture.base)),
            destination("bad", "webhook", format!("{}/fail", fixture.base)),
            destination("redir", "webhook", format!("{}/redirect", fixture.base)),
            destination("gone", "webhook", format!("{}/nope", fixture.base)),
        ],
        DeliveryConfig::default(),
    )
    .await;

    let (status, body) = post_json(
        &client(),
        &base,
        &json!({
            "title": "t",
            "body": "b",
            "destinations": ["bad", "good", "redir", "gone"]
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let results = body["results"].as_array().unwrap();
    let summary: Vec<(&str, &str, u64)> = results
        .iter()
        .map(|r| {
            (
                r["destination"].as_str().unwrap(),
                r["status"].as_str().unwrap(),
                r["http_status"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("bad", "rejected", 500),
            ("good", "accepted", 200),
            ("redir", "rejected", 302),
            ("gone", "rejected", 404),
        ]
    );
    // The 302 was reported, not followed: exactly one request per
    // destination, and none to the redirect target from a follow-up.
    assert_eq!(fixture.count(), 4);
    assert!(
        fixture.find("/ok").is_none(),
        "redirect target must not be fetched"
    );
    let rendered = body.to_string();
    assert!(
        !rendered.contains("failure"),
        "downstream body must not leak: {rendered}"
    );
}

#[tokio::test]
async fn all_failed_batch_is_still_200() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![
            destination("f1", "webhook", format!("{}/fail", fixture.base)),
            destination("f2", "slack", format!("{}/fail", fixture.base)),
        ],
        DeliveryConfig::default(),
    )
    .await;
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({"title": "t", "body": "b", "destinations": ["f1", "f2"]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    for result in body["results"].as_array().unwrap() {
        assert_eq!(result["status"], "rejected");
    }
}

#[tokio::test]
async fn transport_failure_and_timeout_are_unknown() {
    let fixture = start_fixture().await;
    // Reserve then release a loopback port so connections are refused.
    let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = probe.local_addr().unwrap().port();
    drop(probe);

    let base = start_server(
        vec![
            destination(
                "down",
                "webhook",
                format!("http://127.0.0.1:{closed_port}/ok"),
            ),
            destination("hang", "webhook", format!("{}/hang", fixture.base)),
        ],
        DeliveryConfig::new(200, 4).unwrap(),
    )
    .await;

    let (status, body) = post_json(
        &client(),
        &base,
        &json!({"title": "t", "body": "b", "destinations": ["down", "hang"]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let results = body["results"].as_array().unwrap();
    assert_eq!(results[0]["status"], "unknown");
    assert_eq!(results[0]["error_code"], "transport");
    assert_eq!(results[1]["status"], "unknown");
    assert_eq!(results[1]["error_code"], "timeout");
    let rendered = body.to_string();
    assert!(!rendered.contains("127.0.0.1"), "{rendered}");
    assert!(!rendered.contains(&closed_port.to_string()), "{rendered}");
}

#[tokio::test]
async fn validation_failures_send_nothing() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "ok-webhook",
            "webhook",
            format!("{}/ok", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let client = client();
    let before = fixture.count();

    let cases: Vec<(String, u16, &str)> = vec![
        ("{not json".to_owned(), 400, "invalid_json"),
        (
            r#"{"title":"t","body":"b","destinations":["ok-webhook"],"url":"http://127.0.0.1/x"}"#.to_owned(),
            400,
            "unknown_field",
        ),
        (
            r#"{"body":"b","destinations":["ok-webhook"]}"#.to_owned(),
            422,
            "validation_failed",
        ),
        (
            r#"{"title":"   ","body":"b","destinations":["ok-webhook"]}"#.to_owned(),
            422,
            "validation_failed",
        ),
        (
            r#"{"title":"t","body":"b","destinations":[]}"#.to_owned(),
            422,
            "validation_failed",
        ),
        (
            r#"{"title":"t","body":"b","destinations":["ok-webhook","ok-webhook"]}"#.to_owned(),
            422,
            "duplicate_destination",
        ),
        (
            r#"{"title":"t","body":"b","destinations":["nope"]}"#.to_owned(),
            422,
            "unknown_destination",
        ),
        (
            r#"{"title":"t","body":"b","destinations":["ok-webhook"],"severity":"urgent"}"#.to_owned(),
            422,
            "validation_failed",
        ),
        (
            r#"{"title":"t","body":"b","destinations":["ok-webhook"],"tags":["1","2","3","4","5","6","7","8","9"]}"#.to_owned(),
            422,
            "validation_failed",
        ),
        (
            r#"{"title":42,"body":"b","destinations":["ok-webhook"]}"#.to_owned(),
            400,
            "invalid_type",
        ),
    ];
    for (raw, expected_status, expected_code) in &cases {
        let (status, body) = post_raw(&client, &base, raw, "application/json").await;
        assert_eq!(status, *expected_status, "{raw} -> {body}");
        assert_eq!(error_code(&body), *expected_code, "{raw} -> {body}");
    }

    // 17 destinations: count bound fires before duplicate/unknown checks.
    let many = json!({
        "title": "t", "body": "b",
        "destinations": (0..17).map(|i| format!("d{i}")).collect::<Vec<_>>()
    });
    let (status, body) = post_json(&client, &base, &many).await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "validation_failed");

    // Oversized body → 413 payload_too_large.
    let big = json!({
        "title": "t",
        "body": "x".repeat(17_000),
        "destinations": ["ok-webhook"]
    });
    let (status, body) = post_json(&client, &base, &big).await;
    assert_eq!(status, 413, "{body}");
    assert_eq!(error_code(&body), "payload_too_large");

    // Wrong content type → 415.
    let (status, body) = post_raw(
        &client,
        &base,
        r#"{"title":"t","body":"b","destinations":["ok-webhook"]}"#,
        "text/plain",
    )
    .await;
    assert_eq!(status, 415, "{body}");
    assert_eq!(error_code(&body), "invalid_content_type");

    assert_eq!(
        fixture.count(),
        before,
        "no rejected request may send anything"
    );
}

#[tokio::test]
async fn concurrency_is_bounded_but_results_keep_request_order() {
    let fixture = start_fixture().await;
    let names: Vec<String> = (0..6).map(|i| format!("slow-{i}")).collect();
    let destinations: Vec<DestinationConfig> = names
        .iter()
        .map(|name| destination(name, "webhook", format!("{}/slow", fixture.base)))
        .collect();
    let base = start_server(destinations, DeliveryConfig::new(5_000, 2).unwrap()).await;

    let started = Instant::now();
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({"title": "t", "body": "b", "destinations": names}),
    )
    .await;
    let elapsed = started.elapsed();
    assert_eq!(status, 200, "{body}");
    // 6 sends x 400 ms serial would take ~2.4 s; concurrency 2 → ~1.2 s.
    assert!(
        elapsed < Duration::from_millis(2_000),
        "elapsed {elapsed:?}"
    );
    assert!(elapsed >= Duration::from_millis(700), "elapsed {elapsed:?}");
    let got: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["destination"].as_str().unwrap())
        .collect();
    assert_eq!(
        got,
        ["slow-0", "slow-1", "slow-2", "slow-3", "slow-4", "slow-5"]
    );
    assert_eq!(fixture.count(), 6);
}

#[tokio::test]
async fn omitted_severity_and_tags_default_in_payloads() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "s",
            "slack",
            format!("{}/created", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({"title": "Heads up", "body": "All good.", "destinations": ["s"]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["http_status"], 201);
    let slack_body: Value = serde_json::from_str(&fixture.find("/created").unwrap().body).unwrap();
    assert_eq!(slack_body["text"], "[INFO] Heads up\nAll good.");
}

#[tokio::test]
async fn mixed_variants_select_per_destination_and_webhook_payload_is_exact() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![
            destination("hook", "webhook", format!("{}/created/hook", fixture.base)),
            destination("sl", "slack", format!("{}/created/slack", fixture.base)),
            destination("tm", "teams", format!("{}/created/teams", fixture.base)),
            destination("dc", "discord", format!("{}/created/discord", fixture.base)),
        ],
        DeliveryConfig::default(),
    )
    .await;

    // Text fallback present, but higher-preference variants win per driver;
    // the custom webhook payload must arrive byte-for-byte as parsed JSON
    // (no envelope keys added, nulls inside the payload preserved).
    let custom = json!({"custom": [1, null, {"deep": true}], "token": "nested-is-data"});
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({
            "title": "Fallback title",
            "body": "Fallback body.",
            "destinations": ["hook", "sl", "tm", "dc"],
            "severity": "error",
            "message": {
                "text": "Native message text",
                "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": "block"}}]
            },
            "card": {
                "title": "Card title",
                "text": "Card text.",
                "facts": [{"name": "Region", "value": "eu"}]
            },
            "markdown": "**Markdown** body",
            "webhook": {"payload": custom}
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let results = body["results"].as_array().unwrap();
    let selected: Vec<&str> = results
        .iter()
        .map(|r| r["selected_format"].as_str().unwrap())
        .collect();
    assert_eq!(selected, ["webhook", "message", "card", "card"]);
    for result in results {
        assert_eq!(result["status"], "accepted", "{result}");
    }

    let hook_body: Value =
        serde_json::from_str(&fixture.find("/created/hook").unwrap().body).unwrap();
    assert_eq!(hook_body, custom, "webhook payload must be sent verbatim");

    // Slack: message format is sent as its native text/blocks object.
    let slack_body: Value =
        serde_json::from_str(&fixture.find("/created/slack").unwrap().body).unwrap();
    assert_eq!(slack_body["text"], "Native message text");
    assert_eq!(slack_body["blocks"][0]["type"], "section");
    assert!(slack_body.get("embeds").is_none());

    // Teams: card format becomes a MessageCard from the card variant.
    let teams_body: Value =
        serde_json::from_str(&fixture.find("/created/teams").unwrap().body).unwrap();
    assert_eq!(teams_body["@type"], "MessageCard");
    assert_eq!(teams_body["sections"][0]["activityTitle"], "Card title");
    assert_eq!(teams_body["sections"][0]["facts"][0]["value"], "eu");

    // Discord: the supplied message carries blocks, which Discord cannot
    // represent, so selection falls through card (present) — embed from
    // the card, and no blocks anywhere.
    let discord_body: Value =
        serde_json::from_str(&fixture.find("/created/discord").unwrap().body).unwrap();
    assert_eq!(discord_body["embeds"][0]["title"], "Card title");
    assert_eq!(discord_body["embeds"][0]["fields"][0]["name"], "Region");
    assert!(!discord_body.to_string().contains("blocks"));
}

#[tokio::test]
async fn variants_only_markdown_and_message_embeds_select_natively() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![
            destination("sl", "slack", format!("{}/created/slack", fixture.base)),
            destination("dc", "discord", format!("{}/created/discord", fixture.base)),
        ],
        DeliveryConfig::default(),
    )
    .await;

    // Variants-only (no title/body): markdown for both chat drivers.
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({
            "destinations": ["sl", "dc"],
            "markdown": "**only markdown**"
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let selected: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["selected_format"].as_str().unwrap())
        .collect();
    assert_eq!(selected, ["markdown", "markdown"]);
    let slack_body: Value =
        serde_json::from_str(&fixture.find("/created/slack").unwrap().body).unwrap();
    assert_eq!(slack_body["text"], "**only markdown**");
    let discord_body: Value =
        serde_json::from_str(&fixture.find("/created/discord").unwrap().body).unwrap();
    assert_eq!(discord_body["content"], "**only markdown**");

    // Message with embeds: native for Discord, not representable for Slack
    // (would lose the embeds), so Slack falls back to markdown, Discord
    // selects message.
    let (status, body) = post_json(
        &client(),
        &base,
        &json!({
            "destinations": ["sl", "dc"],
            "markdown": "fallback md",
            "message": {"text": "with embeds", "embeds": [{"title": "E", "description": "D"}]}
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let selected: Vec<&str> = body["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["selected_format"].as_str().unwrap())
        .collect();
    assert_eq!(selected, ["markdown", "message"]);
}

#[tokio::test]
async fn incompatible_destination_is_rejected_before_any_send() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![
            destination("sl", "slack", format!("{}/ok/slack", fixture.base)),
            destination("hook", "webhook", format!("{}/ok/hook", fixture.base)),
        ],
        DeliveryConfig::default(),
    )
    .await;
    let client = client();
    let before = fixture.count();

    // html-only: no built-in driver claims html.
    let (status, body) = post_json(
        &client,
        &base,
        &json!({"destinations": ["sl"], "html": "<p>hi</p>"}),
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "incompatible_destination");
    assert_eq!(body["error"]["destination"], "sl");
    assert_eq!(body["error"]["field"], "destinations");

    // email+push only, aimed at a generic webhook: still incompatible.
    // (A mixed batch fails whole: even the compatible first destination
    // must not be sent to.)
    let (status, body) = post_json(
        &client,
        &base,
        &json!({
            "destinations": ["hook", "sl"],
            "webhook": {"payload": {"a": 1}},
            "email": {"subject": "s", "text": "body"},
            "html": "<p>hi</p>"
        }),
    )
    .await;
    // hook could take webhook, sl can take none of webhook/email/html:
    // batch rejected, nothing sent anywhere.
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "incompatible_destination");
    assert_eq!(body["error"]["destination"], "sl");
    assert_eq!(fixture.count(), before, "preflight must precede every send");
}

#[tokio::test]
async fn invalid_variant_is_rejected_even_when_unused() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "sl",
            "slack",
            format!("{}/ok/slack", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let client = client();
    let before = fixture.count();

    // Blank markdown alongside a perfectly valid text fallback.
    let (status, body) = post_json(
        &client,
        &base,
        &json!({"title": "t", "body": "b", "destinations": ["sl"], "markdown": "  "}),
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "validation_failed");
    assert_eq!(body["error"]["field"], "markdown");

    // Explicit null html (Slack would never use html anyway).
    let (status, body) = post_raw(
        &client,
        &base,
        r#"{"title":"t","body":"b","destinations":["sl"],"html":null}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["error"]["field"], "html");

    // Unknown field inside a card variant.
    let (status, body) = post_raw(
        &client,
        &base,
        r#"{"title":"t","body":"b","destinations":["sl"],"card":{"title":"T","text":"C","bogus":1}}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(error_code(&body), "unknown_field");

    // Unpaired title without body.
    let (status, body) = post_raw(
        &client,
        &base,
        r#"{"title":"t","destinations":["sl"]}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(body["error"]["field"], "body");

    assert_eq!(
        fixture.count(),
        before,
        "invalid variants must send nothing"
    );
}

#[tokio::test]
async fn slack_card_header_limit_falls_back_or_rejects_without_sending() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "sl",
            "slack",
            format!("{}/created/slack", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let client = client();
    let long_title = "a".repeat(151);

    // Card title over Slack's 150-char header limit: card is skipped,
    // the next preference (markdown) is selected and delivered.
    let (status, body) = post_json(
        &client,
        &base,
        &json!({
            "destinations": ["sl"],
            "card": {"title": long_title, "text": "Card text."},
            "markdown": "markdown fallback"
        }),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["selected_format"], "markdown");
    assert_eq!(body["results"][0]["status"], "accepted");
    let after_fallback = fixture.count();

    // Without a fallback format the same card is incompatible: 422 and
    // zero additional sends.
    let (status, body) = post_json(
        &client,
        &base,
        &json!({
            "destinations": ["sl"],
            "card": {"title": long_title, "text": "Card text."}
        }),
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "incompatible_destination");
    assert_eq!(body["error"]["destination"], "sl");
    assert_eq!(fixture.count(), after_fallback);
}

#[tokio::test]
async fn dropped_connection_is_attempted_exactly_once() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "dropper",
            "webhook",
            format!("{}/drop", fixture.base),
        )],
        DeliveryConfig::new(5_000, 4).unwrap(),
    )
    .await;

    let (status, body) = post_json(
        &client(),
        &base,
        &json!({"title": "t", "body": "b", "destinations": ["dropper"]}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "unknown");
    assert_eq!(body["results"][0]["error_code"], "transport");
    let attempts = fixture
        .captured
        .lock()
        .unwrap()
        .iter()
        .filter(|c| c.path.ends_with("/drop"))
        .count();
    assert_eq!(attempts, 1, "transport must never be retried implicitly");
}

#[tokio::test]
async fn direct_dispatch_without_valid_plan_sends_nothing() {
    let fixture = start_fixture().await;
    let dispatcher = Dispatcher::new(
        vec![
            destination("hook", "webhook", format!("{}/created/hook", fixture.base)),
            destination("sl", "slack", format!("{}/created/slack", fixture.base)),
        ],
        &DeliveryConfig::default(),
    )
    .unwrap();

    let base_notification = |destinations: Vec<String>| Notification {
        title: Some("t".to_owned()),
        body: Some("b".to_owned()),
        severity: Severity::Info,
        tags: vec![],
        destinations,
        markdown: None,
        html: None,
        card: None,
        message: None,
        email: None,
        push: None,
        webhook_payload: None,
    };
    let names = || vec!["hook".to_owned(), "sl".to_owned()];
    let compatible = base_notification(names());
    let plan = dispatcher.preflight(&compatible).unwrap();
    assert_eq!(plan.selected_format("hook"), Some(NotificationFormat::Text));

    // Mixed incompatible notification: hook could take the webhook
    // payload, sl can take neither html nor webhook. Preflight rejects
    // it — there is no plan with which to dispatch it.
    let mut incompatible = base_notification(names());
    incompatible.title = None;
    incompatible.body = None;
    incompatible.html = Some("<p>hi</p>".to_owned());
    incompatible.webhook_payload = Some(json!({"a": 1}));
    let err = dispatcher.preflight(&incompatible).unwrap_err();
    assert_eq!(err.destination, "sl");
    assert_eq!(fixture.count(), 0);

    // Even misusing the compatible notification's plan for the
    // incompatible one sends nothing anywhere.
    let results = dispatcher.send_batch(&incompatible, &plan).await;
    assert_eq!(results.len(), 2);
    for result in &results {
        assert_eq!(result.status.as_str(), "unknown");
        assert_eq!(result.selected_format, "none");
        assert_eq!(result.error_code, Some("incompatible"));
    }
    assert_eq!(
        fixture.count(),
        0,
        "mixed incompatible batch must send zero"
    );
}

#[tokio::test]
async fn wrong_method_is_not_a_success_and_sends_nothing() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "ok-webhook",
            "webhook",
            format!("{}/ok", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let response = client()
        .get(format!("{base}/v1/notifications"))
        .send()
        .await
        .unwrap();
    assert!(
        matches!(response.status().as_u16(), 404 | 405),
        "{}",
        response.status()
    );
    assert_eq!(fixture.count(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one sequential scenario against a shared fixture count
async fn bearer_auth_gates_every_post_before_the_body_with_a_uniform_401() {
    let fixture = start_fixture().await;
    let base = start_server_with_auth(
        vec![destination(
            "ok-webhook",
            "webhook",
            format!("{}/ok/authgate", fixture.base),
        )],
        DeliveryConfig::default(),
        bearer_auth(),
    )
    .await;
    let client = client();
    let uniform = json!({"error": {"code": "unauthorized", "message": "unauthorized"}});
    let valid_body = json!({"title": "t", "body": "b", "destinations": ["ok-webhook"]});
    let good = format!("Bearer {TEST_TOKEN}");

    // /up stays public with auth enabled, credential or not.
    let response = client.get(format!("{base}/up")).send().await.unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let response = client
        .get(format!("{base}/up"))
        .header("authorization", "Bearer wrong-synthetic-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);

    // The right token works.
    let (status, body, www) =
        post_json_with_authorization(&client, &base, &valid_body, Some(&good)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted");
    assert_eq!(www, None);
    assert_eq!(fixture.count(), 1);

    // Absent, wrong, and malformed credentials are one uniform 401 with a
    // Bearer challenge and zero sends, whatever the token presented was.
    let rejected: Vec<Option<String>> = vec![
        None,
        Some("Bearer wrong-synthetic-token".to_owned()),
        Some(format!("Bearer {TEST_TOKEN}x")),
        Some("Basic synthetic-bearer-token-for-tests".to_owned()),
        Some("Bearer".to_owned()),
        Some(format!("Bearer  {TEST_TOKEN}")),
        Some(format!("Bearer {TEST_TOKEN} extra")),
        Some(TEST_TOKEN.to_owned()),
        Some(format!("bearer-scheme-missing {TEST_TOKEN}")),
    ];
    for presented in &rejected {
        let (status, body, www) =
            post_json_with_authorization(&client, &base, &valid_body, presented.as_deref()).await;
        assert_eq!(status, 401, "{presented:?} -> {body}");
        assert_eq!(body, uniform, "{presented:?}");
        assert_eq!(www.as_deref(), Some("Bearer"), "{presented:?}");
        let rendered = body.to_string();
        assert!(!rendered.contains(TEST_TOKEN), "{rendered}");
        assert!(!rendered.contains("wrong-synthetic-token"), "{rendered}");
        assert_eq!(fixture.count(), 1, "{presented:?} must send nothing");
    }

    // Duplicated Authorization headers are rejected even when a presented
    // token is the right one — over raw TCP, so the duplication is real.
    for values in [
        vec![good.as_str(), good.as_str()],
        vec![good.as_str(), "Bearer wrong-synthetic-token"],
        vec![""],
    ] {
        let (status, headers, body) =
            raw_post_with_authorizations(&base, &values, &valid_body.to_string()).await;
        assert_eq!(status, 401, "{values:?} -> {body}");
        assert_eq!(body, uniform, "{values:?}");
        assert!(
            headers
                .iter()
                .any(|(name, value)| name == "www-authenticate" && value == "Bearer"),
            "{headers:?}"
        );
        assert_eq!(fixture.count(), 1, "{values:?} must send nothing");
    }

    // The gate runs before the content-type check ...
    let raw_valid = valid_body.to_string();
    let (status, body, _) =
        post_raw_with_authorization(&client, &base, &raw_valid, "text/plain", None).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, uniform);
    let (status, body, _) =
        post_raw_with_authorization(&client, &base, &raw_valid, "text/plain", Some(&good)).await;
    assert_eq!(status, 415, "{body}");
    assert_eq!(error_code(&body), "invalid_content_type");

    // ... before the 16 KiB notification bound ...
    let oversized_notification = format!(
        r#"{{"title":"t","body":"{}","destinations":["ok-webhook"]}}"#,
        "x".repeat(17_000)
    );
    for presented in [
        None,
        Some("Bearer wrong-synthetic-token"),
        Some(good.as_str()),
    ] {
        let (status, body, _) = post_raw_with_authorization(
            &client,
            &base,
            &oversized_notification,
            "application/json",
            presented,
        )
        .await;
        if presented == Some(good.as_str()) {
            assert_eq!(status, 413, "{body}");
            assert_eq!(error_code(&body), "payload_too_large");
        } else {
            assert_eq!(status, 401, "{presented:?} -> {body}");
            assert_eq!(body, uniform);
        }
        assert_eq!(fixture.count(), 1, "oversized rejections send nothing");
    }

    // ... and before the 1 MiB transport cap: a body far past both caps is
    // a 401 without credentials and a structured 413 with them.
    let huge = format!(
        r#"{{"title":"t","body":"{}","destinations":["ok-webhook"]}}"#,
        "x".repeat(1_100_000)
    );
    let (status, body, www) =
        post_raw_with_authorization(&client, &base, &huge, "application/json", None).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, uniform);
    assert_eq!(www.as_deref(), Some("Bearer"));
    let (status, body, _) =
        post_raw_with_authorization(&client, &base, &huge, "application/json", Some(&good)).await;
    assert_eq!(status, 413, "{body}");
    assert_eq!(error_code(&body), "payload_too_large");

    assert_eq!(fixture.count(), 1, "only the authenticated request sent");
}

#[tokio::test]
async fn absent_auth_preserves_local_trust() {
    let fixture = start_fixture().await;
    let base = start_server(
        vec![destination(
            "ok-webhook",
            "webhook",
            format!("{}/ok/localtrust", fixture.base),
        )],
        DeliveryConfig::default(),
    )
    .await;
    let client = client();
    let valid_body = json!({"title": "t", "body": "b", "destinations": ["ok-webhook"]});

    // No header at all, a wrong header, and even duplicated headers all
    // pass when [auth] is absent: the local-trust model is unchanged.
    let (status, body, _) = post_json_with_authorization(&client, &base, &valid_body, None).await;
    assert_eq!(status, 200, "{body}");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &valid_body,
        Some("Bearer wrong-synthetic-token"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let good = format!("Bearer {TEST_TOKEN}");
    let (status, _headers, body) = raw_post_with_authorizations(
        &base,
        &[good.as_str(), good.as_str()],
        &valid_body.to_string(),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(fixture.count(), 3);
}

#[tokio::test]
async fn bearer_token_rotation_takes_effect_only_after_restart() {
    let fixture = start_fixture().await;
    let dir = temp_dir("auth-rotation");
    let config_text = format!(
        r#"
[auth]
mode = "bearer"
token_file = "auth-token.txt"

[[destinations]]
name = "ok-webhook"
kind = "webhook"
url = "{}/ok/rotation"
"#,
        fixture.base
    );
    write_file(&dir, "conf/auth-token.txt", "token-a-synthetic\n");
    let config_path = write_file(&dir, "conf/vaelsend.toml", &config_text);
    let valid_body = json!({"title": "t", "body": "b", "destinations": ["ok-webhook"]});
    let client = client();

    // First startup loads token A.
    let first_base = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let (status, body, _) = post_json_with_authorization(
        &client,
        &first_base,
        &valid_body,
        Some("Bearer token-a-synthetic"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(fixture.count(), 1);

    // Rotating the file does not affect the running process ...
    write_file(&dir, "conf/auth-token.txt", "token-b-synthetic\n");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &first_base,
        &valid_body,
        Some("Bearer token-a-synthetic"),
    )
    .await;
    assert_eq!(status, 200, "{body} (the running server keeps token A)");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &first_base,
        &valid_body,
        Some("Bearer token-b-synthetic"),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(fixture.count(), 2);

    // ... until a restart reloads the config, after which only B works.
    let second_base = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    assert_ne!(first_base, second_base);
    let (status, body, _) = post_json_with_authorization(
        &client,
        &second_base,
        &valid_body,
        Some("Bearer token-b-synthetic"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &second_base,
        &valid_body,
        Some("Bearer token-a-synthetic"),
    )
    .await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(fixture.count(), 3);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one sequential load -> use -> rotate -> reload scenario
async fn file_backed_destination_url_and_headers_are_used_and_redacted() {
    let fixture = start_fixture().await;
    let dir = temp_dir("destination-files");
    write_file(
        &dir,
        "conf/hook-url.txt",
        &format!("{}/ok/filedest\n", fixture.base),
    );
    write_file(
        &dir,
        "conf/auth-header.txt",
        "Bearer synthetic-file-header-secret\n",
    );
    write_file(&dir, "conf/key-header.txt", "synthetic-key-secret\r\n");
    let config_text = r#"
[[destinations]]
name = "filedest"
kind = "webhook"
url_file = "hook-url.txt"
[destinations.headers]
X-Inline = "inline-value"

[destinations.header_files]
Authorization = "auth-header.txt"
X-File-Key = "key-header.txt"
"#;
    let config_path = write_file(&dir, "conf/vaelsend.toml", config_text);
    let base = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let client = client();
    let valid_body = json!({"title": "t", "body": "b", "destinations": ["filedest"]});

    let (status, body, _) = post_json_with_authorization(&client, &base, &valid_body, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted", "{body}");
    let captured = fixture
        .find("/ok/filedest")
        .expect("fixture received the delivery");
    for (name, expected) in [
        ("authorization", "Bearer synthetic-file-header-secret"),
        ("x-file-key", "synthetic-key-secret"),
        ("x-inline", "inline-value"),
    ] {
        assert!(
            captured
                .headers
                .iter()
                .any(|(n, v)| n == name && v == expected),
            "missing {name}: {captured:?}"
        );
    }
    // Nothing secret — values, the destination URL, or the temp paths —
    // appears in the HTTP response.
    let rendered = body.to_string();
    for secret in [
        "synthetic-file-header-secret",
        "synthetic-key-secret",
        "hook-url.txt",
        "auth-header.txt",
        &fixture.base,
        &dir.display().to_string(),
    ] {
        assert!(
            !rendered.contains(secret),
            "response leaked {secret:?}: {rendered}"
        );
    }

    // Startup-only resolution: rotating the destination files leaves the
    // running server delivering to the old URL with the old header.
    write_file(
        &dir,
        "conf/hook-url.txt",
        &format!("{}/ok/rotated\n", fixture.base),
    );
    write_file(
        &dir,
        "conf/auth-header.txt",
        "Bearer rotated-header-secret\n",
    );
    let (status, body, _) = post_json_with_authorization(&client, &base, &valid_body, None).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        fixture.find("/ok/rotated").is_none(),
        "running server must not rotate"
    );
    let filedest_sends: Vec<Captured> = {
        let captured_all = fixture.captured.lock().unwrap();
        captured_all
            .iter()
            .filter(|c| c.path.ends_with("/ok/filedest"))
            .cloned()
            .collect()
    };
    assert_eq!(filedest_sends.len(), 2);
    assert!(
        filedest_sends[1]
            .headers
            .iter()
            .any(|(n, v)| n == "authorization" && v == "Bearer synthetic-file-header-secret"),
        "running server keeps the startup header: {:?}",
        filedest_sends[1].headers
    );

    // A restart (fresh load) picks up the rotated files.
    let restarted = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let (status, body, _) =
        post_json_with_authorization(&client, &restarted, &valid_body, None).await;
    assert_eq!(status, 200, "{body}");
    let rotated = fixture
        .find("/ok/rotated")
        .expect("rotated delivery received");
    assert!(
        rotated
            .headers
            .iter()
            .any(|(n, v)| n == "authorization" && v == "Bearer rotated-header-secret"),
        "{rotated:?}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // one sequential multi-app scenario with a shared fixture
async fn applications_mode_enforces_scopes_allowlists_expiry_revocation_and_audits() {
    let fixture = start_fixture().await;
    let dir = temp_dir("applications-integration");
    let tokens: [(&str, &str, &str); 8] = [
        ("ci-current.txt", "token-ci-current-synthetic", ""),
        (
            "ci-next.txt",
            "token-ci-next-synthetic",
            "expires_at = \"2030-01-01T00:00:00Z\"\n",
        ),
        ("viewer.txt", "token-viewer-synthetic", ""),
        ("operator.txt", "token-operator-synthetic", ""),
        ("admin.txt", "token-admin-synthetic", ""),
        ("restricted.txt", "token-restricted-synthetic", ""),
        (
            "expired.txt",
            "token-expired-synthetic",
            "expires_at = \"2000-01-01T00:00:00Z\"\n",
        ),
        ("revoked.txt", "token-revoked-synthetic", "revoked = true\n"),
    ];
    for (file, value, _) in &tokens {
        write_file(&dir, &format!("conf/{file}"), &format!("{value}\n"));
    }
    let credential = |index: usize| {
        let (file, _, extra) = &tokens[index];
        format!("token_file = \"{file}\"\n{extra}")
    };
    let config_text = format!(
        r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "ci"
role = "sender"
destinations = ["hook-a"]

[[auth.applications.credentials]]
{}

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "dashboard"
role = "viewer"
destinations = []

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "ops"
role = "operator"
destinations = ["hook-a"]

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "boss"
role = "admin"
destinations = ["hook-b"]

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "restricted-boss"
role = "admin"
scopes = ["history"]
destinations = []

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "old"
role = "sender"
destinations = ["hook-a"]

[[auth.applications.credentials]]
{}

[[auth.applications]]
id = "dead"
role = "sender"
destinations = ["hook-a"]

[[auth.applications.credentials]]
{}

[[destinations]]
name = "hook-a"
kind = "webhook"
url = "{}/ok/app-a"

[[destinations]]
name = "hook-b"
kind = "webhook"
url = "{}/ok/app-b"
"#,
        credential(0),
        credential(1),
        credential(2),
        credential(3),
        credential(4),
        credential(5),
        credential(6),
        credential(7),
        fixture.base,
        fixture.base,
    );
    let config_path = write_file(&dir, "conf/vaelsend.toml", &config_text);
    let config = load_config(&config_path, None).unwrap();
    let sink = Arc::new(CaptureSink::default());
    let base = start_loaded_server_with_audit(config, sink.clone()).await;
    let client = client();
    let uniform_401 = json!({"error": {"code": "unauthorized", "message": "unauthorized"}});
    let uniform_403 = json!({"error": {"code": "forbidden", "message": "forbidden"}});
    let body_for =
        |destination: &str| json!({"title": "t", "body": "b", "destinations": [destination]});
    let bearer = |token: &str| format!("Bearer {token}");
    let mut sends = 0_usize;

    // Overlapping ci credentials both work, only inside ci's allowlist.
    for token in [tokens[0].1, tokens[1].1] {
        let (status, body, www) =
            post_json_with_authorization(&client, &base, &body_for("hook-a"), Some(&bearer(token)))
                .await;
        assert_eq!(status, 200, "{token} -> {body}");
        assert_eq!(www, None);
        sends += 1;
    }
    let (status, body, www) = post_json_with_authorization(
        &client,
        &base,
        &body_for("hook-b"),
        Some(&bearer(tokens[0].1)),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body, uniform_403);
    assert_eq!(www, None, "403 carries no Bearer challenge");
    assert_eq!(fixture.count(), sends);

    // The viewer cannot send — 403 before the body is even read (the
    // oversized body would otherwise be a 413).
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &body_for("hook-a"),
        Some(&bearer(tokens[2].1)),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body, uniform_403);
    let huge = format!(
        r#"{{"title":"t","body":"{}","destinations":["hook-a"]}}"#,
        "x".repeat(17_000)
    );
    let (status, body, _) = post_raw_with_authorization(
        &client,
        &base,
        &huge,
        "application/json",
        Some(&bearer(tokens[2].1)),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(fixture.count(), sends);

    // Operator (send+history by role) sends inside its allowlist only.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &body_for("hook-a"),
        Some(&bearer(tokens[3].1)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    sends += 1;
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &body_for("hook-b"),
        Some(&bearer(tokens[3].1)),
    )
    .await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(fixture.count(), sends);

    // A full admin sends to its own allowlisted destination, but the
    // admin role does not bypass the allowlist; a scope-restricted
    // admin-role identity cannot send at all.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &body_for("hook-b"),
        Some(&bearer(tokens[4].1)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    sends += 1;
    for token in [tokens[4].1, tokens[5].1] {
        let (status, body, _) =
            post_json_with_authorization(&client, &base, &body_for("hook-a"), Some(&bearer(token)))
                .await;
        assert_eq!(status, 403, "{token} -> {body}");
        assert_eq!(body, uniform_403);
        assert_eq!(fixture.count(), sends);
    }

    // Expired, revoked, unknown, and absent credentials are the one
    // uniform 401 with a Bearer challenge.
    for presented in [
        Some(bearer(tokens[6].1)),
        Some(bearer(tokens[7].1)),
        Some("Bearer token-wrong-synthetic".to_owned()),
        None,
    ] {
        let (status, body, www) =
            post_json_with_authorization(&client, &base, &body_for("hook-a"), presented.as_deref())
                .await;
        assert_eq!(status, 401, "{presented:?} -> {body}");
        assert_eq!(body, uniform_401);
        assert_eq!(www.as_deref(), Some("Bearer"));
        assert_eq!(fixture.count(), sends);
    }
    assert_eq!(sends, 4);

    // Audit: lifecycle, authentication, and authorization events are
    // recorded with safe fields only.
    let events = sink.events.lock().unwrap().clone();
    assert!(events.iter().any(|event| matches!(
        event,
        AuditEvent::CredentialLoaded { application_id, credential_index: 1, expires_at_unix: Some(_) }
        if application_id == "ci"
    )));
    assert!(events
        .iter()
        .any(|event| matches!(event, AuditEvent::CredentialExpired { application_id, .. } if application_id == "old")));
    assert!(events
        .iter()
        .any(|event| matches!(event, AuditEvent::CredentialRevoked { application_id, .. } if application_id == "dead")));
    assert!(events.iter().any(|event| matches!(
        event,
        AuditEvent::AuthenticationSucceeded { application_id, role: Role::Sender, scopes }
        if application_id == "ci" && scopes == &[Scope::Send]
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        AuditEvent::AuthorizationDenied { application_id, required_scope: Scope::Send, .. }
        if application_id == "dashboard"
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        AuditEvent::DestinationNotAllowed { application_id, destination }
        if application_id == "ci" && destination == "hook-b"
    )));
    for reason in [
        AuthenticationFailure::ExpiredCredential,
        AuthenticationFailure::RevokedCredential,
        AuthenticationFailure::UnknownCredential,
        AuthenticationFailure::Missing,
    ] {
        assert!(
            events
                .iter()
                .any(|event| matches!(event, AuditEvent::AuthenticationFailed { reason: r } if *r == reason)),
            "missing audit failure {reason:?}"
        );
    }
    let rendered = format!("{events:?}");
    for (_, token, _) in &tokens {
        assert!(
            !rendered.contains(token),
            "audit leaked a token: {rendered}"
        );
    }
    assert!(!rendered.contains("token-wrong-synthetic"), "{rendered}");
    assert!(
        !rendered.contains(&dir.display().to_string()),
        "audit leaked a path: {rendered}"
    );

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // sequential rotate/revoke/restart scenario
async fn applications_rotation_and_revocation_take_effect_on_restart() {
    let fixture = start_fixture().await;
    let dir = temp_dir("applications-rotation");
    write_file(&dir, "conf/ci-token.txt", "token-ci-v1-synthetic\n");
    write_file(&dir, "conf/other-token.txt", "token-other-synthetic\n");
    let config_for = |revoked: bool| {
        format!(
            r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "ci"
role = "sender"
destinations = ["hook"]

[[auth.applications.credentials]]
token_file = "ci-token.txt"
{}

[[auth.applications]]
id = "other"
role = "sender"
destinations = ["hook"]

[[auth.applications.credentials]]
token_file = "other-token.txt"

[[destinations]]
name = "hook"
kind = "webhook"
url = "{}/ok/rotation2"
"#,
            if revoked { "revoked = true" } else { "" },
            fixture.base
        )
    };
    let config_path = write_file(&dir, "conf/vaelsend.toml", &config_for(false));
    let client = client();
    let body = json!({"title": "t", "body": "b", "destinations": ["hook"]});
    let post = |base: &str, token: &str| {
        let client = &client;
        let body = &body;
        let base = base.to_owned();
        let authorization = format!("Bearer {token}");
        async move { post_json_with_authorization(client, &base, body, Some(&authorization)).await }
    };

    // Startup 1: ci-v1 and other work.
    let first = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    assert_eq!(post(&first, "token-ci-v1-synthetic").await.0, 200);
    assert_eq!(post(&first, "token-other-synthetic").await.0, 200);

    // Rotating the file alone changes nothing for the running server.
    write_file(&dir, "conf/ci-token.txt", "token-ci-v2-synthetic\n");
    assert_eq!(post(&first, "token-ci-v1-synthetic").await.0, 200);
    assert_eq!(post(&first, "token-ci-v2-synthetic").await.0, 401);

    // Restart 2 (reload): only ci-v2 works; the other app is unaffected.
    let second = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    assert_eq!(post(&second, "token-ci-v2-synthetic").await.0, 200);
    assert_eq!(post(&second, "token-ci-v1-synthetic").await.0, 401);
    assert_eq!(post(&second, "token-other-synthetic").await.0, 200);

    // Revoking ci's credential (restart 3) disables ci only.
    write_file(&dir, "conf/vaelsend.toml", &config_for(true));
    let third = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    assert_eq!(post(&third, "token-ci-v2-synthetic").await.0, 401);
    assert_eq!(post(&third, "token-other-synthetic").await.0, 200);

    assert_eq!(fixture.count(), 6, "only the six 200 responses sent");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn vaelkeep_mounted_credential_authenticates_an_application() {
    let fixture = start_fixture().await;
    let dir = temp_dir("vaelkeep-integration");
    write_file(
        &dir,
        "conf/vaelkeep/ci-token",
        "token-mounted-one-synthetic\n",
    );
    let config_text = format!(
        r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "ci"
role = "sender"
destinations = ["hook"]

[[auth.applications.credentials]]
token_file = "vaelkeep:ci-token"

[[destinations]]
name = "hook"
kind = "webhook"
url = "{}/ok/mounted"
"#,
        fixture.base
    );
    let config_path = write_file(&dir, "conf/vaelsend.toml", &config_text);
    let client = client();
    let body = json!({"title": "t", "body": "b", "destinations": ["hook"]});

    let first = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let (status, body_value, _) = post_json_with_authorization(
        &client,
        &first,
        &body,
        Some("Bearer token-mounted-one-synthetic"),
    )
    .await;
    assert_eq!(status, 200, "{body_value}");
    let (status, _, _) =
        post_json_with_authorization(&client, &first, &body, Some("Bearer token-wrong-synthetic"))
            .await;
    assert_eq!(status, 401);

    // The mounted file is a startup snapshot like any other reference:
    // rotation applies only after a restart reloads it.
    write_file(
        &dir,
        "conf/vaelkeep/ci-token",
        "token-mounted-two-synthetic\n",
    );
    let (status, _, _) = post_json_with_authorization(
        &client,
        &first,
        &body,
        Some("Bearer token-mounted-one-synthetic"),
    )
    .await;
    assert_eq!(status, 200);
    let second = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let (status, _, _) = post_json_with_authorization(
        &client,
        &second,
        &body,
        Some("Bearer token-mounted-two-synthetic"),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = post_json_with_authorization(
        &client,
        &second,
        &body,
        Some("Bearer token-mounted-one-synthetic"),
    )
    .await;
    assert_eq!(status, 401);

    assert_eq!(fixture.count(), 3);
    std::fs::remove_dir_all(&dir).unwrap();
}
