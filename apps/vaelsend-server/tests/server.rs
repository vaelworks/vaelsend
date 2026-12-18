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
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use vaelsend_core::{
    DeliveryConfig, DestinationConfig, Dispatcher, DriverKind, Notification, NotificationFormat,
    Severity,
};
use vaelsend_ledger::{
    AdmissionRequest, AsyncAdmission, AttemptOutcome, Ledger, LedgerConfig, PayloadKey,
    PlannedDelivery, RateBudget, RateBudgets, RetryPolicy, UnknownErrorCode,
};
use vaelsend_server::{
    AdminAuditQuery, AdminDestinationQuery, AdminProviderQuery, AdminRole, AdminStore,
    AdminStoreError, AdminStoreHandle, AdminWindow, AuditEvent, AuditRecord, AuditSink, AuthConfig,
    AuthenticationFailure, DestinationRecord, DestinationUpdate, HistoryRecord, HistoryStatus,
    LedgerAdminStore, Maintenance, MaintenanceConfig, MaintenanceError, MaintenanceSkip,
    ProviderRecord, ProviderUpdate, QueueRecord, QueueStatus, RetentionRecord, RetentionUpdate,
    Role, Scope, ServerConfig, TemplateFormat, TemplateRecord, TemplateUpdate, TimelineRecord,
    TracingAuditSink, build_router_with_audit_and_admin_store, load_config,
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
                } else if segment("limited") {
                    (
                        429,
                        "Too Many Requests",
                        r#"{"error":"fixture limited"}"#,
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

/// Deterministic ledger clock for durable-adapter tests.
#[derive(Clone)]
struct LedgerTestClock {
    now: Arc<AtomicI64>,
    random: Arc<AtomicU64>,
}

impl LedgerTestClock {
    fn new(start_ms: i64) -> Self {
        Self {
            now: Arc::new(AtomicI64::new(start_ms)),
            random: Arc::new(AtomicU64::new(0x1234_5678_9abc_def0)),
        }
    }

    fn set(&self, ms: i64) {
        self.now.store(ms, Ordering::SeqCst);
    }

    fn config(&self) -> LedgerConfig {
        let now = Arc::clone(&self.now);
        let random = Arc::clone(&self.random);
        LedgerConfig {
            budgets: RateBudgets {
                global: RateBudget::disabled(),
                per_app: RateBudget::disabled(),
                per_destination: RateBudget::disabled(),
            },
            circuit_policy: vaelsend_ledger::CircuitPolicy::new(0, 30_000),
            now_fn: Arc::new(move || now.load(Ordering::SeqCst)),
            random_fn: Arc::new(move || {
                random
                    .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst)
                    .wrapping_mul(0xa076_1d64_78bd_642f)
            }),
            ..LedgerConfig::default()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn seed_sync_delivery(
    ledger: &Ledger,
    clock: &LedgerTestClock,
    at_ms: i64,
    key: &str,
    canonical: &[u8],
    destination: &str,
    kind: &str,
    format: &str,
    outcome: AttemptOutcome,
) -> (String, String) {
    clock.set(at_ms);
    let request = AdmissionRequest::new(
        "fixture-app",
        Some(key.to_owned()),
        canonical,
        None,
        vec![PlannedDelivery::new(destination, kind, format).unwrap()],
    )
    .unwrap();
    let admission = ledger.admit_sync(request).await.unwrap();
    let delivery_id = admission.deliveries[0].id.clone();
    let lease = ledger
        .begin_attempt(&delivery_id, "worker-1", None)
        .await
        .unwrap();
    ledger
        .record_attempt_result(&lease.attempt_id, &lease.lease_id, outcome)
        .await
        .unwrap();
    (admission.notification_id, delivery_id)
}

#[allow(clippy::too_many_arguments)]
async fn seed_async_dead_letter(
    ledger: &Ledger,
    clock: &LedgerTestClock,
    at_ms: i64,
    key: &str,
    canonical: &[u8],
    destination: &str,
    kind: &str,
    format: &str,
) -> (String, String) {
    clock.set(at_ms);
    let mut request = AdmissionRequest::new(
        "fixture-app",
        Some(key.to_owned()),
        canonical,
        None,
        vec![PlannedDelivery::new(destination, kind, format).unwrap()],
    )
    .unwrap();
    request.retry_policy = Some(RetryPolicy::new(1, 1_000, 8_000));
    let admission = ledger
        .admit_async(
            AsyncAdmission::new(request, b"async-body".to_vec(), "k1").unwrap(),
            &PayloadKey::from_bytes([4u8; 32]),
        )
        .await
        .unwrap();
    let delivery_id = admission.deliveries[0].id.clone();
    let lease = ledger
        .begin_attempt(&delivery_id, "worker-1", None)
        .await
        .unwrap();
    let recorded = ledger
        .record_attempt_result(
            &lease.attempt_id,
            &lease.lease_id,
            AttemptOutcome::Rejected {
                http_status: 429,
                retry_after_ms: None,
                suppress_failover: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        recorded.delivery.status,
        vaelsend_ledger::DeliveryStatus::DeadLetter
    );
    (admission.notification_id, delivery_id)
}

fn at_secs(secs: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(secs)
}

fn windowed<T: Clone>(items: Vec<T>, window: &AdminWindow) -> Vec<T> {
    items
        .into_iter()
        .skip(window.offset)
        .take(window.limit)
        .collect()
}

/// Synthetic in-memory `AdminStore` for tests only (the production code
/// ships no implementation; see `admin_store` docs). Seeds are entirely
/// synthetic names/references/timestamps.
struct SyntheticAdminStore {
    history: Mutex<Vec<HistoryRecord>>,
    queue: Mutex<Vec<QueueRecord>>,
    providers: Mutex<Vec<ProviderRecord>>,
    destinations: Mutex<Vec<DestinationRecord>>,
    templates: Mutex<Vec<TemplateRecord>>,
    retention: Mutex<RetentionRecord>,
    audit: Mutex<Vec<AuditRecord>>,
}

impl SyntheticAdminStore {
    #[allow(clippy::too_many_lines)] // one synthetic seed dataset
    fn seeded() -> Arc<Self> {
        let timeline = |base: u64, outcome: &str, detail: &str| {
            vec![
                TimelineRecord {
                    at: at_secs(base),
                    event: "queued".to_owned(),
                    detail: Some("Validated and accepted for delivery".to_owned()),
                },
                TimelineRecord {
                    at: at_secs(base + 1),
                    event: "sent".to_owned(),
                    detail: Some("Handed to the destination driver".to_owned()),
                },
                TimelineRecord {
                    at: at_secs(base + 2),
                    event: outcome.to_owned(),
                    detail: Some(detail.to_owned()),
                },
            ]
        };
        Arc::new(Self {
            history: Mutex::new(vec![
                HistoryRecord {
                    id: "hist-a1".to_owned(),
                    created_at: at_secs(1_700_000_200),
                    destination: "hook-a".to_owned(),
                    destination_kind: DriverKind::Webhook,
                    title: "Deploy A".to_owned(),
                    severity: Severity::Warning,
                    status: HistoryStatus::Rejected,
                    selected_format: "text".to_owned(),
                    http_status: Some(500),
                    error_code: Some("downstream_5xx".to_owned()),
                    tags: vec!["ci".to_owned()],
                    attempts: 1,
                    timeline: timeline(1_700_000_200, "rejected", "Destination answered non-2xx"),
                },
                HistoryRecord {
                    id: "hist-a2".to_owned(),
                    created_at: at_secs(1_700_000_300),
                    destination: "hook-a".to_owned(),
                    destination_kind: DriverKind::Webhook,
                    title: "Deploy A2".to_owned(),
                    severity: Severity::Info,
                    status: HistoryStatus::Accepted,
                    selected_format: "text".to_owned(),
                    http_status: Some(200),
                    error_code: None,
                    tags: vec!["ci".to_owned(), "prod".to_owned()],
                    attempts: 1,
                    timeline: timeline(1_700_000_300, "accepted", "Destination answered 2xx"),
                },
                HistoryRecord {
                    id: "hist-b".to_owned(),
                    created_at: at_secs(1_700_000_250),
                    destination: "hook-b".to_owned(),
                    destination_kind: DriverKind::Slack,
                    title: "Deploy B".to_owned(),
                    severity: Severity::Error,
                    status: HistoryStatus::Unknown,
                    selected_format: "card".to_owned(),
                    http_status: None,
                    error_code: Some("timeout".to_owned()),
                    tags: vec![],
                    attempts: 1,
                    timeline: timeline(1_700_000_250, "timeout", "Timed out"),
                },
                HistoryRecord {
                    id: "hist-c".to_owned(),
                    created_at: at_secs(1_700_000_100),
                    destination: "hook-c".to_owned(),
                    destination_kind: DriverKind::Teams,
                    title: "Deploy C".to_owned(),
                    severity: Severity::Info,
                    status: HistoryStatus::Queued,
                    selected_format: "card".to_owned(),
                    http_status: None,
                    error_code: None,
                    tags: vec![],
                    attempts: 0,
                    timeline: vec![TimelineRecord {
                        at: at_secs(1_700_000_100),
                        event: "queued".to_owned(),
                        detail: None,
                    }],
                },
            ]),
            queue: Mutex::new(vec![
                QueueRecord {
                    id: "queue-a".to_owned(),
                    destination: "hook-a".to_owned(),
                    destination_kind: DriverKind::Webhook,
                    title: "Queued A".to_owned(),
                    severity: Severity::Info,
                    enqueued_at: at_secs(1_700_000_200),
                    attempts: 0,
                    next_retry_at: None,
                    status: QueueStatus::Queued,
                    error_code: None,
                },
                QueueRecord {
                    id: "queue-b".to_owned(),
                    destination: "hook-b".to_owned(),
                    destination_kind: DriverKind::Slack,
                    title: "Retrying B".to_owned(),
                    severity: Severity::Warning,
                    enqueued_at: at_secs(1_700_000_210),
                    attempts: 2,
                    next_retry_at: Some(at_secs(1_700_000_400)),
                    status: QueueStatus::Retrying,
                    error_code: Some("timeout".to_owned()),
                },
                QueueRecord {
                    id: "queue-c".to_owned(),
                    destination: "hook-c".to_owned(),
                    destination_kind: DriverKind::Teams,
                    title: "Held C".to_owned(),
                    severity: Severity::Critical,
                    enqueued_at: at_secs(1_700_000_220),
                    attempts: 3,
                    next_retry_at: None,
                    status: QueueStatus::Held,
                    error_code: Some("downstream_5xx".to_owned()),
                },
            ]),
            providers: Mutex::new(vec![
                ProviderRecord {
                    id: "prov-a".to_owned(),
                    name: "Provider A".to_owned(),
                    kind: DriverKind::Webhook,
                    credential_ref: "vault:providers/a".to_owned(),
                    enabled: true,
                    updated_at: Some(at_secs(1_700_000_050)),
                },
                ProviderRecord {
                    id: "prov-b".to_owned(),
                    name: "Provider B".to_owned(),
                    kind: DriverKind::Slack,
                    credential_ref: "vault:providers/b".to_owned(),
                    enabled: true,
                    updated_at: Some(at_secs(1_700_000_060)),
                },
                ProviderRecord {
                    id: "prov-c".to_owned(),
                    name: "Provider C".to_owned(),
                    kind: DriverKind::Discord,
                    credential_ref: "vault:providers/c".to_owned(),
                    enabled: false,
                    updated_at: None,
                },
            ]),
            destinations: Mutex::new(vec![
                DestinationRecord {
                    id: "dest-hook-a".to_owned(),
                    name: "hook-a".to_owned(),
                    kind: DriverKind::Webhook,
                    provider_id: "prov-a".to_owned(),
                    routing_ref: "vault:destinations/hook-a".to_owned(),
                    enabled: true,
                    updated_at: Some(at_secs(1_700_000_050)),
                },
                DestinationRecord {
                    id: "dest-hook-b".to_owned(),
                    name: "hook-b".to_owned(),
                    kind: DriverKind::Slack,
                    provider_id: "prov-b".to_owned(),
                    routing_ref: "vault:destinations/hook-b".to_owned(),
                    enabled: true,
                    updated_at: Some(at_secs(1_700_000_060)),
                },
                DestinationRecord {
                    id: "dest-hook-c".to_owned(),
                    name: "hook-c".to_owned(),
                    kind: DriverKind::Teams,
                    provider_id: "prov-c".to_owned(),
                    routing_ref: "vault:destinations/hook-c".to_owned(),
                    enabled: false,
                    updated_at: None,
                },
            ]),
            templates: Mutex::new(vec![
                TemplateRecord {
                    id: "tpl-one".to_owned(),
                    name: "Deploy".to_owned(),
                    format: TemplateFormat::Card,
                    subject: None,
                    body: "Build {{build}}".to_owned(),
                    variables: vec!["build".to_owned()],
                    updated_at: Some(at_secs(1_700_000_050)),
                },
                TemplateRecord {
                    id: "tpl-two".to_owned(),
                    name: "Incident".to_owned(),
                    format: TemplateFormat::Markdown,
                    subject: Some("[{{severity}}] {{title}}".to_owned()),
                    body: "{{title}}: {{body}}".to_owned(),
                    variables: vec!["title".to_owned(), "body".to_owned(), "severity".to_owned()],
                    updated_at: None,
                },
            ]),
            retention: Mutex::new(RetentionRecord {
                history_retention_days: 30,
                audit_retention_days: 180,
                archive_enabled: true,
                archive_ref: "vault:archives/test".to_owned(),
                updated_at: Some(at_secs(1_700_000_050)),
            }),
            audit: Mutex::new(vec![
                AuditRecord {
                    id: "audit-seed-ops".to_owned(),
                    at: at_secs(1_700_000_300),
                    actor: "operator-app".to_owned(),
                    role: AdminRole::Operator,
                    action: "template.update".to_owned(),
                    target: "tpl-one".to_owned(),
                    detail: Some("Template revised".to_owned()),
                    destination: None,
                },
                AuditRecord {
                    id: "audit-seed-viewer".to_owned(),
                    at: at_secs(1_700_000_400),
                    actor: "viewer-app".to_owned(),
                    role: AdminRole::Viewer,
                    action: "queue.replay".to_owned(),
                    target: "queue-a".to_owned(),
                    detail: Some("Manual replay confirmed by operator".to_owned()),
                    destination: Some("hook-a".to_owned()),
                },
                AuditRecord {
                    id: "audit-seed-admin".to_owned(),
                    at: at_secs(1_700_000_500),
                    actor: "admin-app".to_owned(),
                    role: AdminRole::Admin,
                    action: "destination.update".to_owned(),
                    target: "dest-hook-b".to_owned(),
                    detail: Some("Routing reference rotated".to_owned()),
                    destination: Some("hook-b".to_owned()),
                },
            ]),
        })
    }
}

// The sync helpers mirror the trait's `Result`, which the async
// delegating wrappers below forward unchanged.
#[allow(clippy::unnecessary_wraps)]
impl SyntheticAdminStore {
    fn list_history_sync(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<HistoryRecord>, AdminStoreError> {
        let mut records: Vec<HistoryRecord> = self
            .history
            .lock()
            .unwrap()
            .iter()
            .filter(|record| query.scope.allows(&record.destination))
            .cloned()
            .collect();
        records.sort_by(|left, right| {
            right
                .created_at
                .cmp(&left.created_at)
                .then_with(|| right.id.cmp(&left.id))
        });
        Ok(windowed(records, &query.window))
    }

    fn list_queue_sync(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<QueueRecord>, AdminStoreError> {
        let records = self
            .queue
            .lock()
            .unwrap()
            .iter()
            .filter(|record| query.scope.allows(&record.destination))
            .cloned()
            .collect();
        Ok(windowed(records, &query.window))
    }

    fn queue_item_sync(&self, id: &str) -> Result<Option<QueueRecord>, AdminStoreError> {
        Ok(self
            .queue
            .lock()
            .unwrap()
            .iter()
            .find(|record| record.id == id)
            .cloned())
    }

    fn destination_enabled_sync(&self, name: &str) -> Option<bool> {
        let destinations = self.destinations.lock().unwrap();
        let destination = destinations.iter().find(|record| record.name == name)?;
        let provider_id = destination.provider_id.clone();
        let dest_enabled = destination.enabled;
        drop(destinations);
        let provider_enabled = self
            .providers
            .lock()
            .unwrap()
            .iter()
            .find(|record| record.id == provider_id)
            .map(|record| record.enabled);
        match provider_enabled {
            Some(provider_enabled) => Some(dest_enabled && provider_enabled),
            None => Some(false),
        }
    }

    fn provider_enabled_sync(&self, id: &str) -> Option<bool> {
        self.providers
            .lock()
            .unwrap()
            .iter()
            .find(|record| record.id == id)
            .map(|record| record.enabled)
    }

    fn replay_queue_item_sync(
        &self,
        id: &str,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<QueueRecord, AdminStoreError> {
        let destination_name = {
            let queue = self.queue.lock().unwrap();
            match queue.iter().find(|record| record.id == id) {
                Some(record) => record.destination.clone(),
                None => return Err(AdminStoreError::not_found()),
            }
        };
        if self.destination_enabled_sync(&destination_name) != Some(true) {
            return Err(AdminStoreError::forbidden());
        }
        let mut queue = self.queue.lock().unwrap();
        let Some(record) = queue.iter_mut().find(|record| record.id == id) else {
            return Err(AdminStoreError::not_found());
        };
        record.status = QueueStatus::Queued;
        record.attempts = 0;
        record.next_retry_at = None;
        record.error_code = None;
        record.enqueued_at = at;
        let snapshot = record.clone();
        drop(queue);
        self.audit.lock().unwrap().push(audit.clone());
        Ok(snapshot)
    }

    fn list_providers_sync(
        &self,
        query: &AdminProviderQuery,
    ) -> Result<Vec<ProviderRecord>, AdminStoreError> {
        let destinations = self.destinations.lock().unwrap();
        let visible: Vec<String> = destinations
            .iter()
            .filter(|record| query.scope.allows(&record.name))
            .map(|record| record.provider_id.clone())
            .collect();
        let records = self
            .providers
            .lock()
            .unwrap()
            .iter()
            .filter(|record| {
                matches!(query.scope, vaelsend_server::DestinationScope::All)
                    || visible.contains(&record.id)
            })
            .cloned()
            .collect();
        Ok(windowed(records, &query.window))
    }

    fn provider_item_sync(&self, id: &str) -> Result<Option<ProviderRecord>, AdminStoreError> {
        Ok(self
            .providers
            .lock()
            .unwrap()
            .iter()
            .find(|record| record.id == id)
            .cloned())
    }

    fn update_provider_sync(
        &self,
        id: &str,
        update: &ProviderUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<ProviderRecord, AdminStoreError> {
        let mut providers = self.providers.lock().unwrap();
        let Some(record) = providers.iter_mut().find(|record| record.id == id) else {
            return Err(AdminStoreError::not_found());
        };
        record.name.clone_from(&update.name);
        record.kind = update.kind;
        record.credential_ref.clone_from(&update.credential_ref);
        record.enabled = update.enabled;
        record.updated_at = Some(at);
        let snapshot = record.clone();
        drop(providers);
        self.audit.lock().unwrap().push(audit.clone());
        Ok(snapshot)
    }

    fn list_destinations_sync(
        &self,
        query: &AdminDestinationQuery,
    ) -> Result<Vec<DestinationRecord>, AdminStoreError> {
        let records = self
            .destinations
            .lock()
            .unwrap()
            .iter()
            .filter(|record| query.scope.allows(&record.name))
            .cloned()
            .collect();
        Ok(windowed(records, &query.window))
    }

    fn update_destination_sync(
        &self,
        id: &str,
        update: &DestinationUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<DestinationRecord, AdminStoreError> {
        if self.provider_item_sync(&update.provider_id)?.is_none() {
            return Err(AdminStoreError::invalid("provider_id"));
        }
        let mut destinations = self.destinations.lock().unwrap();
        if destinations
            .iter()
            .any(|record| record.id != id && record.name == update.name)
        {
            return Err(AdminStoreError::conflict());
        }
        let Some(record) = destinations.iter_mut().find(|record| record.id == id) else {
            return Err(AdminStoreError::not_found());
        };
        record.name.clone_from(&update.name);
        record.kind = update.kind;
        record.provider_id.clone_from(&update.provider_id);
        record.routing_ref.clone_from(&update.routing_ref);
        record.enabled = update.enabled;
        record.updated_at = Some(at);
        let snapshot = record.clone();
        drop(destinations);
        self.audit.lock().unwrap().push(audit.clone());
        Ok(snapshot)
    }

    fn list_templates_sync(
        &self,
        window: &AdminWindow,
    ) -> Result<Vec<TemplateRecord>, AdminStoreError> {
        Ok(windowed(self.templates.lock().unwrap().clone(), window))
    }

    fn update_template_sync(
        &self,
        id: &str,
        update: &TemplateUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<TemplateRecord, AdminStoreError> {
        let mut templates = self.templates.lock().unwrap();
        let Some(record) = templates.iter_mut().find(|record| record.id == id) else {
            return Err(AdminStoreError::not_found());
        };
        record.name.clone_from(&update.name);
        record.format = update.format;
        record.subject.clone_from(&update.subject);
        record.body.clone_from(&update.body);
        record.variables.clone_from(&update.variables);
        record.updated_at = Some(at);
        let snapshot = record.clone();
        drop(templates);
        self.audit.lock().unwrap().push(audit.clone());
        Ok(snapshot)
    }

    fn retention_sync(&self) -> Result<RetentionRecord, AdminStoreError> {
        Ok(self.retention.lock().unwrap().clone())
    }

    fn update_retention_sync(
        &self,
        update: &RetentionUpdate,
        at: SystemTime,
        audit: &AuditRecord,
    ) -> Result<RetentionRecord, AdminStoreError> {
        let mut retention = self.retention.lock().unwrap();
        retention.history_retention_days = update.history_retention_days;
        retention.audit_retention_days = update.audit_retention_days;
        retention.archive_enabled = update.archive_enabled;
        retention.archive_ref.clone_from(&update.archive_ref);
        retention.updated_at = Some(at);
        let snapshot = retention.clone();
        drop(retention);
        self.audit.lock().unwrap().push(audit.clone());
        Ok(snapshot)
    }

    fn list_audit_sync(
        &self,
        query: &AdminAuditQuery,
    ) -> Result<Vec<AuditRecord>, AdminStoreError> {
        let mut records: Vec<AuditRecord> = self
            .audit
            .lock()
            .unwrap()
            .iter()
            .filter(|record| {
                query.admin_wide
                    || record.actor == query.actor_id
                    || record
                        .destination
                        .as_deref()
                        .is_some_and(|destination| query.destination_scope.allows(destination))
            })
            .cloned()
            .collect();
        records.sort_by(|left, right| right.at.cmp(&left.at).then_with(|| right.id.cmp(&left.id)));
        Ok(windowed(records, &query.window))
    }
}

impl AdminStore for SyntheticAdminStore {
    fn list_history<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<HistoryRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.list_history_sync(query) })
    }

    fn list_queue<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<QueueRecord>, AdminStoreError>> + Send + 'a,
        >,
    > {
        Box::pin(async move { self.list_queue_sync(query) })
    }

    fn queue_item<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<QueueRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.queue_item_sync(id) })
    }

    fn replay_queue_item<'a>(
        &'a self,
        id: &'a str,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<QueueRecord, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { self.replay_queue_item_sync(id, at, audit) })
    }

    fn list_providers<'a>(
        &'a self,
        query: &'a AdminProviderQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<ProviderRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.list_providers_sync(query) })
    }

    fn provider_item<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Option<ProviderRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.provider_item_sync(id) })
    }

    fn destination_enabled<'a>(
        &'a self,
        name: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { Ok(self.destination_enabled_sync(name)) })
    }

    fn provider_enabled<'a>(
        &'a self,
        id: &'a str,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Option<bool>, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { Ok(self.provider_enabled_sync(id)) })
    }

    fn update_provider<'a>(
        &'a self,
        id: &'a str,
        update: &'a ProviderUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<ProviderRecord, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { self.update_provider_sync(id, update, at, audit) })
    }

    fn list_destinations<'a>(
        &'a self,
        query: &'a AdminDestinationQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<DestinationRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.list_destinations_sync(query) })
    }

    fn update_destination<'a>(
        &'a self,
        id: &'a str,
        update: &'a DestinationUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<DestinationRecord, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.update_destination_sync(id, update, at, audit) })
    }

    fn list_templates<'a>(
        &'a self,
        window: &'a AdminWindow,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<TemplateRecord>, AdminStoreError>>
                + Send
                + 'a,
        >,
    > {
        Box::pin(async move { self.list_templates_sync(window) })
    }

    fn update_template<'a>(
        &'a self,
        id: &'a str,
        update: &'a TemplateUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<TemplateRecord, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { self.update_template_sync(id, update, at, audit) })
    }

    fn retention<'a>(
        &'a self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { self.retention_sync() })
    }

    fn update_retention<'a>(
        &'a self,
        update: &'a RetentionUpdate,
        at: SystemTime,
        audit: &'a AuditRecord,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<RetentionRecord, AdminStoreError>> + Send + 'a>,
    > {
        Box::pin(async move { self.update_retention_sync(update, at, audit) })
    }

    fn list_audit<'a>(
        &'a self,
        query: &'a AdminAuditQuery,
    ) -> std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<Vec<AuditRecord>, AdminStoreError>> + Send + 'a,
        >,
    > {
        Box::pin(async move { self.list_audit_sync(query) })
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
        storage: vaelsend_server::StorageConfig::default(),
        maintenance: vaelsend_server::MaintenanceConfig::default(),
    };
    start_loaded_server_on(
        listener,
        bind,
        config,
        Arc::new(TracingAuditSink),
        AdminStoreHandle::absent(),
    )
    .await
}

/// Serves an already-loaded [`ServerConfig`] on an ephemeral loopback
/// port (the config's own `bind` is replaced by the listener's address).
async fn start_loaded_server(config: ServerConfig) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(
        listener,
        bind,
        config,
        Arc::new(TracingAuditSink),
        AdminStoreHandle::absent(),
    )
    .await
}

async fn start_loaded_server_with_audit(config: ServerConfig, sink: Arc<CaptureSink>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(listener, bind, config, sink, AdminStoreHandle::absent()).await
}

async fn start_loaded_server_with_admin_store(
    config: ServerConfig,
    store: Arc<SyntheticAdminStore>,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(
        listener,
        bind,
        config,
        Arc::new(TracingAuditSink),
        AdminStoreHandle::from_shared(store),
    )
    .await
}

async fn start_loaded_server_with_store_handle(
    config: ServerConfig,
    store: AdminStoreHandle,
) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bind: SocketAddr = listener.local_addr().unwrap();
    start_loaded_server_on(listener, bind, config, Arc::new(TracingAuditSink), store).await
}

async fn start_loaded_server_on(
    listener: TcpListener,
    bind: SocketAddr,
    mut config: ServerConfig,
    sink: Arc<dyn AuditSink>,
    store: AdminStoreHandle,
) -> String {
    let base = format!("http://{bind}");
    config.bind = bind;
    let router = build_router_with_audit_and_admin_store(config, sink, store).unwrap();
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

type HeaderList = Vec<(String, String)>;

fn collect_headers(response: &reqwest::Response) -> HeaderList {
    response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_owned(),
                value.to_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

fn header_value<'a>(headers: &'a HeaderList, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

async fn admin_get(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    authorization: Option<&str>,
) -> (u16, Value, HeaderList) {
    let mut request = client.get(format!("{base}{path}"));
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = collect_headers(&response);
    let text = response.text().await.unwrap();
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("response was not JSON: {text}"));
    (status, value, headers)
}

async fn admin_put(
    client: &reqwest::Client,
    base: &str,
    path: &str,
    authorization: Option<&str>,
    body: &str,
    content_type: &str,
) -> (u16, Value, HeaderList) {
    let mut request = client
        .put(format!("{base}{path}"))
        .header("content-type", content_type);
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = request.body(body.to_owned()).send().await.unwrap();
    let status = response.status().as_u16();
    let headers = collect_headers(&response);
    let text = response.text().await.unwrap();
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("response was not JSON: {text}"));
    (status, value, headers)
}

async fn admin_replay(
    client: &reqwest::Client,
    base: &str,
    id: &str,
    authorization: Option<&str>,
) -> (u16, Value, HeaderList) {
    let mut request = client.post(format!("{base}/v1/admin/queue/{id}/replay"));
    if let Some(value) = authorization {
        request = request.header("authorization", value);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = collect_headers(&response);
    let text = response.text().await.unwrap();
    let value: Value =
        serde_json::from_str(&text).unwrap_or_else(|_| panic!("response was not JSON: {text}"));
    (status, value, headers)
}

/// Writes the applications-mode config used by the admin tests and
/// returns its path. Applications: viewer-app (viewer, hook-a),
/// operator-app (operator, hook-a), admin-app (admin, hook-b),
/// restricted-app (admin role, history scope only, hook-b), sender-app
/// (sender, hook-a). Notification destinations hook-a/b/c point at the
/// fixture at `/ok/admin-<name>`.
fn write_admin_applications_config(dir: &Path, fixture_base: &str) -> PathBuf {
    for (file, token) in [
        ("viewer.txt", "token-viewer-synthetic"),
        ("operator.txt", "token-operator-synthetic"),
        ("admin.txt", "token-admin-synthetic"),
        ("restricted.txt", "token-restricted-synthetic"),
        ("sender.txt", "token-sender-synthetic"),
    ] {
        write_file(dir, &format!("conf/{file}"), &format!("{token}\n"));
    }
    let text = format!(
        r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "viewer-app"
role = "viewer"
destinations = ["hook-a"]

[[auth.applications.credentials]]
token_file = "viewer.txt"

[[auth.applications]]
id = "operator-app"
role = "operator"
destinations = ["hook-a"]

[[auth.applications.credentials]]
token_file = "operator.txt"

[[auth.applications]]
id = "admin-app"
role = "admin"
destinations = ["hook-b"]

[[auth.applications.credentials]]
token_file = "admin.txt"

[[auth.applications]]
id = "restricted-app"
role = "admin"
scopes = ["history"]
destinations = ["hook-b"]

[[auth.applications.credentials]]
token_file = "restricted.txt"

[[auth.applications]]
id = "sender-app"
role = "sender"
destinations = ["hook-a"]

[[auth.applications.credentials]]
token_file = "sender.txt"

[[destinations]]
name = "hook-a"
kind = "webhook"
url = "{fixture_base}/ok/admin-a"

[[destinations]]
name = "hook-b"
kind = "slack"
url = "{fixture_base}/ok/admin-b"

[[destinations]]
name = "hook-c"
kind = "teams"
url = "{fixture_base}/ok/admin-c"
"#
    );
    write_file(dir, "conf/vaelsend.toml", &text)
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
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

#[tokio::test]
#[allow(clippy::too_many_lines)] // one sequential multi-actor read scenario
async fn admin_session_and_reads_are_role_scope_and_destination_scoped() {
    let fixture = start_fixture().await;
    let dir = temp_dir("admin-reads");
    let config_path = write_admin_applications_config(&dir, &fixture.base);
    let base = start_loaded_server_with_admin_store(
        load_config(&config_path, None).unwrap(),
        SyntheticAdminStore::seeded(),
    )
    .await;
    let client = client();
    let viewer = bearer("token-viewer-synthetic");
    let operator = bearer("token-operator-synthetic");
    let admin = bearer("token-admin-synthetic");
    let restricted = bearer("token-restricted-synthetic");
    let sender = bearer("token-sender-synthetic");
    let uniform_401 =
        json!({"error": {"code": "unauthorized", "message": "Invalid or missing bearer token."}});
    let uniform_403 =
        json!({"error": {"code": "forbidden", "message": "This role cannot perform that action."}});

    // Session resolves named identities; senders are not admin actors.
    let (status, body, headers) =
        admin_get(&client, &base, "/v1/admin/session", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!({"actor": "viewer-app", "role": "viewer"}));
    assert_eq!(header_value(&headers, "cache-control"), Some("no-store"));
    assert_eq!(header_value(&headers, "set-cookie"), None);
    assert_eq!(header_value(&headers, "access-control-allow-origin"), None);

    let (status, body, headers) = admin_get(&client, &base, "/v1/admin/session", None).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(body, uniform_401);
    assert_eq!(header_value(&headers, "www-authenticate"), Some("Bearer"));

    for denied in [&sender, &bearer("token-wrong-synthetic")] {
        let (status, body, _) = admin_get(&client, &base, "/v1/admin/session", Some(denied)).await;
        if denied == &sender {
            assert_eq!(status, 403, "{body}");
            assert_eq!(body, uniform_403);
        } else {
            assert_eq!(status, 401, "{body}");
            assert_eq!(body, uniform_401);
        }
    }

    // CORS preflight gets no permissive grant (same-origin only).
    let response = client
        .request(reqwest::Method::OPTIONS, format!("{base}/v1/admin/session"))
        .header("origin", "http://evil.example")
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    // Axum auto-answers OPTIONS for a GET route, but with no CORS
    // grant headers a browser preflight still fails closed.
    assert_eq!(response.status().as_u16(), 200);
    assert!(
        response
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );
    assert!(
        response
            .headers()
            .get("access-control-allow-credentials")
            .is_none()
    );
    assert!(
        response
            .headers()
            .get("access-control-allow-origin")
            .is_none()
    );

    // Viewer reads are confined to hook-a across history/queue/
    // destinations/providers; templates/retention are global config.
    let (status, body, headers) =
        admin_get(&client, &base, "/v1/admin/history", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(header_value(&headers, "cache-control"), Some("no-store"));
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{body}");
    assert_eq!(items[0]["id"], "hist-a2", "newest first: {body}");
    assert_eq!(items[0]["destination"], "hook-a");
    assert_eq!(items[0]["destination_kind"], "webhook");
    assert_eq!(items[0]["created_at"], "2023-11-14T22:18:20Z");
    assert_eq!(items[0]["http_status"], 200);
    assert!(items[0].get("error_code").is_none(), "{body}");
    assert_eq!(items[0]["timeline"][2]["event"], "accepted");
    assert_eq!(items[1]["id"], "hist-a1");
    assert_eq!(items[1]["error_code"], "downstream_5xx");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/queue", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["id"], "queue-a");

    let (status, body, _) =
        admin_get(&client, &base, "/v1/admin/destinations", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["name"], "hook-a");
    assert_eq!(body["items"][0]["provider_id"], "prov-a");
    assert!(!body.to_string().contains("http://"), "{body}");
    assert!(!body.to_string().contains("127.0.0.1"), "{body}");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/providers", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["id"], "prov-a");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/templates", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/retention", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["history_retention_days"], 30);
    assert_eq!(body["archive_ref"], "vault:archives/test");

    // Viewer audit: own actions + hook-a-targeted records only.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/audit", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    let audit_ids: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["id"].as_str().unwrap())
        .collect();
    assert_eq!(audit_ids, ["audit-seed-viewer"], "{body}");

    // Operator is likewise allowlist-scoped; the admin (role+scope)
    // reads wide; the scope-restricted admin role does not.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&operator)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 4);
    assert_eq!(body["items"][0]["id"], "hist-a2");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/audit", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 3);
    assert_eq!(body["items"][0]["id"], "audit-seed-admin", "newest first");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&restricted)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    assert_eq!(body["items"][0]["destination"], "hook-b");

    // Bounded reads: limit/offset and strict query validation.
    let (status, body, _) =
        admin_get(&client, &base, "/v1/admin/history?limit=2", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 2);
    let (status, body, _) = admin_get(
        &client,
        &base,
        "/v1/admin/history?limit=2&offset=3",
        Some(&admin),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1);
    for path in [
        "/v1/admin/history?limit=0",
        "/v1/admin/history?limit=501",
        "/v1/admin/history?bogus=1",
        "/v1/admin/history?limit=1&limit=2",
    ] {
        let (status, body, _) = admin_get(&client, &base, path, Some(&admin)).await;
        assert_eq!(status, 400, "{path} -> {body}");
        assert_eq!(error_code(&body), "validation_failed");
    }

    // Sender-class actors cannot read at all.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&sender)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body, uniform_403);

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn admin_replay_requires_operator_role_and_destination_authorization() {
    let fixture = start_fixture().await;
    let dir = temp_dir("admin-replay");
    let config_path = write_admin_applications_config(&dir, &fixture.base);
    let base = start_loaded_server_with_admin_store(
        load_config(&config_path, None).unwrap(),
        SyntheticAdminStore::seeded(),
    )
    .await;
    let client = client();
    let viewer = bearer("token-viewer-synthetic");
    let operator = bearer("token-operator-synthetic");
    let admin = bearer("token-admin-synthetic");
    let sender = bearer("token-sender-synthetic");

    // Operator replays an allowlisted item: 202 with the queued shape.
    let (status, body, headers) = admin_replay(&client, &base, "queue-a", Some(&operator)).await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["queue_id"], "queue-a");
    assert_eq!(body["status"], "queued");
    assert!(body["enqueued_at"].as_str().unwrap().ends_with('Z'));
    assert_eq!(header_value(&headers, "cache-control"), Some("no-store"));

    // Operator cannot replay outside its allowlist; queue-b untouched.
    let (status, body, _) = admin_replay(&client, &base, "queue-b", Some(&operator)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(error_code(&body), "forbidden");

    // Viewer and sender cannot replay at all.
    for token in [&viewer, &sender] {
        let (status, body, _) = admin_replay(&client, &base, "queue-a", Some(token)).await;
        assert_eq!(status, 403, "{body}");
    }
    // Unauthenticated replay is the uniform admin 401.
    let (status, body, headers) = admin_replay(&client, &base, "queue-a", None).await;
    assert_eq!(status, 401, "{body}");
    assert_eq!(
        body,
        json!({"error": {"code": "unauthorized", "message": "Invalid or missing bearer token."}})
    );
    assert_eq!(header_value(&headers, "www-authenticate"), Some("Bearer"));

    // Unknown queue id (authorized actor) is a typed 404.
    let (status, body, _) = admin_replay(&client, &base, "queue-x", Some(&operator)).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(error_code(&body), "not_found");

    // Admin-wide view: queue-b still retrying (attempts preserved),
    // queue-a reset by the replay, and the replay audit record leads.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/queue", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let queue_b = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == "queue-b")
        .unwrap()
        .clone();
    assert_eq!(queue_b["status"], "retrying");
    assert_eq!(queue_b["attempts"], 2);

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/audit", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let newest = &body["items"][0];
    assert_eq!(newest["action"], "queue.replay");
    assert_eq!(newest["actor"], "operator-app");
    assert_eq!(newest["role"], "operator");
    assert_eq!(newest["target"], "queue-a");
    assert_eq!(newest["detail"], "Manual replay confirmed by operator");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // sequential edit/validation scenario
async fn admin_edits_require_admin_role_and_scope_and_are_audited() {
    let fixture = start_fixture().await;
    let dir = temp_dir("admin-edits");
    let config_path = write_admin_applications_config(&dir, &fixture.base);
    let base = start_loaded_server_with_admin_store(
        load_config(&config_path, None).unwrap(),
        SyntheticAdminStore::seeded(),
    )
    .await;
    let client = client();
    let operator = bearer("token-operator-synthetic");
    let admin = bearer("token-admin-synthetic");
    let restricted = bearer("token-restricted-synthetic");

    // Provider update by a full admin succeeds and stamps updated_at.
    let provider_body = json!({
        "name": "Provider A renamed",
        "kind": "webhook",
        "credential_ref": "vault:providers/a2",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        &provider_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], "prov-a");
    assert_eq!(body["name"], "Provider A renamed");
    assert_eq!(body["credential_ref"], "vault:providers/a2");
    assert_eq!(body["enabled"], false);
    assert!(body["updated_at"].as_str().unwrap().ends_with('Z'));

    // Operator (no admin role/scope) is refused before the body is even
    // parsed (an invalid body still gets 403, not 400).
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&operator),
        "{not json",
        "application/json",
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // Restricted admin role (no admin scope) is likewise refused.
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&restricted),
        &provider_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // Unknown id is a typed 404.
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-x",
        Some(&admin),
        &provider_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(error_code(&body), "not_found");

    // Named references only: URLs and secret-looking values are 400s
    // that echo neither the value nor any secret.
    for bad_ref in [
        "https://hooks.example.com/synthetic-secret-path",
        "Bearer synthetic-token-value",
        "sk_live_syntheticvalue",
        "vault:../outside",
    ] {
        let bad_body = json!({
            "name": "Provider A",
            "kind": "webhook",
            "credential_ref": bad_ref,
            "enabled": true
        })
        .to_string();
        let (status, body, _) = admin_put(
            &client,
            &base,
            "/v1/admin/providers/prov-a",
            Some(&admin),
            &bad_body,
            "application/json",
        )
        .await;
        assert_eq!(status, 400, "{bad_ref} -> {body}");
        assert_eq!(error_code(&body), "validation_failed");
        assert_eq!(body["error"]["field"], "credential_ref");
        let rendered = body.to_string();
        assert!(!rendered.contains(bad_ref), "{rendered}");
        assert!(!rendered.contains("hooks.example.com"), "{rendered}");
    }

    // Strict JSON: duplicates, unknown fields, explicit nulls,
    // oversized bodies.
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        r#"{"name":"a","name":"b","kind":"webhook","credential_ref":"vault:x/y","enabled":true}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(error_code(&body), "invalid_json");

    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        r#"{"name":"a","kind":"webhook","credential_ref":"vault:x/y","enabled":true,"bogus":1}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "bogus");

    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        r#"{"name":"a","kind":"webhook","credential_ref":"vault:x/y","enabled":null}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "enabled");

    let huge = format!(
        r#"{{"name":"{}","kind":"webhook","credential_ref":"vault:x/y","enabled":true}}"#,
        "x".repeat(70_000)
    );
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        &huge,
        "application/json",
    )
    .await;
    assert_eq!(status, 413, "{body}");
    assert_eq!(error_code(&body), "payload_too_large");

    // Destination update: happy path, then provider-existence and
    // name validation.
    let dest_body = json!({
        "name": "hook-a",
        "kind": "webhook",
        "provider_id": "prov-b",
        "routing_ref": "vault:destinations/hook-a2",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &dest_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["provider_id"], "prov-b");
    assert_eq!(body["routing_ref"], "vault:destinations/hook-a2");

    let bad_provider = json!({
        "name": "hook-a",
        "kind": "webhook",
        "provider_id": "prov-missing",
        "routing_ref": "vault:destinations/hook-a",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &bad_provider,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "provider_id");

    let bad_name = json!({
        "name": "Bad Name",
        "kind": "webhook",
        "provider_id": "prov-a",
        "routing_ref": "vault:destinations/hook-a",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &bad_name,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "name");

    // Template edits: valid replace (subject dropped), then variable
    // mismatch, unbalanced placeholders, and script content refused.
    let template_body = json!({
        "name": "Deploy v2",
        "format": "card",
        "body": "Build {{build}} is live",
        "variables": ["build"]
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/templates/tpl-one",
        Some(&admin),
        &template_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["name"], "Deploy v2");
    assert!(body.get("subject").is_none(), "{body}");

    for (raw, field) in [
        (
            json!({"name":"T","format":"card","body":"Hi {{title}}","variables":["other"]}).to_string(),
            "variables",
        ),
        (
            json!({"name":"T","format":"card","body":"Hi {{title","variables":["title"]}).to_string(),
            "body",
        ),
        (
            json!({"name":"T","format":"message","body":"<script>alert(1)</script>","variables":[]}).to_string(),
            "body",
        ),
    ] {
        let (status, body, _) = admin_put(
            &client,
            &base,
            "/v1/admin/templates/tpl-one",
            Some(&admin),
            &raw,
            "application/json",
        )
        .await;
        assert_eq!(status, 400, "{raw} -> {body}");
        assert_eq!(body["error"]["field"], field, "{raw} -> {body}");
    }

    // Retention edits: valid replace, then reference/range validation.
    let retention_body = json!({
        "history_retention_days": 45,
        "audit_retention_days": 365,
        "archive_enabled": false,
        "archive_ref": ""
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/retention",
        Some(&admin),
        &retention_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["history_retention_days"], 45);
    assert_eq!(body["archive_enabled"], false);

    let bad_retention = json!({
        "history_retention_days": 45,
        "audit_retention_days": 365,
        "archive_enabled": true,
        "archive_ref": "https://archive.example.com/secret"
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/retention",
        Some(&admin),
        &bad_retention,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "archive_ref");

    // Every successful mutation above is in the audit trail (newest
    // first) with actor/role/action/target and no secret material.
    let (status, body, _) =
        admin_get(&client, &base, "/v1/admin/audit?limit=6", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let actions: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["action"].as_str().unwrap())
        .collect();
    for expected in [
        "provider.update",
        "destination.update",
        "template.update",
        "retention.update",
    ] {
        assert!(
            actions.contains(&expected),
            "{actions:?} missing {expected}"
        );
    }
    assert_eq!(body["items"][0]["actor"], "admin-app");
    assert_eq!(body["items"][0]["role"], "admin");
    let rendered = body.to_string();
    for secret in ["hooks.example.com", "synthetic-token", "127.0.0.1"] {
        assert!(!rendered.contains(secret), "{rendered}");
    }

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn admin_endpoints_fail_closed_without_a_store() {
    let fixture = start_fixture().await;
    let dir = temp_dir("admin-no-store");
    let config_path = write_admin_applications_config(&dir, &fixture.base);
    // Default assembly: no AdminStore wired.
    let base = start_loaded_server(load_config(&config_path, None).unwrap()).await;
    let client = client();
    let viewer = bearer("token-viewer-synthetic");
    let admin = bearer("token-admin-synthetic");
    let sender = bearer("token-sender-synthetic");

    for (path, token) in [
        ("/v1/admin/session", Some(viewer.as_str())),
        ("/v1/admin/history", Some(viewer.as_str())),
        ("/v1/admin/providers", Some(viewer.as_str())),
    ] {
        let (status, body, headers) = admin_get(&client, &base, path, token).await;
        assert_eq!(status, 503, "{path} -> {body}");
        assert_eq!(error_code(&body), "admin_store_unavailable");
        assert_eq!(header_value(&headers, "cache-control"), Some("no-store"));
    }
    let body = json!({
        "name": "Provider A",
        "kind": "webhook",
        "credential_ref": "vault:providers/a",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-a",
        Some(&admin),
        &body,
        "application/json",
    )
    .await;
    assert_eq!(status, 503, "{body}");

    // Ordering still holds: unauthenticated is 401, sender-class is 403.
    let (status, _, _) = admin_get(&client, &base, "/v1/admin/session", None).await;
    assert_eq!(status, 401);
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/session", Some(&sender)).await;
    assert_eq!(status, 403, "{body}");

    // Notifications are unaffected by the absent admin store.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &json!({"title": "t", "body": "b", "destinations": ["hook-a"]}),
        Some(&sender),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn legacy_bearer_and_local_trust_cannot_administer() {
    let fixture = start_fixture().await;
    let dir = temp_dir("admin-legacy-local");
    write_file(&dir, "conf/legacy-token.txt", "token-legacy-synthetic\n");
    let legacy_config = format!(
        r#"
[auth]
mode = "bearer"
token_file = "legacy-token.txt"

[[destinations]]
name = "hook-a"
kind = "webhook"
url = "{}/ok/admin-legacy"
"#,
        fixture.base
    );
    let legacy_path = write_file(&dir, "conf/legacy.toml", &legacy_config);
    let legacy_base = start_loaded_server_with_admin_store(
        load_config(&legacy_path, None).unwrap(),
        SyntheticAdminStore::seeded(),
    )
    .await;
    let client = client();
    let legacy = bearer("token-legacy-synthetic");

    for path in [
        "/v1/admin/session",
        "/v1/admin/history",
        "/v1/admin/providers",
    ] {
        let (status, body, _) = admin_get(&client, &legacy_base, path, Some(&legacy)).await;
        assert_eq!(status, 403, "{path} -> {body}");
        assert_eq!(error_code(&body), "forbidden");
    }
    let (status, body, _) = admin_replay(&client, &legacy_base, "queue-a", Some(&legacy)).await;
    assert_eq!(status, 403, "{body}");
    let (status, body, _) = admin_put(
        &client,
        &legacy_base,
        "/v1/admin/providers/prov-a",
        Some(&legacy),
        r#"{"name":"x","kind":"webhook","credential_ref":"vault:x/y","enabled":true}"#,
        "application/json",
    )
    .await;
    assert_eq!(status, 403, "{body}");

    // …but the legacy token still sends notifications.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &legacy_base,
        &json!({"title": "t", "body": "b", "destinations": ["hook-a"]}),
        Some(&legacy),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted");

    // Local trust: no header needed to send, and no admin access either.
    let local_config = format!(
        r#"
[[destinations]]
name = "hook-a"
kind = "webhook"
url = "{}/ok/admin-local"
"#,
        fixture.base
    );
    let local_path = write_file(&dir, "conf/local.toml", &local_config);
    let local_base = start_loaded_server_with_admin_store(
        load_config(&local_path, None).unwrap(),
        SyntheticAdminStore::seeded(),
    )
    .await;
    let (status, body, _) = admin_get(&client, &local_base, "/v1/admin/session", None).await;
    assert_eq!(status, 403, "{body}");
    let (status, body, _) = admin_get(&client, &local_base, "/v1/admin/history", None).await;
    assert_eq!(status, 403, "{body}");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &local_base,
        &json!({"title": "t", "body": "b", "destinations": ["hook-a"]}),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");

    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // seed -> HTTP -> restart persistence scenario
async fn durable_ledger_admin_store_http_persistence_and_restart() {
    let fixture = start_fixture().await;
    let dir = temp_dir("durable-ledger-admin");
    let db_path = dir.join("ledger.sqlite");
    let t0: i64 = 1_700_000_000_000;
    let clock = LedgerTestClock::new(t0);
    let ledger = Arc::new(Ledger::open_sqlite(&db_path, clock.config()).await.unwrap());

    // Seed history/queue state through the ledger APIs themselves.
    let (_accepted_notif, accepted_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0,
        "hist-a",
        b"hist-a-canonical",
        "hook-a",
        "webhook",
        "webhook",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let (_rejected_notif, rejected_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0 + 1_000,
        "hist-b",
        b"hist-b-canonical",
        "hook-b",
        "slack",
        "card",
        AttemptOutcome::Rejected {
            http_status: 400,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    let (queue_notif, queue_delivery) = seed_async_dead_letter(
        &ledger,
        &clock,
        t0 + 2_000,
        "queue-a",
        b"queue-a-canonical",
        "hook-a",
        "webhook",
        "webhook",
    )
    .await;
    let (_unknown_notif, unknown_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0 + 3_000,
        "unknown-b",
        b"unknown-b-canonical",
        "hook-b",
        "slack",
        "message",
        AttemptOutcome::Unknown {
            error_code: UnknownErrorCode::Timeout,
        },
    )
    .await;
    clock.set(t0 + 4_000);

    let config_path = write_admin_applications_config(&dir, &fixture.base);
    let config = load_config(&config_path, None).unwrap();
    let adapter =
        LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &config.destinations)
            .await
            .unwrap();
    let base = start_loaded_server_with_store_handle(
        config,
        AdminStoreHandle::from_shared(adapter.clone()),
    )
    .await;
    let client = client();
    let viewer = bearer("token-viewer-synthetic");
    let operator = bearer("token-operator-synthetic");
    let admin = bearer("token-admin-synthetic");
    let restricted = bearer("token-restricted-synthetic");
    let sender = bearer("token-sender-synthetic");

    // Effective session roles: restricted admin (history scope only)
    // reports as operator — replay-capable, but no edit controls;
    // a full admin reports as admin.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/session", Some(&restricted)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body, json!({"actor": "restricted-app", "role": "operator"}));
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/session", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["role"], "admin");

    // History is ledger-backed and actor-scoped.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 2, "{body}");
    assert!(items.iter().all(|item| item["destination"] == "hook-a"));
    let accepted = items
        .iter()
        .find(|item| item["id"] == accepted_delivery)
        .expect("accepted history row");
    assert_eq!(accepted["status"], "accepted");
    assert_eq!(accepted["http_status"], 200);
    assert_eq!(accepted["created_at"], "2023-11-14T22:13:20Z");
    assert!(
        accepted["timeline"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["event"] == "attempt_started"),
        "{accepted}"
    );

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 4, "{body}");
    let hist_b = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == rejected_delivery)
        .expect("rejected history row");
    assert_eq!(hist_b["status"], "rejected");
    assert_eq!(hist_b["error_code"], "http_4xx");
    let unknown = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["id"] == unknown_delivery)
        .expect("unknown history row");
    assert_eq!(unknown["status"], "unknown");
    assert_eq!(unknown["error_code"], "timeout");

    // Queue contains the dead-letter delivery as held; replay is
    // operator-only, destination-scoped, and ledger-transitioned.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/queue", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["items"][0]["id"], queue_delivery);
    assert_eq!(body["items"][0]["status"], "held");
    assert_eq!(body["items"][0]["attempts"], 1);

    let (status, body, _) = admin_replay(&client, &base, &queue_delivery, Some(&viewer)).await;
    assert_eq!(status, 403, "{body}");
    let (status, body, _) = admin_replay(&client, &base, &queue_delivery, Some(&operator)).await;
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["queue_id"], queue_delivery);
    assert_eq!(body["status"], "queued");

    let delivery_after = ledger.get_delivery(&queue_delivery).await.unwrap();
    assert_eq!(
        delivery_after.status,
        vaelsend_ledger::DeliveryStatus::Pending
    );
    assert_eq!(delivery_after.manual_replays, 1);
    let timeline = ledger.timeline(&queue_notif, 100).await.unwrap();
    let kinds: Vec<&str> = timeline
        .iter()
        .map(|entry| entry.event_type.as_str())
        .collect();
    assert!(kinds.contains(&"manual_replay"), "{kinds:?}");
    assert!(kinds.contains(&"queue_replay"), "{kinds:?}");

    // A second replay of the now-pending delivery conflicts, and an
    // unknown (ambiguous) delivery can never be replayed.
    let (status, body, _) = admin_replay(&client, &base, &queue_delivery, Some(&operator)).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(error_code(&body), "conflict");
    let (status, body, _) = admin_replay(&client, &base, &unknown_delivery, Some(&admin)).await;
    assert_eq!(status, 409, "{body}");
    let (status, body, _) = admin_replay(&client, &base, "queue-x", Some(&admin)).await;
    assert_eq!(status, 404, "{body}");

    // Seeded settings + admin edits persist and audit atomically.
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/providers", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["id"] == "prov-webhook" && p["credential_ref"] == "vault:providers/webhook"),
        "{body}"
    );
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/templates", Some(&viewer)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["id"] == "tpl-deploy"),
        "{body}"
    );

    let provider_body = json!({
        "name": "Webhook provider renamed",
        "kind": "webhook",
        "credential_ref": "vault:providers/webhook",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-webhook",
        Some(&admin),
        &provider_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // A credential_ref that does not map to the preconfigured provider
    // name for its kind is refused and changes nothing.
    let bad_ref = json!({
        "name": "Webhook provider renamed",
        "kind": "webhook",
        "credential_ref": "vault:providers/other",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/providers/prov-webhook",
        Some(&admin),
        &bad_ref,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "credential_ref");

    let dest_body = json!({
        "name": "hook-a",
        "kind": "webhook",
        "provider_id": "prov-slack",
        "routing_ref": "vault:destinations/hook-a",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &dest_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], false);

    // Inventing a non-preconfigured destination name is refused.
    let invented = json!({
        "name": "hook-z",
        "kind": "webhook",
        "provider_id": "prov-webhook",
        "routing_ref": "vault:destinations/hook-z",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &invented,
        "application/json",
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "name");

    let retention_body = json!({
        "history_retention_days": 45,
        "audit_retention_days": 365,
        "archive_enabled": true,
        "archive_ref": "vault:archives/vaelsend-history"
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/retention",
        Some(&admin),
        &retention_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["history_retention_days"], 45);

    assert_eq!(
        adapter.destination_enabled("hook-a").await.unwrap(),
        Some(false)
    );
    assert_eq!(
        adapter.provider_enabled("prov-webhook").await.unwrap(),
        Some(false)
    );
    assert_eq!(adapter.destination_enabled("hook-zzz").await.unwrap(), None);

    // Sender still cannot administer against the durable store.
    let (status, _, _) = admin_get(&client, &base, "/v1/admin/history", Some(&sender)).await;
    assert_eq!(status, 403);

    // --- Restart: reopen the same SQLite file, rebuild the adapter,
    // and verify settings, history, queue state, and audit persist.
    let ledger2 = Arc::new(Ledger::open_sqlite(&db_path, clock.config()).await.unwrap());
    let config2 = load_config(&config_path, None).unwrap();
    let adapter2 =
        LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger2), &config2.destinations)
            .await
            .unwrap();
    let base2 = start_loaded_server_with_store_handle(
        config2,
        AdminStoreHandle::from_shared(adapter2.clone()),
    )
    .await;

    let (status, body, _) = admin_get(&client, &base2, "/v1/admin/providers", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let renamed = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == "prov-webhook")
        .expect("renamed provider persists");
    assert_eq!(renamed["name"], "Webhook provider renamed");
    assert_eq!(renamed["enabled"], false);

    let (status, body, _) = admin_get(&client, &base2, "/v1/admin/retention", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["history_retention_days"], 45);
    assert_eq!(body["archive_ref"], "vault:archives/vaelsend-history");

    assert_eq!(
        adapter2.destination_enabled("hook-a").await.unwrap(),
        Some(false)
    );

    let (status, body, _) = admin_get(&client, &base2, "/v1/admin/history", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 4, "{body}");

    let (status, body, _) = admin_get(&client, &base2, "/v1/admin/audit", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let actions: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["action"].as_str().unwrap())
        .collect();
    for expected in [
        "queue.replay",
        "provider.update",
        "destination.update",
        "retention.update",
    ] {
        assert!(
            actions.contains(&expected),
            "{actions:?} missing {expected}"
        );
    }
    let rendered = body.to_string();
    for secret in ["token-admin-synthetic", "vault:providers/other"] {
        assert!(!rendered.contains(secret), "{rendered}");
    }

    ledger.close();
    ledger2.close();
    std::fs::remove_dir_all(&dir).unwrap();
}

fn test_audit_record(action: &str, target: &str) -> AuditRecord {
    AuditRecord {
        id: "audit-maint-test".to_owned(),
        at: SystemTime::now(),
        actor: "admin-app".to_owned(),
        role: AdminRole::Admin,
        action: action.to_owned(),
        target: target.to_owned(),
        detail: Some("test action".to_owned()),
        destination: None,
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // seed -> maintain -> archive -> rerun scenario
async fn maintenance_prunes_payloads_archives_verifies_and_exact_prunes() {
    let fixture = start_fixture().await;
    let dir = temp_dir("maintenance-archive");
    let db_path = dir.join("ledger.sqlite");
    let day_ms: i64 = 86_400_000;
    let t0: i64 = 1_700_000_000_000;
    let clock = LedgerTestClock::new(t0);
    let ledger = Arc::new(Ledger::open_sqlite(&db_path, clock.config()).await.unwrap());

    let (old_notif, _old_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0,
        "old-done",
        b"old-canonical",
        "hook-a",
        "webhook",
        "webhook",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let (recent_notif, _recent_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0 + 99 * day_ms,
        "recent-done",
        b"recent-canonical",
        "hook-a",
        "webhook",
        "webhook",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    // Expired async job with no attempt: payload prune dead-letters it.
    clock.set(t0 + 40 * day_ms);
    let expired_request = AdmissionRequest::new(
        "fixture-app",
        Some("expired-job".to_owned()),
        b"expired-canonical",
        None,
        vec![PlannedDelivery::new("hook-a", "webhook", "webhook").unwrap()],
    )
    .unwrap();
    ledger
        .admit_async(
            AsyncAdmission::new(expired_request, b"expired-body".to_vec(), "k1")
                .unwrap()
                .expires_at(t0 + 50 * day_ms),
            &PayloadKey::from_bytes([9u8; 32]),
        )
        .await
        .unwrap();
    clock.set(t0 + 102 * day_ms);

    let config_path = write_admin_applications_config(&dir, &fixture.base);
    let config = load_config(&config_path, None).unwrap();
    let adapter =
        LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &config.destinations)
            .await
            .unwrap();
    // Persisted retention: enable archival with short windows; the
    // ledger metadata-retention floor (90d) still protects recents.
    adapter
        .update_retention(
            &RetentionUpdate {
                history_retention_days: 1,
                audit_retention_days: 1,
                archive_enabled: true,
                archive_ref: "vault:archives/test".to_owned(),
            },
            SystemTime::now(),
            &test_audit_record("retention.update", "retention"),
        )
        .await
        .unwrap();

    let archive_dir = dir.join("protected-archive");
    let maintenance = Maintenance::new(
        adapter,
        Arc::clone(&ledger),
        MaintenanceConfig {
            enabled: true,
            prune_payloads_enabled: true,
            archive_prune_enabled: true,
            archive_dir: Some(archive_dir.clone()),
            batch_limit: 100,
            interval_secs: 3600,
            actor: "maintenance".to_owned(),
        },
    )
    .unwrap();

    let report = maintenance.run_once().await.unwrap();
    let payload = report.payload_prune.expect("payload prune ran");
    assert!(payload.payloads_pruned >= 1, "{payload:?}");
    assert!(payload.deliveries_dead_lettered >= 1, "{payload:?}");
    let archive = report.archive.expect("archive ran");
    assert_eq!(archive.notifications, 1, "{archive:?}");
    assert_eq!(archive.pruned_notifications, Some(1));
    let file_name = archive.archive_file_name.clone().expect("archive file");
    assert!(file_name.starts_with("vaelsend-archive-"), "{file_name}");
    assert!(!file_name.contains('/'));

    let archived_files: Vec<PathBuf> = std::fs::read_dir(&archive_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    assert_eq!(archived_files.len(), 1, "{archived_files:?}");
    assert_eq!(
        archived_files[0].file_name().unwrap().to_str().unwrap(),
        file_name
    );

    // Exact prune deleted only the old notification; recent remains.
    assert!(ledger.get_notification(&old_notif).await.is_err());
    assert!(ledger.get_notification(&recent_notif).await.is_ok());

    // Rerun is idempotent: nothing newly eligible, no new file, no error.
    let second = maintenance.run_once().await.unwrap();
    assert_eq!(
        second.archive.as_ref().map(|a| a.notifications),
        Some(0),
        "{second:?}"
    );
    let archived_files_after: Vec<PathBuf> = std::fs::read_dir(&archive_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .collect();
    assert_eq!(archived_files_after.len(), 1);

    ledger.close();
    std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // leased-protection -> corrupt-archive refusal scenario
async fn maintenance_never_touches_leased_jobs_and_refuses_corrupt_archives() {
    let dir = temp_dir("maintenance-safety");
    let day_ms: i64 = 86_400_000;
    let t0: i64 = 1_700_000_000_000;
    let clock = LedgerTestClock::new(t0);
    let ledger = Arc::new(
        Ledger::open_sqlite(":memory:", clock.config())
            .await
            .unwrap(),
    );

    // Leased expired async job: payload prune must skip it wholesale.
    let leased_request = AdmissionRequest::new(
        "fixture-app",
        Some("leased-job".to_owned()),
        b"leased-canonical",
        None,
        vec![PlannedDelivery::new("hook-a", "webhook", "webhook").unwrap()],
    )
    .unwrap();
    let leased_admission = ledger
        .admit_async(
            AsyncAdmission::new(leased_request, b"leased-body".to_vec(), "k1")
                .unwrap()
                .expires_at(t0 + 1_000),
            &PayloadKey::from_bytes([3u8; 32]),
        )
        .await
        .unwrap();
    let leased_delivery_id = leased_admission.deliveries[0].id.clone();
    let _lease = ledger
        .begin_attempt(&leased_delivery_id, "worker-1", None)
        .await
        .unwrap();
    let (old_notif, _old_delivery) = seed_sync_delivery(
        &ledger,
        &clock,
        t0,
        "old-done",
        b"old-canonical",
        "hook-a",
        "webhook",
        "webhook",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    clock.set(t0 + 100 * day_ms);

    let dest = destination("hook-a", "webhook", "http://127.0.0.1:9/hook".to_owned());
    let adapter = LedgerAdminStore::from_ledger_and_destinations(Arc::clone(&ledger), &[dest])
        .await
        .unwrap();
    adapter
        .update_retention(
            &RetentionUpdate {
                history_retention_days: 1,
                audit_retention_days: 1,
                archive_enabled: true,
                archive_ref: "vault:archives/test".to_owned(),
            },
            SystemTime::now(),
            &test_audit_record("retention.update", "retention"),
        )
        .await
        .unwrap();

    let archive_dir = dir.join("protected-archive");
    // Disabled by default: nothing happens at all.
    let disabled = Maintenance::new(
        adapter.clone(),
        Arc::clone(&ledger),
        MaintenanceConfig {
            archive_dir: Some(archive_dir.clone()),
            ..MaintenanceConfig::default()
        },
    )
    .unwrap();
    let report = disabled.run_once().await.unwrap();
    assert_eq!(report.skipped, vec![MaintenanceSkip::Disabled]);
    assert_eq!(report.payload_prune, None);

    // Payload prune enabled but archive prune not: leased job kept,
    // archive written+verified, nothing deleted.
    let export_only = Maintenance::new(
        adapter.clone(),
        Arc::clone(&ledger),
        MaintenanceConfig {
            enabled: true,
            prune_payloads_enabled: true,
            archive_prune_enabled: false,
            archive_dir: Some(archive_dir.clone()),
            batch_limit: 100,
            interval_secs: 3600,
            actor: "maintenance".to_owned(),
        },
    )
    .unwrap();
    let report = export_only.run_once().await.unwrap();
    assert_eq!(
        report.payload_prune,
        Some(vaelsend_server::PayloadPruneCounts {
            payloads_pruned: 0,
            deliveries_dead_lettered: 0,
        }),
        "{report:?}"
    );
    assert!(
        report
            .skipped
            .contains(&MaintenanceSkip::ArchivePruneDisabled)
    );
    let leased_after = ledger.get_delivery(&leased_delivery_id).await.unwrap();
    assert_eq!(leased_after.status, vaelsend_ledger::DeliveryStatus::Leased);
    let leased_notif = ledger
        .get_notification(&leased_admission.notification_id)
        .await
        .unwrap();
    assert!(leased_notif.has_payload, "leased payload must be retained");
    assert!(ledger.get_notification(&old_notif).await.is_ok());
    let archive_name = report
        .archive
        .as_ref()
        .and_then(|archive| archive.archive_file_name.clone())
        .expect("archive file written");
    let archive_path = archive_dir.join(&archive_name);
    assert!(archive_path.is_file());

    // Corrupt the archive on disk: the next run must refuse to prune
    // (verify error), leave the ledger untouched, and not overwrite.
    std::fs::write(&archive_path, b"garbage-not-json").unwrap();
    let pruning = Maintenance::new(
        adapter,
        Arc::clone(&ledger),
        MaintenanceConfig {
            enabled: true,
            prune_payloads_enabled: true,
            archive_prune_enabled: true,
            archive_dir: Some(archive_dir.clone()),
            batch_limit: 100,
            interval_secs: 3600,
            actor: "maintenance".to_owned(),
        },
    )
    .unwrap();
    let error = pruning.run_once().await.unwrap_err();
    assert_eq!(error, MaintenanceError::ArchiveVerify);
    assert!(ledger.get_notification(&old_notif).await.is_ok());
    assert_eq!(
        std::fs::read(&archive_path).unwrap(),
        b"garbage-not-json".to_vec()
    );

    ledger.close();
    std::fs::remove_dir_all(&dir).unwrap();
}

fn reserve_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn spawn_binary(config_path: &Path) -> std::process::Child {
    std::process::Command::new(env!("CARGO_BIN_EXE_vaelsend-server"))
        .arg("--config")
        .arg(config_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap()
}

async fn wait_up(client: &reqwest::Client, base: &str, child: &mut std::process::Child) {
    for _ in 0..100 {
        assert!(
            child.try_wait().unwrap().is_none(),
            "server binary exited before becoming healthy"
        );
        let healthy = client
            .get(format!("{base}/up"))
            .send()
            .await
            .is_ok_and(|response| response.status().as_u16() == 200);
        if healthy {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("server binary did not become healthy at {base}");
}

fn stop_binary(child: &mut std::process::Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn fixture_marker_count(fixture: &Fixture, marker: &str) -> usize {
    fixture
        .captured
        .lock()
        .unwrap()
        .iter()
        .filter(|captured| captured.body.contains(marker))
        .count()
}

fn system_now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| {
            i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
        })
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // full binary lifecycle scenario
async fn production_binary_wires_durable_store_maintenance_and_enabled_gating() {
    let fixture = start_fixture().await;
    let dir = temp_dir("binary-durable");
    for (file, token) in [
        ("viewer.txt", "token-viewer-synthetic"),
        ("operator.txt", "token-operator-synthetic"),
        ("admin.txt", "token-admin-synthetic"),
        ("sender.txt", "token-sender-synthetic"),
    ] {
        write_file(&dir, &format!("conf/{file}"), &format!("{token}\n"));
    }
    write_file(
        &dir,
        "conf/payload-key.txt",
        &format!("{}\n", "ab".repeat(32)),
    );
    let db_path = dir.join("ledger.sqlite");
    let archive_dir = dir.join("protected-archive");
    let port = reserve_port();
    let base = format!("http://127.0.0.1:{port}");
    let apps_toml = r#"
[auth]
mode = "applications"

[[auth.applications]]
id = "viewer-app"
role = "viewer"
destinations = ["hook-a"]

[[auth.applications.credentials]]
token_file = "viewer.txt"

[[auth.applications]]
id = "operator-app"
role = "operator"
destinations = ["hook-a", "hook-b"]

[[auth.applications.credentials]]
token_file = "operator.txt"

[[auth.applications]]
id = "admin-app"
role = "admin"
destinations = ["hook-b"]

[[auth.applications.credentials]]
token_file = "admin.txt"

[[auth.applications]]
id = "sender-app"
role = "sender"
destinations = ["hook-a", "hook-b"]

[[auth.applications.credentials]]
token_file = "sender.txt"
"#;
    let destinations_toml = format!(
        r#"
[[destinations]]
name = "hook-a"
kind = "webhook"
url = "{}/ok/binary-a"

[[destinations]]
name = "hook-b"
kind = "webhook"
url = "{}/limited"

[[destinations]]
name = "hook-c"
kind = "webhook"
url = "{}/ok/binary-c"
"#,
        fixture.base, fixture.base, fixture.base
    );
    let config_text = format!(
        r#"
bind = "127.0.0.1:{port}"
{apps_toml}
{destinations_toml}
[storage]
enabled = true
path = "{db}"
async_enabled = true
retry_enabled = true
failover_enabled = true
key_file = "payload-key.txt"
key_id = "test-2026"
worker_poll_ms = 50
worker_batch = 20
lease_ttl_ms = 30000

[storage.retry]
max_attempts = 1
base_delay_ms = 1000
max_delay_ms = 8000

[storage.failover]
hook-a = "hook-c"

[maintenance]
enabled = true
prune_payloads_enabled = false
archive_prune_enabled = false
archive_dir = "{archive}"
interval_secs = 3600
batch_limit = 100
actor = "maintenance"
"#,
        db = db_path.display(),
        archive = archive_dir.display(),
    );
    let config_path = write_file(&dir, "conf/vaelsend.toml", &config_text);
    let client = client();
    let operator = bearer("token-operator-synthetic");
    let admin = bearer("token-admin-synthetic");
    let sender = bearer("token-sender-synthetic");

    let mut child = spawn_binary(&config_path);
    wait_up(&client, &base, &mut child).await;
    // Startup maintenance prepared the operator archive directory.
    assert!(archive_dir.is_dir(), "maintenance archive dir created");

    // Sync activity lands in durable history.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &json!({"title": "sync-before-disable", "body": "b", "destinations": ["hook-a"]}),
        Some(&sender),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["results"][0]["status"], "accepted");
    assert_eq!(fixture_marker_count(&fixture, "sync-before-disable"), 1);

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["items"].as_array().unwrap().len(), 1, "{body}");
    assert_eq!(body["items"][0]["destination"], "hook-a");
    assert_eq!(body["items"][0]["status"], "accepted");

    // Disable hook-a in persisted admin settings.
    let disable_body = json!({
        "name": "hook-a",
        "kind": "webhook",
        "provider_id": "prov-webhook",
        "routing_ref": "vault:destinations/hook-a",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &disable_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], false);

    // Sync send to the disabled destination is refused before
    // admission/dispatch — and never fails over to hook-c.
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &json!({"title": "sync-after-disable", "body": "b", "destinations": ["hook-a"]}),
        Some(&sender),
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "destination_disabled");
    assert_eq!(fixture_marker_count(&fixture, "sync-after-disable"), 0);

    // Async enqueue to the disabled destination is likewise refused.
    let enqueue_body = json!({
        "notification": {"title": "enqueue-denied", "body": "b", "destinations": ["hook-a"]},
        "idempotency_key": "enqueue-denied-1"
    });
    let response = client
        .post(format!("{base}/v1/notifications/async"))
        .header("authorization", &sender)
        .json(&enqueue_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 422, "enqueue while disabled");
    assert_eq!(fixture_marker_count(&fixture, "enqueue-denied"), 0);

    // Worker gate: schedule a future job while enabled, disable before
    // it is due, and prove the worker never sends it.
    let enable_body = json!({
        "name": "hook-a",
        "kind": "webhook",
        "provider_id": "prov-webhook",
        "routing_ref": "vault:destinations/hook-a",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &enable_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let due_at = system_now_ms() + 1_500;
    let gated_body = json!({
        "notification": {"title": "worker-gated", "body": "b", "destinations": ["hook-a"]},
        "idempotency_key": "worker-gated-1",
        "scheduled_at_ms": due_at
    });
    let response = client
        .post(format!("{base}/v1/notifications/async"))
        .header("authorization", &sender)
        .json(&gated_body)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 202, "async schedule accepted");
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-a",
        Some(&admin),
        &disable_body,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert!(
        system_now_ms() < due_at,
        "test setup raced the scheduled job (disable landed after due)"
    );
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    assert_eq!(fixture_marker_count(&fixture, "worker-gated"), 0);

    // Dead-letter + replay into the worker: hook-b answers 404
    // (definitive), max_attempts=1 dead-letters it; replay re-queues
    // it and the worker sends it again.
    let dead_body = json!({
        "notification": {"title": "deadletter-job", "body": "b", "destinations": ["hook-b"]},
        "idempotency_key": "deadletter-1"
    });
    let response = client
        .post(format!("{base}/v1/notifications/async"))
        .header("authorization", &sender)
        .json(&dead_body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.status().as_u16(),
        202,
        "deadletter schedule accepted"
    );
    let text = response.text().await.unwrap();
    let scheduled: Value = serde_json::from_str(&text).unwrap();
    let queue_id = scheduled["deliveries"][0]["delivery_id"]
        .as_str()
        .expect("delivery id")
        .to_owned();

    let mut held = false;
    for _ in 0..100 {
        let (status, body, _) = admin_get(&client, &base, "/v1/admin/queue", Some(&admin)).await;
        assert_eq!(status, 200, "{body}");
        if body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["id"] == queue_id && item["status"] == "held")
        {
            held = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(held, "dead-letter job should appear in the queue as held");
    assert_eq!(fixture_marker_count(&fixture, "deadletter-job"), 1);

    // Disabling hook-b blocks replay; re-enabling lets the worker run it.
    let disable_b = json!({
        "name": "hook-b",
        "kind": "webhook",
        "provider_id": "prov-webhook",
        "routing_ref": "vault:destinations/hook-b",
        "enabled": false
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-b",
        Some(&admin),
        &disable_b,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body, _) = admin_replay(&client, &base, &queue_id, Some(&operator)).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(error_code(&body), "forbidden");

    let enable_b = json!({
        "name": "hook-b",
        "kind": "webhook",
        "provider_id": "prov-webhook",
        "routing_ref": "vault:destinations/hook-b",
        "enabled": true
    })
    .to_string();
    let (status, body, _) = admin_put(
        &client,
        &base,
        "/v1/admin/destinations/dest-hook-b",
        Some(&admin),
        &enable_b,
        "application/json",
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body, _) = admin_replay(&client, &base, &queue_id, Some(&operator)).await;
    assert_eq!(status, 202, "{body}");

    let mut resent = false;
    for _ in 0..100 {
        if fixture_marker_count(&fixture, "deadletter-job") >= 2 {
            resent = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(resent, "worker should re-send the replayed job");

    // Restart: settings (disabled hook-a), history, and audit persist.
    stop_binary(&mut child);
    let mut child2 = spawn_binary(&config_path);
    wait_up(&client, &base, &mut child2).await;

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/history", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["destination"] == "hook-a" && item["status"] == "accepted"),
        "{body}"
    );
    let (status, body, _) = admin_get(&client, &base, "/v1/admin/destinations", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    let hook_a_enabled = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "hook-a")
        .and_then(|item| item["enabled"].as_bool())
        .expect("hook-a settings row persists");
    assert!(!hook_a_enabled, "disable persists across restart: {body}");

    let (status, body, _) = post_json_with_authorization(
        &client,
        &base,
        &json!({"title": "after-restart-disabled", "body": "b", "destinations": ["hook-a"]}),
        Some(&sender),
    )
    .await;
    assert_eq!(status, 422, "{body}");
    assert_eq!(error_code(&body), "destination_disabled");

    let (status, body, _) = admin_get(&client, &base, "/v1/admin/audit", Some(&admin)).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["action"] == "destination.update"),
        "{body}"
    );
    stop_binary(&mut child2);

    // No-store binary: admin fails closed 503, notifications still work.
    let port2 = reserve_port();
    let base2 = format!("http://127.0.0.1:{port2}");
    let no_storage_text = format!("bind = \"127.0.0.1:{port2}\"\n{apps_toml}\n{destinations_toml}");
    let no_storage_path = write_file(&dir, "conf/no-storage.toml", &no_storage_text);
    let mut child3 = spawn_binary(&no_storage_path);
    wait_up(&client, &base2, &mut child3).await;
    let (status, body, _) = admin_get(&client, &base2, "/v1/admin/session", Some(&admin)).await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(error_code(&body), "admin_store_unavailable");
    let (status, body, _) = post_json_with_authorization(
        &client,
        &base2,
        &json!({"title": "no-store-sync", "body": "b", "destinations": ["hook-a"]}),
        Some(&sender),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(fixture_marker_count(&fixture, "no-store-sync"), 1);
    stop_binary(&mut child3);

    std::fs::remove_dir_all(&dir).unwrap();
}
