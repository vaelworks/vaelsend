//! Offline synthetic-fixture integration tests for `vaelsend-ledger`.
//!
//! Everything runs against local SQLite files / in-memory pools with an
//! injected clock and randomness source: no network, no providers, no
//! real credentials. Destination aliases and payloads are synthetic.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};

use vaelsend_core::{DeliveryStatus as CoreStatus, DestinationResult};
use vaelsend_ledger::{
    AdmissionRequest, AsyncAdmission, AttemptOutcome, CircuitPolicy, DeliveryStatus, FailoverPlan,
    Ledger, LedgerConfig, LedgerError, ListNotificationsQuery, NotificationMode,
    NotificationStatus, PayloadKey, PlannedDelivery, RateBudget, RateBudgets,
    ReconciliationEvidence, RetentionPolicy, RetryPolicy, UnknownErrorCode, UnknownResolution,
};

static COUNTER: AtomicU64 = AtomicU64::new(1_000);

#[derive(Clone)]
struct TestClock {
    now: Arc<AtomicI64>,
    random: Arc<AtomicU64>,
}

impl TestClock {
    fn new(start_ms: i64) -> Self {
        Self {
            now: Arc::new(AtomicI64::new(start_ms)),
            random: Arc::new(AtomicU64::new(0x1234_5678_9abc_def0)),
        }
    }
    fn now(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
    fn advance(&self, ms: i64) {
        self.now.fetch_add(ms, Ordering::SeqCst);
    }
    fn set(&self, ms: i64) {
        self.now.store(ms, Ordering::SeqCst);
    }
    fn config(&self) -> LedgerConfig {
        let now = Arc::clone(&self.now);
        let random = Arc::clone(&self.random);
        LedgerConfig {
            now_fn: Arc::new(move || now.load(Ordering::SeqCst)),
            random_fn: Arc::new(move || {
                random
                    .fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::SeqCst)
                    .wrapping_mul(0xa076_1d64_78bd_642f)
            }),
            ..LedgerConfig::default()
        }
    }
    fn open_memory(&self, config: LedgerConfig) -> impl std::future::Future<Output = Ledger> + '_ {
        let _ = self;
        async move { Ledger::open_sqlite(":memory:", config).await.unwrap() }
    }
}

fn temp_db_path(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "vaelsend-ledger-test-{}-{n}-{tag}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("ledger.sqlite")
}

fn cleanup(path: &Path) {
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_dir_all(dir);
    }
}

fn planned(destination: &str, kind: &str, format: &str) -> PlannedDelivery {
    PlannedDelivery::new(destination, kind, format).unwrap()
}

fn request(
    app: &str,
    key: &str,
    canonical: &[u8],
    planned: Vec<PlannedDelivery>,
) -> AdmissionRequest {
    AdmissionRequest::new(app, Some(key.to_owned()), canonical, None, planned).unwrap()
}

fn key32(byte: u8) -> PayloadKey {
    PayloadKey::from_bytes([byte; 32])
}

fn quiesced_evidence() -> ReconciliationEvidence {
    ReconciliationEvidence::new(true, "provider-log-ref-1").with_provider_receipt("rcpt-9")
}

async fn admit_one(
    ledger: &Ledger,
    app: &str,
    key: &str,
    canonical: &[u8],
    destination: &str,
) -> vaelsend_ledger::AdmissionOutcome {
    ledger
        .admit_sync(request(
            app,
            key,
            canonical,
            vec![planned(destination, "webhook", "webhook")],
        ))
        .await
        .unwrap()
}

async fn lease_and_record(
    ledger: &Ledger,
    delivery_id: &str,
    worker: &str,
    outcome: AttemptOutcome,
) -> vaelsend_ledger::RecordedOutcome {
    let lease = ledger
        .begin_attempt(delivery_id, worker, None)
        .await
        .unwrap();
    ledger
        .record_attempt_result(&lease.attempt_id, &lease.lease_id, outcome)
        .await
        .unwrap()
}

#[tokio::test]
async fn sync_admission_idempotency_replay_and_conflict() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;

    let planned_vec = vec![
        planned("ops-webhook", "webhook", "webhook"),
        planned("alerts-slack", "slack", "message"),
    ];
    let first = ledger
        .admit_sync(request(
            "app-one",
            "key-001",
            b"{\"a\":1}",
            planned_vec.clone(),
        ))
        .await
        .unwrap();
    assert!(!first.replayed);
    assert_eq!(first.deliveries.len(), 2);
    assert_eq!(first.deliveries[0].destination, "ops-webhook");
    assert_eq!(first.deliveries[1].selected_format, "message");
    assert_eq!(first.status, NotificationStatus::Admitted);

    // Metadata-only: no payload is ever stored for sync rows.
    let stored = ledger
        .get_notification(&first.notification_id)
        .await
        .unwrap();
    assert_eq!(stored.mode, NotificationMode::Sync);
    assert!(!stored.has_payload);
    assert_eq!(stored.destination_count, 2);

    // Same key + same fingerprint replays the stored outcome.
    let replay = ledger
        .admit_sync(request("app-one", "key-001", b"{\"a\":1}", planned_vec))
        .await
        .unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.notification_id, first.notification_id);
    assert_eq!(replay.deliveries[0].id, first.deliveries[0].id);

    // Same key + different fingerprint conflicts, loudly.
    let conflict = ledger
        .admit_sync(request(
            "app-one",
            "key-001",
            b"{\"a\":2}",
            vec![planned("ops-webhook", "webhook", "webhook")],
        ))
        .await
        .unwrap_err();
    assert_eq!(conflict.code(), "idempotency_conflict");
    assert_eq!(conflict.http_status(), 409);

    // The conflict wrote exactly one notification (no second dispatch).
    let all = ledger
        .list_notifications(ListNotificationsQuery::default())
        .await
        .unwrap();
    assert_eq!(all.len(), 1);

    // The same key under a different app is a different scope.
    let other_app = ledger
        .admit_sync(request(
            "app-two",
            "key-001",
            b"{\"a\":1}",
            vec![planned("ops-webhook", "webhook", "webhook")],
        ))
        .await
        .unwrap();
    assert_ne!(other_app.notification_id, first.notification_id);

    // Stored-result retrieval mirrors replay semantics.
    let via_get = ledger
        .get_stored_result("app-one", "key-001")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(via_get.notification_id, first.notification_id);
    assert!(
        ledger
            .get_by_idempotency("app-one", "missing")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn rate_budgets_reject_whole_batch_with_retry_delay() {
    // Epoch-aligned window starts keep retry-after arithmetic exact.
    let clock = TestClock::new(600_000);
    let mut config = clock.config();
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::new(1, 60_000),
    };
    let ledger = clock.open_memory(config).await;

    admit_one(&ledger, "app", "k1", b"one", "dest-a").await;

    let limited = ledger
        .admit_sync(request(
            "app",
            "k2",
            b"two",
            vec![planned("dest-a", "webhook", "webhook")],
        ))
        .await
        .unwrap_err();
    assert_eq!(limited.code(), "rate_limited");
    assert_eq!(limited.http_status(), 429);
    assert_eq!(limited.retry_after_ms(), Some(60_000));
    match &limited {
        LedgerError::RateLimited { scope, .. } => assert_eq!(*scope, "destination"),
        other => panic!("unexpected error: {other:?}"),
    }
    // Nothing was reserved for the rejected batch: the same key succeeds
    // in the next window.
    assert_eq!(
        ledger
            .list_notifications(ListNotificationsQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );
    clock.advance(60_001);
    admit_one(&ledger, "app", "k2", b"two", "dest-a").await;

    // Global budget: a 2-delivery batch charges 2 and blocks a third.
    let clock2 = TestClock::new(600_000);
    let mut config2 = clock2.config();
    config2.budgets = RateBudgets {
        global: RateBudget::new(2, 60_000),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    let ledger2 = clock2.open_memory(config2).await;
    ledger2
        .admit_sync(request(
            "app",
            "g1",
            b"batch",
            vec![
                planned("d1", "webhook", "webhook"),
                planned("d2", "webhook", "webhook"),
            ],
        ))
        .await
        .unwrap();
    let err = ledger2
        .admit_sync(request(
            "app",
            "g2",
            b"batch2",
            vec![planned("d3", "webhook", "webhook")],
        ))
        .await
        .unwrap_err();
    match &err {
        LedgerError::RateLimited { scope, .. } => assert_eq!(*scope, "global"),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn sync_attempts_accepted_terminal_timeline_and_fenced_leases() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    let outcome = ledger
        .admit_sync(request(
            "app",
            "k1",
            b"payload-canonical",
            vec![
                planned("a-webhook", "webhook", "webhook"),
                planned("b-slack", "slack", "message"),
            ],
        ))
        .await
        .unwrap();

    let lease_a = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap();
    let lease_b = ledger
        .begin_attempt(&outcome.deliveries[1].id, "worker-1", None)
        .await
        .unwrap();

    // Wrong fencing token changes nothing.
    let lost = ledger
        .record_attempt_result(
            &lease_a.attempt_id,
            "lease_wrong_token",
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(lost.code(), "lease_lost");
    let still_leased = ledger
        .get_delivery(&outcome.deliveries[0].id)
        .await
        .unwrap();
    assert_eq!(still_leased.status, DeliveryStatus::Leased);

    let rec_a = ledger
        .record_attempt_result(
            &lease_a.attempt_id,
            &lease_a.lease_id,
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: Some("msg_42".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(rec_a.delivery.status, DeliveryStatus::Accepted);
    assert_eq!(rec_a.delivery.provider_id.as_deref(), Some("msg_42"));

    // Accepted is terminal: never resent, never re-recorded.
    let again = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap_err();
    assert_eq!(again.code(), "already_accepted");
    let twice = ledger
        .record_attempt_result(
            &lease_a.attempt_id,
            &lease_a.lease_id,
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(twice.code(), "already_recorded");

    ledger
        .record_attempt_result(
            &lease_b.attempt_id,
            &lease_b.lease_id,
            AttemptOutcome::Accepted {
                http_status: 204,
                provider_id: None,
            },
        )
        .await
        .unwrap();

    let stored = ledger
        .get_notification(&outcome.notification_id)
        .await
        .unwrap();
    assert_eq!(stored.status, NotificationStatus::Completed);

    // Ordered timeline: admitted, two starts, two accepts (seq-ordered).
    let timeline = ledger.timeline(&outcome.notification_id, 50).await.unwrap();
    let kinds: Vec<&str> = timeline.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(kinds[0], "admitted");
    assert_eq!(kinds.iter().filter(|k| **k == "attempt_started").count(), 2);
    assert_eq!(
        kinds.iter().filter(|k| **k == "attempt_accepted").count(),
        2
    );
    assert!(timeline.windows(2).all(|w| w[0].seq < w[1].seq));
}

#[tokio::test]
async fn async_payload_is_encrypted_scheduled_and_audited() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let path = temp_db_path("async");
    let ledger = Ledger::open_sqlite(&path, clock.config()).await.unwrap();

    let base = request(
        "app",
        "job-1",
        b"canonical-job",
        vec![planned("dest-a", "webhook", "webhook")],
    );
    let admission = AsyncAdmission::new(base, b"scheduled-secret-body".to_vec(), "test-key-2026")
        .unwrap()
        .scheduled_at(t0 + 10_000)
        .expires_at(t0 + 86_400_000);
    let outcome = ledger.admit_async(admission, &key32(3)).await.unwrap();
    assert_eq!(outcome.status, NotificationStatus::Scheduled);

    let stored = ledger
        .get_notification(&outcome.notification_id)
        .await
        .unwrap();
    assert!(stored.has_payload);
    assert_eq!(stored.payload_key_id.as_deref(), Some("test-key-2026"));
    assert_eq!(stored.mode, NotificationMode::Async);

    // Not due yet: neither listed nor leasable.
    assert_eq!(
        ledger.list_due_deliveries(10).await.unwrap(),
        [] as [vaelsend_ledger::DueDelivery; 0]
    );
    let early = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap_err();
    assert_eq!(early.code(), "not_due");

    // Wrong key fails closed; correct key decrypts and is audited.
    let wrong = ledger
        .decrypt_payload(
            &outcome.notification_id,
            &key32(9),
            "test-key-2026",
            "worker-1",
        )
        .await
        .unwrap_err();
    assert_eq!(wrong.code(), "decryption_failed");
    let plain = ledger
        .decrypt_payload(
            &outcome.notification_id,
            &key32(3),
            "test-key-2026",
            "worker-1",
        )
        .await
        .unwrap();
    assert_eq!(plain, b"scheduled-secret-body");

    // Plaintext never reaches the database file (main or WAL).
    for suffix in ["", "-wal"] {
        let file = if suffix.is_empty() {
            path.clone()
        } else {
            let mut p = path.as_os_str().to_owned();
            p.push(suffix);
            PathBuf::from(p)
        };
        if let Ok(bytes) = std::fs::read(&file) {
            assert!(
                !bytes
                    .windows(b"scheduled-secret-body".len())
                    .any(|w| w == b"scheduled-secret-body"),
                "plaintext leaked into {}",
                file.display()
            );
        }
    }

    // Due at the scheduled time; worker completes it.
    clock.set(t0 + 10_000);
    let due = ledger.list_due_deliveries(10).await.unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].delivery.id, outcome.deliveries[0].id);
    lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;

    let timeline = ledger.timeline(&outcome.notification_id, 50).await.unwrap();
    assert!(timeline.iter().any(|e| e.event_type == "payload_decrypted"));
    cleanup(&path);
}

#[tokio::test]
async fn async_retry_backoff_dead_letter_and_audited_replay() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let mut config = clock.config();
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    config.circuit_policy = CircuitPolicy::new(0, 30_000);
    config.retry_policy = RetryPolicy::new(3, 1_000, 8_000);
    // This scenario exercises the retry path for 500/503 under an
    // explicit duplicate-risk opt-in (see the default-ambiguous test).
    config.allow_ambiguous_5xx_retry = true;
    let ledger = clock.open_memory(config).await;

    let base = request(
        "app",
        "job-retry",
        b"retry-canonical",
        vec![planned("dest-a", "webhook", "webhook")],
    );
    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(base, b"retry-body".to_vec(), "k1").unwrap(),
            &key32(4),
        )
        .await
        .unwrap();
    let delivery_id = outcome.deliveries[0].id.clone();

    // Attempt 1: retryable 500 -> pending with bounded jittered backoff.
    let rec1 = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 500,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(rec1.delivery.status, DeliveryStatus::Pending);
    let next1 = rec1.delivery.next_attempt_at_ms.unwrap();
    assert!((t0 + 1_000..=t0 + 1_250).contains(&next1), "next1={next1}");

    // Attempt 2: 429 with retry-after 5000 dominates the backoff.
    clock.set(next1);
    let rec2 = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 429,
            retry_after_ms: Some(5_000),
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(rec2.delivery.next_attempt_at_ms, Some(next1 + 5_000));

    // Attempt 3 exhausts the budget -> dead letter.
    clock.set(next1 + 5_000);
    let rec3 = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 503,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(rec3.delivery.status, DeliveryStatus::DeadLetter);
    assert_eq!(rec3.delivery.attempt_count, 3);
    let dead = ledger.list_dead_letters(10, 0).await.unwrap();
    assert_eq!(dead.len(), 1);
    assert_eq!(dead[0].reason_code, "retry_exhausted");

    // Audited manual replay resets the cycle, keeps lifetime numbering.
    let replayed = ledger
        .manual_replay(&delivery_id, "op:alice", "destination recovered")
        .await
        .unwrap();
    assert_eq!(replayed.status, DeliveryStatus::Pending);
    assert_eq!(replayed.cycle_attempt_count, 0);
    assert_eq!(replayed.attempt_count, 3);
    assert_eq!(replayed.manual_replays, 1);

    let rec4 = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    assert_eq!(rec4.attempt.attempt_number, 4);
    assert_eq!(rec4.notification_status, NotificationStatus::Completed);

    let timeline = ledger
        .timeline(&outcome.notification_id, 100)
        .await
        .unwrap();
    let kinds: Vec<&str> = timeline.iter().map(|e| e.event_type.as_str()).collect();
    assert_eq!(kinds.iter().filter(|k| **k == "retry_scheduled").count(), 2);
    assert!(kinds.contains(&"dead_lettered"));
    assert!(kinds.contains(&"manual_replay"));
}

#[tokio::test]
async fn unknown_outcomes_are_never_retried_and_crash_recovery_reconciles() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = clock.open_memory(clock.config()).await;

    // Timeout -> unknown; no retry, no replay.
    let outcome = admit_one(&ledger, "app", "u1", b"u-one", "dest-a").await;
    let lease = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap();
    let rec = ledger
        .record_attempt_result(
            &lease.attempt_id,
            &lease.lease_id,
            AttemptOutcome::Unknown {
                error_code: UnknownErrorCode::Timeout,
            },
        )
        .await
        .unwrap();
    assert_eq!(rec.delivery.status, DeliveryStatus::Unknown);
    assert_eq!(rec.notification_status, NotificationStatus::Unknown);

    let retry_err = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap_err();
    assert_eq!(retry_err.code(), "ambiguous_outcome");
    let replay_err = ledger
        .manual_replay(&outcome.deliveries[0].id, "op:alice", "try again")
        .await
        .unwrap_err();
    assert_eq!(replay_err.code(), "ambiguous_outcome");

    // Evidence: never delivered -> safe pending attempt, then accepted.
    let reconciled = ledger
        .reconcile_unknown(
            &outcome.deliveries[0].id,
            UnknownResolution::ConfirmedNotDelivered,
            "op:alice",
            "provider logs show no receipt",
            &quiesced_evidence(),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.status, DeliveryStatus::Pending);
    lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;

    // Crash recovery: lease expires while the worker is gone.
    let outcome2 = admit_one(&ledger, "app", "u2", b"u-two", "dest-b").await;
    let crashed = ledger
        .begin_attempt(&outcome2.deliveries[0].id, "worker-gone", Some(1_000))
        .await
        .unwrap();
    clock.advance(2_000);
    // The stale worker can no longer record its outcome.
    let stale = ledger
        .record_attempt_result(
            &crashed.attempt_id,
            &crashed.lease_id,
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(stale.code(), "lease_lost");

    let recovered = ledger.recover_expired_leases(10).await.unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].delivery_id, outcome2.deliveries[0].id);
    let delivery = ledger
        .get_delivery(&outcome2.deliveries[0].id)
        .await
        .unwrap();
    assert_eq!(delivery.status, DeliveryStatus::Unknown);
    assert_eq!(delivery.last_error_code.as_deref(), Some("lease_expired"));

    // Reconciliation to accepted completes the notification.
    ledger
        .reconcile_unknown(
            &outcome2.deliveries[0].id,
            UnknownResolution::ConfirmedAccepted,
            "op:bob",
            "provider confirms acceptance",
            &quiesced_evidence(),
        )
        .await
        .unwrap();
    let stored = ledger
        .get_notification(&outcome2.notification_id)
        .await
        .unwrap();
    assert_eq!(stored.status, NotificationStatus::Completed);
}

#[tokio::test]
async fn circuit_breaker_opens_then_half_open_probe_closes() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let mut config = clock.config();
    config.circuit_policy = CircuitPolicy::new(2, 30_000);
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    let ledger = clock.open_memory(config).await;

    for (key, canonical) in [("c1", &b"c-one"[..]), ("c2", &b"c-two"[..])] {
        let outcome = admit_one(&ledger, "app", key, canonical, "flaky").await;
        lease_and_record(
            &ledger,
            &outcome.deliveries[0].id,
            "worker-1",
            AttemptOutcome::Rejected {
                http_status: 500,
                retry_after_ms: None,
                suppress_failover: false,
            },
        )
        .await;
    }
    let circuit = ledger.get_circuit("flaky").await.unwrap();
    assert_eq!(circuit.state.as_str(), "open");

    // Admission is preflight-rejected while the circuit is open.
    let blocked = ledger
        .admit_sync(request(
            "app",
            "c3",
            b"c-three",
            vec![planned("flaky", "webhook", "webhook")],
        ))
        .await
        .unwrap_err();
    assert_eq!(blocked.code(), "circuit_open");
    assert_eq!(blocked.http_status(), 503);
    assert!(
        blocked
            .retry_after_ms()
            .is_some_and(|ms| (0..=30_000).contains(&ms))
    );

    // After the open duration, one probe may lease and closes it.
    clock.advance(30_001);
    let probe_outcome = admit_one(&ledger, "app", "c4", b"c-four", "flaky").await;
    lease_and_record(
        &ledger,
        &probe_outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let circuit = ledger.get_circuit("flaky").await.unwrap();
    assert_eq!(circuit.state.as_str(), "closed");
    assert_eq!(circuit.consecutive_failures, 0);
}

#[tokio::test]
async fn failover_only_after_definitive_rejection_or_open_circuit() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let mut config = clock.config();
    config.circuit_policy = CircuitPolicy::new(1, 30_000);
    // Opt in: the 503 in sub-case (1) is treated as a definitive
    // rejection that may fail over, duplicating risk accepted explicitly.
    config.allow_ambiguous_5xx_retry = true;
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    let ledger = clock.open_memory(config).await;

    let with_failover = planned("primary", "webhook", "webhook")
        .with_failover(FailoverPlan::new("backup", "slack", "message", "op:bob").unwrap());

    // (1) Definitive rejection fails over automatically (pre-approved).
    let outcome = ledger
        .admit_sync(request("app", "f1", b"f-one", vec![with_failover.clone()]))
        .await
        .unwrap();
    let rec = lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 503,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    let failover_id = rec.failover_delivery_id.expect("failover delivery created");
    assert_eq!(rec.delivery.status, DeliveryStatus::FailedOver);
    let after = ledger
        .get_by_idempotency("app", "f1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.deliveries.len(), 2);
    let backup = after.delivery(&failover_id).unwrap().clone();
    assert_eq!(backup.destination, "backup");
    assert_eq!(backup.planned_destination, "primary");
    assert_eq!(backup.driver_kind, "slack");

    lease_and_record(
        &ledger,
        &failover_id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let stored = ledger
        .get_notification(&outcome.notification_id)
        .await
        .unwrap();
    assert_eq!(stored.status, NotificationStatus::Completed);

    // (2) Ambiguous outcome never fails over.
    clock.advance(31_000); // let any circuit from (1) expire
    let outcome2 = ledger
        .admit_sync(request("app", "f2", b"f-two", vec![with_failover.clone()]))
        .await
        .unwrap();
    let rec2 = lease_and_record(
        &ledger,
        &outcome2.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Unknown {
            error_code: UnknownErrorCode::Transport,
        },
    )
    .await;
    assert!(rec2.failover_delivery_id.is_none());
    let after2 = ledger
        .get_by_idempotency("app", "f2")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after2.deliveries.len(), 1);
    assert_eq!(after2.deliveries[0].status, DeliveryStatus::Unknown);
}

#[tokio::test]
async fn failover_substitution_when_circuit_open_at_admission() {
    let t0 = 1_700_000_000_000;
    // (3) Circuit open at admission substitutes the approved fallback.
    // The unknown outcome above counted one failure (threshold 1), so
    // "primary" is open; cancel that ambiguity neither helps nor hurts
    // this sub-case because a fresh ledger isolates it.
    let clock3 = TestClock::new(t0);
    let mut config3 = clock3.config();
    config3.circuit_policy = CircuitPolicy::new(1, 30_000);
    config3.allow_ambiguous_5xx_retry = true;
    config3.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    let ledger3 = clock3.open_memory(config3).await;
    let opener = admit_one(&ledger3, "app", "open1", b"open-one", "primary").await;
    lease_and_record(
        &ledger3,
        &opener.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 500,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(
        ledger3.get_circuit("primary").await.unwrap().state.as_str(),
        "open"
    );

    let with_failover = planned("primary", "webhook", "webhook")
        .with_failover(FailoverPlan::new("backup", "slack", "message", "op:bob").unwrap());
    let substituted = ledger3
        .admit_sync(request("app", "f3", b"f-three", vec![with_failover]))
        .await
        .unwrap();
    assert_eq!(substituted.deliveries.len(), 1);
    assert_eq!(substituted.deliveries[0].destination, "backup");
    assert_eq!(substituted.deliveries[0].planned_destination, "primary");
    let timeline = ledger3
        .timeline(&substituted.notification_id, 20)
        .await
        .unwrap();
    assert!(timeline.iter().any(|e| e.event_type == "failover_created"));
}

#[tokio::test]
async fn concurrent_claims_and_admissions_collapse_to_one() {
    let clock = TestClock::new(1_700_000_000_000);
    let path = temp_db_path("concurrent");
    let ledger = Arc::new(Ledger::open_sqlite(&path, clock.config()).await.unwrap());

    // Concurrent identical admissions: one notification, one winner.
    let mut handles = Vec::new();
    for _ in 0..6 {
        let ledger = Arc::clone(&ledger);
        handles.push(tokio::spawn(async move {
            ledger
                .admit_sync(request(
                    "app",
                    "race-key",
                    b"race-canonical",
                    vec![planned("dest-a", "webhook", "webhook")],
                ))
                .await
        }));
    }
    let mut ids = Vec::new();
    let mut replayed_count = 0usize;
    for handle in handles {
        let outcome = handle.await.unwrap().unwrap();
        if outcome.replayed {
            replayed_count += 1;
        }
        ids.push(outcome.notification_id);
    }
    assert!(ids.iter().all(|id| *id == ids[0]));
    assert_eq!(replayed_count, 5);
    assert_eq!(
        ledger
            .list_notifications(ListNotificationsQuery::default())
            .await
            .unwrap()
            .len(),
        1
    );

    // Concurrent claims on one delivery: exactly one lease wins.
    let stored = ledger
        .get_by_idempotency("app", "race-key")
        .await
        .unwrap()
        .unwrap();
    let delivery_id = stored.deliveries[0].id.clone();
    let mut handles = Vec::new();
    for i in 0..8 {
        let ledger = Arc::clone(&ledger);
        let delivery_id = delivery_id.clone();
        handles.push(tokio::spawn(async move {
            ledger
                .begin_attempt(&delivery_id, &format!("worker-{i}"), None)
                .await
        }));
    }
    let mut wins = 0usize;
    for handle in handles {
        if handle.await.unwrap().is_ok() {
            wins += 1;
        }
    }
    assert_eq!(wins, 1);
    cleanup(&path);
}

#[tokio::test]
async fn persistence_survives_reopen() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let path = temp_db_path("reopen");

    let base = request(
        "app",
        "persist-1",
        b"persist-canonical",
        vec![planned("dest-a", "webhook", "webhook")],
    );
    let notification_id;
    {
        let ledger = Ledger::open_sqlite(&path, clock.config()).await.unwrap();
        let outcome = ledger
            .admit_async(
                AsyncAdmission::new(base, b"persist-body".to_vec(), "k1").unwrap(),
                &key32(5),
            )
            .await
            .unwrap();
        notification_id = outcome.notification_id.clone();
        lease_and_record(
            &ledger,
            &outcome.deliveries[0].id,
            "worker-1",
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: Some("p1".to_owned()),
            },
        )
        .await;
        ledger.close();
    }

    let ledger = Ledger::open_sqlite(&path, clock.config()).await.unwrap();
    let stored = ledger.get_notification(&notification_id).await.unwrap();
    assert_eq!(stored.status, NotificationStatus::Completed);
    assert!(stored.has_payload);
    let plain = ledger
        .decrypt_payload(&notification_id, &key32(5), "k1", "worker-1")
        .await
        .unwrap();
    assert_eq!(plain, b"persist-body");
    let timeline_before = ledger.timeline(&notification_id, 50).await.unwrap();
    assert!(
        timeline_before
            .iter()
            .any(|e| e.event_type == "attempt_accepted")
    );
    // Migrations are idempotent on an existing database.
    vaelsend_ledger::apply_migrations(ledger.pool().as_ref())
        .await
        .unwrap();
    cleanup(&path);
}

async fn retention_ledger(clock: &TestClock) -> Ledger {
    let mut config = clock.config();
    config.retention = RetentionPolicy::new(90 * 86_400_000, 7 * 86_400_000);
    // Default (enabled) budgets create the counter rows pruned below.
    config.circuit_policy = CircuitPolicy::new(0, 30_000);
    clock.open_memory(config).await
}

#[tokio::test]
async fn retention_payload_prune_and_verified_archive_prune() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = retention_ledger(&clock).await;
    // Completed sync + completed async notifications at t0.
    let sync_outcome = admit_one(&ledger, "app", "r-sync", b"r-sync-body", "dest-a").await;
    lease_and_record(
        &ledger,
        &sync_outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let async_outcome = ledger
        .admit_async(
            AsyncAdmission::new(
                request(
                    "app",
                    "r-async",
                    b"r-async-body",
                    vec![planned("dest-b", "webhook", "webhook")],
                ),
                b"async-body".to_vec(),
                "k1",
            )
            .unwrap(),
            &key32(6),
        )
        .await
        .unwrap();
    lease_and_record(
        &ledger,
        &async_outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;

    // After payload retention: async ciphertext pruned, sync untouched.
    clock.advance(8 * 86_400_000);
    let payload_report = ledger.prune_expired_payloads(10).await.unwrap();
    assert_eq!(payload_report.payloads_pruned, 1);
    assert!(
        !ledger
            .get_notification(&async_outcome.notification_id)
            .await
            .unwrap()
            .has_payload
    );
    assert!(
        ledger
            .get_notification(&sync_outcome.notification_id)
            .await
            .unwrap()
            .status
            .is_terminal()
    );

    // Past metadata retention (90d): both terminal notifications export.
    clock.advance(83 * 86_400_000);
    let batch = ledger.export_archive(clock.now(), 10).await.unwrap();
    assert_eq!(batch.notifications.len(), 2);
    assert!(batch.verify_digest());
    assert!(batch.audits.iter().all(|a| a.notification_id.is_some()));

    // Tampered batch + original digest: refused, nothing deleted.
    let mut tampered = batch.clone();
    tampered.notifications[0].app_id = "tampered".to_owned();
    let err = ledger
        .prune_archived(&tampered, &batch.digest, "op:alice")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "archive_digest_mismatch");
    assert!(
        ledger
            .get_notification(&sync_outcome.notification_id)
            .await
            .is_ok()
    );

    // Correct digest: rows pruned; idempotency keys freed after retention.
    let report = ledger
        .prune_archived(&batch, &batch.digest, "op:alice")
        .await
        .unwrap();
    assert_eq!(report.notifications, 2);
    assert_eq!(report.deliveries, 2);
    assert!(report.attempts >= 2);
    assert!(
        ledger
            .get_notification(&sync_outcome.notification_id)
            .await
            .is_err()
    );
    assert_eq!(
        ledger
            .list_notifications(ListNotificationsQuery::default())
            .await
            .unwrap(),
        [] as [vaelsend_ledger::NotificationRecord; 0]
    );

    // Old rate-counter windows prune (counters exist from admission).
    let pruned = ledger.prune_rate_counters(clock.now(), 100).await.unwrap();
    assert!(pruned >= 1, "expected counter rows to prune, got {pruned}");
}

#[tokio::test]
async fn expired_payload_dead_letters_pending_job() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = clock.open_memory(clock.config()).await;
    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(
                request(
                    "app",
                    "exp-1",
                    b"exp-canonical",
                    vec![planned("dest-a", "webhook", "webhook")],
                ),
                b"expiring-body".to_vec(),
                "k1",
            )
            .unwrap()
            .scheduled_at(t0 + 1_000)
            .expires_at(t0 + 5_000),
            &key32(7),
        )
        .await
        .unwrap();

    clock.set(t0 + 10_000);
    // Expired jobs are neither due nor decryptable.
    assert_eq!(
        ledger.list_due_deliveries(10).await.unwrap(),
        [] as [vaelsend_ledger::DueDelivery; 0]
    );
    let report = ledger.prune_expired_payloads(10).await.unwrap();
    assert_eq!(report.payloads_pruned, 1);
    assert_eq!(report.deliveries_dead_lettered, 1);
    let delivery = ledger
        .get_delivery(&outcome.deliveries[0].id)
        .await
        .unwrap();
    assert_eq!(delivery.status, DeliveryStatus::DeadLetter);
    assert_eq!(delivery.last_error_code.as_deref(), Some("payload_expired"));

    let replay_err = ledger
        .manual_replay(&outcome.deliveries[0].id, "op:alice", "retry it")
        .await
        .unwrap_err();
    assert_eq!(replay_err.code(), "payload_expired");
    let decrypt_err = ledger
        .decrypt_payload(&outcome.notification_id, &key32(7), "k1", "worker-1")
        .await
        .unwrap_err();
    assert_eq!(decrypt_err.code(), "payload_expired");
}

#[tokio::test]
async fn audit_writer_guardrails() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    let outcome = admit_one(&ledger, "app", "a1", b"audit-body", "dest-a").await;

    let seq = ledger
        .append_audit_event(
            "op:alice",
            "operator_note",
            Some(&outcome.notification_id),
            serde_json::json!({"note": "checked against provider"}),
        )
        .await
        .unwrap();
    assert!(seq > 0);
    let timeline = ledger.timeline(&outcome.notification_id, 10).await.unwrap();
    assert!(timeline.iter().any(|e| e.event_type == "operator_note"));

    for metadata in [
        serde_json::json!({"api_token": "x"}),
        serde_json::json!({"callback_url": "https://example.invalid/x"}),
        serde_json::json!(["not", "object"]),
        serde_json::json!({"nested": {"password": "x"}}),
    ] {
        let err = ledger
            .append_audit_event(
                "op:alice",
                "operator_note",
                Some(&outcome.notification_id),
                metadata,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), "invalid_audit_metadata");
    }

    let missing = ledger
        .append_audit_event(
            "op:alice",
            "operator_note",
            Some("vsn_missing"),
            serde_json::json!({"note": "x"}),
        )
        .await
        .unwrap_err();
    assert_eq!(missing.code(), "not_found");
}

#[tokio::test]
async fn validation_limits_are_enforced_before_writes() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;

    // Duplicate destinations.
    let dup = request(
        "app",
        "v1",
        b"x",
        vec![
            planned("dup", "webhook", "webhook"),
            planned("dup", "webhook", "webhook"),
        ],
    );
    assert_eq!(
        ledger.admit_sync(dup).await.unwrap_err().code(),
        "duplicate_destination"
    );

    // 17 planned deliveries exceed the core batch bound.
    let many: Vec<PlannedDelivery> = (0..17)
        .map(|i| planned(&format!("d{i}"), "webhook", "webhook"))
        .collect();
    let too_many = request("app", "v2", b"x", many);
    assert_eq!(
        ledger.admit_sync(too_many).await.unwrap_err().code(),
        "invalid_destinations"
    );

    // Sync admissions are single-attempt.
    let mut sync_retry = request("app", "v3", b"x", vec![planned("d1", "webhook", "webhook")]);
    sync_retry.retry_policy = Some(RetryPolicy::new(3, 1_000, 8_000));
    assert_eq!(
        ledger.admit_sync(sync_retry).await.unwrap_err().code(),
        "sync_retry_not_supported"
    );

    // Bad app id / kind / format are rejected at construction.
    assert!(
        AdmissionRequest::new(
            "Bad_App",
            Some("k".to_owned()),
            b"x",
            None,
            vec![planned("d1", "webhook", "webhook")],
        )
        .is_err()
    );
    assert!(PlannedDelivery::new("d1", "carrier-pigeon", "webhook").is_err());
    assert!(PlannedDelivery::new("d1", "webhook", "carrier-pigeon").is_err());
    assert!(FailoverPlan::new("d1", "webhook", "webhook", "op:bob").is_ok());
    assert!(PayloadKey::from_slice(&[1u8; 31]).is_err());

    // Outcome validation happens before any database write.
    let outcome = admit_one(&ledger, "app", "v4", b"valid", "dest-a").await;
    let lease = ledger
        .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
        .await
        .unwrap();
    let err = ledger
        .record_attempt_result(
            &lease.attempt_id,
            &lease.lease_id,
            AttemptOutcome::Accepted {
                http_status: 500,
                provider_id: None,
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_http_status");
    // The failed validation left the lease intact and recordable.
    ledger
        .record_attempt_result(
            &lease.attempt_id,
            &lease.lease_id,
            AttemptOutcome::Accepted {
                http_status: 200,
                provider_id: None,
            },
        )
        .await
        .unwrap();
}

#[test]
fn core_result_conversion_maps_ambiguity_safely() {
    let base = DestinationResult {
        destination: "d".to_owned(),
        kind: "webhook".to_owned(),
        status: CoreStatus::Rejected,
        selected_format: "webhook".to_owned(),
        http_status: Some(503),
        error_code: None,
    };
    assert_eq!(
        AttemptOutcome::from_destination_result(&base, None),
        AttemptOutcome::Rejected {
            http_status: 503,
            retry_after_ms: None,
            suppress_failover: false
        }
    );
    // Rejected without an HTTP status is ambiguous, never a safe retry.
    let no_status = DestinationResult {
        http_status: None,
        ..base.clone()
    };
    assert_eq!(
        AttemptOutcome::from_destination_result(&no_status, None),
        AttemptOutcome::Unknown {
            error_code: UnknownErrorCode::Transport
        }
    );
    let timeout = DestinationResult {
        status: CoreStatus::Unknown,
        error_code: Some("timeout"),
        http_status: None,
        ..base
    };
    assert_eq!(
        AttemptOutcome::from_destination_result(&timeout, None),
        AttemptOutcome::Unknown {
            error_code: UnknownErrorCode::Timeout
        }
    );
}

async fn finish_ambiguous_reconcile_and_429_retry(ledger: &Ledger, delivery_id: &str, _t0: i64) {
    // Sync observed status is preserved on the record for wire mapping
    // (a sync adapter maps Unknown + 5xx back to a rejected result).
    let sync_outcome = admit_one(ledger, "app", "amb-sync", b"amb-sync", "dest-a").await;
    let sync_rec = lease_and_record(
        ledger,
        &sync_outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 500,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(sync_rec.delivery.status, DeliveryStatus::Unknown);
    assert_eq!(sync_rec.delivery.last_http_status, Some(500));
    assert_eq!(sync_rec.notification_status, NotificationStatus::Unknown);

    // Reconciled with quiescence evidence, 429 remains a definitive
    // retryable rejection.
    ledger
        .reconcile_unknown(
            delivery_id,
            UnknownResolution::ConfirmedNotDelivered,
            "op:alice",
            "provider log confirms no processing",
            &quiesced_evidence(),
        )
        .await
        .unwrap();
    let rec429 = lease_and_record(
        ledger,
        delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 429,
            retry_after_ms: Some(5_000),
            suppress_failover: false,
        },
    )
    .await;
    // 429 is a definitive rejection, so the pre-approved failover (not a
    // same-destination retry) takes it — unlike the ambiguous 503 above.
    assert_eq!(rec429.delivery.status, DeliveryStatus::FailedOver);
    let failover_id = rec429.failover_delivery_id.expect("429 failover created");
    let backup = ledger.get_delivery(&failover_id).await.unwrap();
    assert_eq!(backup.destination, "backup");
    assert_eq!(backup.status, DeliveryStatus::Pending);
}

#[tokio::test]
async fn default_ambiguous_5xx_never_retries_fails_over_or_replays() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let mut config = clock.config();
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    config.circuit_policy = CircuitPolicy::new(0, 30_000);
    // Default duplicate-risk policy: allow_ambiguous_5xx_retry stays false.
    let ledger = clock.open_memory(config).await;

    let planned = planned("primary", "webhook", "webhook")
        .with_failover(FailoverPlan::new("backup", "slack", "message", "op:bob").unwrap());
    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(
                request("app", "amb-1", b"amb-canonical", vec![planned]),
                b"amb-payload".to_vec(),
                "k1",
            )
            .unwrap(),
            &key32(8),
        )
        .await
        .unwrap();
    let delivery_id = outcome.deliveries[0].id.clone();

    let rec = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 503,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(rec.delivery.status, DeliveryStatus::Unknown);
    assert_eq!(rec.delivery.last_http_status, Some(503));
    assert_eq!(rec.delivery.last_error_code.as_deref(), Some("http_5xx"));
    assert_eq!(rec.attempt.state.as_str(), "rejected");
    assert!(rec.failover_delivery_id.is_none());
    let stored = ledger
        .get_by_idempotency("app", "amb-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.deliveries.len(), 1, "no failover row may be created");

    assert_eq!(
        ledger.list_due_deliveries(10).await.unwrap(),
        [] as [vaelsend_ledger::DueDelivery; 0]
    );
    let begin_err = ledger
        .begin_attempt(&delivery_id, "worker-1", None)
        .await
        .unwrap_err();
    assert_eq!(begin_err.code(), "ambiguous_outcome");
    let replay_err = ledger
        .manual_replay(&delivery_id, "op:alice", "try again")
        .await
        .unwrap_err();
    assert_eq!(replay_err.code(), "ambiguous_outcome");

    finish_ambiguous_reconcile_and_429_retry(&ledger, &delivery_id, t0).await;
}

#[tokio::test]
async fn reconcile_requires_worker_quiescence() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    let outcome = admit_one(&ledger, "app", "q1", b"q-one", "dest-a").await;
    lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Unknown {
            error_code: UnknownErrorCode::Timeout,
        },
    )
    .await;

    let refused = ledger
        .reconcile_unknown(
            &outcome.deliveries[0].id,
            UnknownResolution::ConfirmedAccepted,
            "op:alice",
            "provider says accepted",
            &ReconciliationEvidence::new(false, "provider-log-ref-1"),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.code(), "worker_not_quiesced");
    assert_eq!(
        ledger
            .get_delivery(&outcome.deliveries[0].id)
            .await
            .unwrap()
            .status,
        DeliveryStatus::Unknown
    );

    let bad_ref = ledger
        .reconcile_unknown(
            &outcome.deliveries[0].id,
            UnknownResolution::ConfirmedAccepted,
            "op:alice",
            "provider says accepted",
            &ReconciliationEvidence::new(true, ""),
        )
        .await
        .unwrap_err();
    assert_eq!(bad_ref.code(), "invalid_evidence_ref");

    let reconciled = ledger
        .reconcile_unknown(
            &outcome.deliveries[0].id,
            UnknownResolution::ConfirmedAccepted,
            "op:alice",
            "provider says accepted",
            &quiesced_evidence(),
        )
        .await
        .unwrap();
    assert_eq!(reconciled.status, DeliveryStatus::Accepted);
}

#[tokio::test]
async fn validate_lease_rejects_expired_and_stale_workers() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    let outcome = admit_one(&ledger, "app", "vl1", b"vl-one", "dest-a").await;
    let delivery_id = outcome.deliveries[0].id.clone();

    let lease = ledger
        .begin_attempt(&delivery_id, "worker-1", Some(1_000))
        .await
        .unwrap();
    // Immediately pre-send validation passes for the live lease holder.
    let validated = ledger
        .validate_lease(&lease.attempt_id, &lease.lease_id)
        .await
        .unwrap();
    assert_eq!(validated.attempt_id, lease.attempt_id);
    let wrong = ledger
        .validate_lease(&lease.attempt_id, "lease_nope_x")
        .await
        .unwrap_err();
    assert_eq!(wrong.code(), "lease_lost");

    // Worker pauses past expiry: validation now fails before any send.
    clock.advance(2_000);
    let expired = ledger
        .validate_lease(&lease.attempt_id, &lease.lease_id)
        .await
        .unwrap_err();
    assert_eq!(expired.code(), "lease_lost");

    // Recovery marks unknown; quiesced reconciliation reopens it; a new
    // worker completes it; the stale worker stays fenced out.
    let recovered = ledger.recover_expired_leases(10).await.unwrap();
    assert_eq!(recovered.len(), 1);
    ledger
        .reconcile_unknown(
            &delivery_id,
            UnknownResolution::ConfirmedNotDelivered,
            "op:alice",
            "worker confirmed stopped; provider log shows no receipt",
            &quiesced_evidence(),
        )
        .await
        .unwrap();
    lease_and_record(
        &ledger,
        &delivery_id,
        "worker-2",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let stale = ledger
        .validate_lease(&lease.attempt_id, &lease.lease_id)
        .await
        .unwrap_err();
    assert_eq!(stale.code(), "lease_lost");
}

#[tokio::test]
async fn archive_refused_after_replay_completes_again() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = retention_ledger(&clock).await;

    let mut base = request(
        "app",
        "stale-1",
        b"stale-canonical",
        vec![planned("dest-a", "webhook", "webhook")],
    );
    base.retry_policy = Some(RetryPolicy::new(1, 1_000, 8_000));
    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(base, b"stale-body".to_vec(), "k1")
                .unwrap()
                .expires_at(t0 + 200 * 86_400_000),
            &key32(7),
        )
        .await
        .unwrap();
    let delivery_id = outcome.deliveries[0].id.clone();
    let dead = lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 429,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(dead.delivery.status, DeliveryStatus::DeadLetter);

    clock.advance(91 * 86_400_000);
    let batch = ledger.export_archive(clock.now(), 10).await.unwrap();
    assert_eq!(batch.notifications.len(), 1);
    assert_eq!(
        batch.notifications[0].status,
        NotificationStatus::DeadLetter
    );

    // Replay + complete again after export: the old archive is stale
    // (new completion time, attempts, and audits) and must be refused.
    ledger
        .manual_replay(&delivery_id, "op:alice", "destination recovered")
        .await
        .unwrap();
    lease_and_record(
        &ledger,
        &delivery_id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;
    let err = ledger
        .prune_archived(&batch, &batch.digest, "op:alice")
        .await
        .unwrap_err();
    assert!(
        matches!(err.code(), "archive_stale" | "archive_ineligible"),
        "unexpected code {}",
        err.code()
    );
    let delivery = ledger.get_delivery(&delivery_id).await.unwrap();
    assert_eq!(delivery.status, DeliveryStatus::Accepted);
}

#[tokio::test]
async fn archive_stale_after_later_audit_event() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = retention_ledger(&clock).await;
    let outcome = admit_one(&ledger, "app", "stale-audit", b"stale-audit-body", "dest-a").await;
    lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;

    clock.advance(91 * 86_400_000);
    let batch = ledger.export_archive(clock.now(), 10).await.unwrap();
    assert_eq!(batch.notifications.len(), 1);

    // A later audit event (notification record itself unchanged) makes
    // the exported audit slice stale: exact comparison must refuse.
    ledger
        .append_audit_event(
            "op:alice",
            "operator_note",
            Some(&outcome.notification_id),
            serde_json::json!({"note": "checked after export"}),
        )
        .await
        .unwrap();
    let err = ledger
        .prune_archived(&batch, &batch.digest, "op:alice")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "archive_stale");
    assert!(
        ledger
            .get_notification(&outcome.notification_id)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn metadata_retention_protects_idempotency_window() {
    let t0 = 1_700_000_000_000;
    let clock = TestClock::new(t0);
    let ledger = retention_ledger(&clock).await;
    let outcome = admit_one(&ledger, "app", "ret-1", b"ret-body", "dest-a").await;
    lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Accepted {
            http_status: 200,
            provider_id: None,
        },
    )
    .await;

    // A far-future caller cutoff cannot widen eligibility past the
    // 90-day metadata retention floor.
    clock.set(t0 + 86_400_000);
    let early = ledger
        .export_archive(t0 + 10 * 365 * 86_400_000, 10)
        .await
        .unwrap();
    assert_eq!(
        early.notifications,
        [] as [vaelsend_ledger::NotificationRecord; 0]
    );

    clock.set(t0 + 91 * 86_400_000);
    let batch = ledger.export_archive(clock.now(), 10).await.unwrap();
    assert_eq!(batch.notifications.len(), 1);

    // Prune independently enforces the floor even for a hand-built
    // batch whose cutoff was widened (with a recomputed digest).
    let mut future = batch.clone();
    future.eligible_before_ms = t0 + 10 * 365 * 86_400_000;
    future.digest = future.compute_digest();
    clock.set(t0 + 86_400_000);
    let err = ledger
        .prune_archived(&future, &future.digest, "op:alice")
        .await
        .unwrap_err();
    assert_eq!(err.code(), "archive_ineligible");
    assert!(
        ledger
            .get_notification(&outcome.notification_id)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn all_5xx_including_501_505_are_ambiguous_by_default() {
    // Classification is uniform across the whole 5xx class.
    for status in [500u16, 501, 502, 503, 505, 599] {
        let outcome = AttemptOutcome::Rejected {
            http_status: status,
            retry_after_ms: None,
            suppress_failover: false,
        };
        assert!(outcome.is_ambiguous_5xx(), "{status} must be ambiguous");
        assert!(!outcome.rejection_is_retryable(), "{status}");
    }

    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    for status in [501u16, 505] {
        let key = format!("amb-{status}");
        let outcome = admit_one(&ledger, "app", &key, b"amb-501-505", "dest-a").await;
        let rec = lease_and_record(
            &ledger,
            &outcome.deliveries[0].id,
            "worker-1",
            AttemptOutcome::Rejected {
                http_status: status,
                retry_after_ms: None,
                suppress_failover: false,
            },
        )
        .await;
        assert_eq!(rec.delivery.status, DeliveryStatus::Unknown, "{status}");
        assert_eq!(rec.delivery.last_http_status, Some(status), "{status}");
        assert!(rec.failover_delivery_id.is_none(), "{status}");
        let begin_err = ledger
            .begin_attempt(&outcome.deliveries[0].id, "worker-1", None)
            .await
            .unwrap_err();
        assert_eq!(begin_err.code(), "ambiguous_outcome", "{status}");
        let replay_err = ledger
            .manual_replay(&outcome.deliveries[0].id, "op:alice", "try again")
            .await
            .unwrap_err();
        assert_eq!(replay_err.code(), "ambiguous_outcome", "{status}");
    }
}

#[tokio::test]
async fn overlong_retry_after_dead_letters_instead_of_early_retry() {
    let clock = TestClock::new(1_700_000_000_000);
    let mut config = clock.config();
    config.budgets = RateBudgets {
        global: RateBudget::disabled(),
        per_app: RateBudget::disabled(),
        per_destination: RateBudget::disabled(),
    };
    config.circuit_policy = CircuitPolicy::new(0, 30_000);
    let ledger = clock.open_memory(config).await;

    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(
                request(
                    "app",
                    "hold-1",
                    b"hold-canonical",
                    vec![planned("dest-a", "webhook", "webhook")],
                ),
                b"hold-body".to_vec(),
                "k1",
            )
            .unwrap(),
            &key32(8),
        )
        .await
        .unwrap();
    let overlong = vaelsend_ledger::MAX_RETRY_AFTER_HOLD_MS + 1_000;
    let rec = lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 429,
            retry_after_ms: Some(overlong),
            suppress_failover: false,
        },
    )
    .await;
    assert_eq!(rec.delivery.status, DeliveryStatus::DeadLetter);
    assert_eq!(
        rec.delivery.last_error_code.as_deref(),
        Some("retry_after_too_long")
    );
    assert_eq!(
        ledger.list_due_deliveries(10).await.unwrap(),
        [] as [vaelsend_ledger::DueDelivery; 0]
    );
    clock.advance(3_600_000);
    assert_eq!(
        ledger.list_due_deliveries(10).await.unwrap(),
        [] as [vaelsend_ledger::DueDelivery; 0]
    );
}

#[tokio::test]
async fn suppressed_failover_rejection_never_fails_over() {
    let clock = TestClock::new(1_700_000_000_000);
    let ledger = clock.open_memory(clock.config()).await;
    let planned = planned("primary", "webhook", "webhook")
        .with_failover(FailoverPlan::new("backup", "slack", "message", "op:bob").unwrap());

    // Synthetic permission/config rejection (422, suppressed): terminal
    // rejected, no failover row created.
    let outcome = ledger
        .admit_async(
            AsyncAdmission::new(
                request("app", "sup-1", b"sup-canonical", vec![planned.clone()]),
                b"sup-body".to_vec(),
                "k1",
            )
            .unwrap(),
            &key32(8),
        )
        .await
        .unwrap();
    let rec = lease_and_record(
        &ledger,
        &outcome.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 422,
            retry_after_ms: None,
            suppress_failover: true,
        },
    )
    .await;
    assert_eq!(rec.delivery.status, DeliveryStatus::Rejected);
    assert!(rec.failover_delivery_id.is_none());
    let stored = ledger
        .get_by_idempotency("app", "sup-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.deliveries.len(), 1);

    // The same 422 without suppression is a provider rejection and does
    // fail over (contrast case proving the flag is the gate).
    let outcome2 = ledger
        .admit_async(
            AsyncAdmission::new(
                request("app", "sup-2", b"sup-canonical-2", vec![planned]),
                b"sup-body-2".to_vec(),
                "k1",
            )
            .unwrap(),
            &key32(8),
        )
        .await
        .unwrap();
    let rec2 = lease_and_record(
        &ledger,
        &outcome2.deliveries[0].id,
        "worker-1",
        AttemptOutcome::Rejected {
            http_status: 422,
            retry_after_ms: None,
            suppress_failover: false,
        },
    )
    .await;
    assert!(rec2.failover_delivery_id.is_some());
}
