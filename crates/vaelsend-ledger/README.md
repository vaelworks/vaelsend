# vaelsend-ledger

The durable delivery ledger for VaelSend: a transport-independent Rust
engine over SQLite, built on `neotales-dbapi` 0.1.2 +
`neotales-dbapi-sqlite` 0.1.2 and migrated with `neotales-migration` /
`neotales-migration-sqlite` 0.1.2 (no direct `rusqlite` dependency).
It records what a notification relay admitted, attempted, and learned —
transactionally, with idempotency, rate budgets, leases, bounded retries,
circuit breakers, approved failover, dead letters, an audit timeline, and
verified retention. It performs **no network I/O** and holds **no
secrets**: the server keeps owning authentication, strict request
validation, driver preflight, and sending.

```toml
[dependencies]
vaelsend-ledger = { path = "crates/vaelsend-ledger" } # inside this workspace
```

## How it fits together

```text
server (apps/vaelsend-server, when [storage] is enabled)
  authenticate app ──► parse_notification (vaelsend-core)
                   ──► Dispatcher::preflight  ──► PlannedDelivery list
                   ──► Ledger::admit_sync / admit_async        (one tx)
  per delivery:        Ledger::begin_attempt                    (lease, tx)
                   ──► send (no tx held; server/core)
                   ──► Ledger::record_attempt_result            (fenced tx)
async worker:          list_due_deliveries ─► decrypt_payload (audited)
                   ──► begin_attempt ──► send ──► record_attempt_result
operator:              recover_expired_leases / reconcile_unknown /
                       manual_replay / export_archive + prune_archived /
                       prune_expired_payloads / prune_rate_counters
```

Key invariants, enforced in code and covered by tests:

- **Admission is atomic and preflighted.** Idempotency lookup, circuit
  checks, rate-budget charges, the notification row, its deliveries, and
  the `admitted` audit event commit together or not at all. A rejected
  batch (rate limit, circuit open, idempotency conflict) sends nothing
  and stores no notification — commit/outcome-unknown aside, re-read with
  `get_by_idempotency` before retrying.
- **Sync means metadata only.** Sync admissions store destinations,
  kinds, selected formats, severity, timestamps, safe outcome codes, and
  bounded provider ids. There is no content column to leak (SQL CHECK),
  and no stored content to replay later.
- **Async means encrypted at rest, explicitly.** The caller supplies a
  32-byte `PayloadKey` (resolved from a vault/KMS/env by the caller, never
  stored); payloads are XChaCha20-Poly1305 ciphertexts bound by AAD to
  notification id + app id + key-id label. Decryption writes an audit
  event and fails closed if that write fails.
- **Leases fence ledger state, not the network.** `begin_attempt` wins
  atomically (exactly one concurrent claimant); workers must call
  `validate_lease` immediately before sending, and results must quote the
  lease id within its TTL. Expired leases recover to `unknown` —
  ambiguous outcomes are never auto-retried, failed over, or replayed.
  Reconciliation (`reconcile_unknown`) requires explicit quiescence
  evidence: the original worker positively prevented from sending (lease
  expiry alone is not quiescence) plus an evidence reference — there is
  no evidence-free path. Residual risk: a worker paused past expiry can
  resume and send; the database cannot fence that request, and the
  check-to-send window cannot be closed. Pre-send validation shrinks the
  window; provider idempotency keys (delivery/attempt identity) absorb
  duplicates downstream.
- **Retries are bounded, jittered, and async-only.** HTTP 429 is a
  definitive rejection and retries with capped exponential backoff +
  jitter, honoring provider `Retry-After` (delta-seconds/HTTP-date
  captured by core as side-channel metadata, never in result JSON;
  the next attempt is never scheduled before the indicated delay, and
  holds beyond `MAX_RETRY_AFTER_HOLD_MS` (7 days) dead-letter instead
  of being clamped down), up to `RetryPolicy::max_attempts` per cycle,
  then dead-letters. **5xx is
  ambiguous by default**: the destination may have processed the
  notification before failing, so it becomes `unknown` (observed status
  preserved) with no automatic retry, failover, or replay — operators
  opt in per deployment via `allow_ambiguous_5xx_retry` only where the
  provider guarantees 5xx means "not processed" or sends are otherwise
  duplicate-safe. (A sync adapter maps the preserved 5xx status back to
  its historical `rejected` wire result; the ledger state stays
  `unknown`.) Accepted deliveries are terminal — siblings are never
  re-sent.
- **Failover is pre-approved and preflighted.** A `FailoverPlan`
  (fallback alias/kind/format + approving operator) is recorded at
  admission. It triggers only after a *definitive* rejection, or at
  admission time when the primary circuit is open — never after an
  ambiguous outcome.
- **Circuits** open per destination after consecutive failures, admit
  one half-open probe after the open duration, and close/reopen on its
  outcome. Lease-expiry recovery does not count toward circuits.
- **Retention is verified.** Payloads prune by expiry/retention first.
  Metadata leaves only via `export_archive` (metadata-only batch with a
  SHA-256 digest) + `prune_archived`. The metadata retention floor is
  enforced independently of any caller-supplied cutoff (export caps the
  cutoff; prune re-checks `now - metadata_retention_ms`), protecting
  the idempotency replay window. Inside the prune transaction the
  current notification, deliveries, attempts, and audits are rebuilt
  and compared exactly against the exported records — a stale archive
  (e.g. a replay completed again after export, or a later audit event)
  is refused even when the notification is terminal again. Tampered,
  stale, or ineligible archives delete nothing. `unknown` and
  non-terminal rows never prune.

## Error codes

`LedgerError::code()` / `http_status()` are stable for the server
adapter: `validation_failed` and friends (422), `idempotency_conflict`
(409), `rate_limited` (429, with `retry_after_ms`), `circuit_open` (503),
`not_found` (404), `lease_lost` / `invalid_transition` /
`ambiguous_outcome` (409), `payload_unavailable` / `payload_expired` /
`decryption_failed` / `archive_digest_mismatch` (422), `database_error` /
`commit_outcome_unknown` (503). Messages never echo URLs, headers,
bodies, key material, or database driver text.

## Sync integration (server side)

Authentication and strict validation stay in the server. The server
maps its authenticated application identity to `app_id` (1–64 chars,
matching the server's application-id bound) and its actor to the audit
`actor`, retaining role/scope and per-app destination-allowlist checks
server-side before admission — the ledger records the authenticated
identity, it does not authenticate or authorize. The server
builds one `PlannedDelivery` per preflighted destination, admits, then
leases/sends/records per delivery. The shipped server coordinator
(`apps/vaelsend-server/src/durable/`) leases the pending subset, sends
it with one bounded `send_batch`, records each result against its
fence, and dispatches failovers singly — the loop below is exactly
that contract.

```rust,no_run
use vaelsend_ledger::{
    AdmissionRequest, AttemptOutcome, Ledger, LedgerConfig, PlannedDelivery,
};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
// Durable WAL + synchronous=FULL SQLite; migrations apply on open.
let ledger = Ledger::open_sqlite("vaelsend-ledger.sqlite", LedgerConfig::default()).await?;

// After auth + parse_notification + Dispatcher::preflight succeed:
let planned = vec![
    PlannedDelivery::new("ops-webhook", "webhook", "webhook")?,
    PlannedDelivery::new("alerts-slack", "slack", "message")?,
];
let request = AdmissionRequest::new(
    "my-app",                              // authenticated app scope
    Some("caller-idempotency-key-1".into()),
    &canonical_validated_request_bytes,    // only its fingerprint is stored
    None,                                  // or Some(&fingerprint_key)
    planned,
)?;
let admitted = ledger.admit_sync(request).await?; // atomic; see error codes

for delivery in &admitted.deliveries {
    let lease = ledger.begin_attempt(&delivery.id, "vaelsend-server-1", None).await?;
    ledger.validate_lease(&lease.attempt_id, &lease.lease_id).await?; // immediately pre-send
    let result = send_one_to(&delivery.destination, &delivery.selected_format); // server-owned I/O
    let outcome = AttemptOutcome::from_destination_result(&result, None);
    ledger
        .record_attempt_result(&lease.attempt_id, &lease.lease_id, outcome)
        .await?;
}
# Ok(())
# }
# fn send_one_to(_dest: &str, _format: &str) -> vaelsend_core::DestinationResult { todo!() }
# const canonical_validated_request_bytes: &[u8] = b"{}";
```

A repeated `(app_id, idempotency_key)` with the same fingerprint returns
the stored outcome with `replayed = true` (current delivery statuses
included) and dispatches nothing new; a different fingerprint is a 409
conflict. Rate-limit and circuit rejections store no notification, so
the same key can succeed after `retry_after_ms`.

## Async / scheduled-job integration (worker side)

```rust,no_run
use vaelsend_ledger::{
    AsyncAdmission, Ledger, LedgerConfig, PayloadKey,
};

# async fn example() -> Result<(), Box<dyn std::error::Error>> {
let ledger = Ledger::open_sqlite("vaelsend-ledger.sqlite", LedgerConfig::default()).await?;
ledger.recover_expired_leases(100).await?; // startup crash recovery

let key = PayloadKey::from_slice(&caller_resolved_key_bytes)?; // 32 bytes, never stored
let admission = AsyncAdmission::new(
    request_for_admission(),                 // as above
    canonical_notification_bytes.to_vec(),   // encrypted, never stored raw
    "keys/2026-q1",                          // public key-id label only
)?.scheduled_at(due_at_ms).expires_at(expiry_ms);
let admitted = ledger.admit_async(admission, &key).await?;

// Worker loop:
for due in ledger.list_due_deliveries(50).await? {
    let plaintext = ledger
        .decrypt_payload(&due.notification.id, &key, "keys/2026-q1", "worker-1")
        .await?; // audited, fail-closed
    // ... parse plaintext with vaelsend-core, preflight, lease, send,
    //     record via begin_attempt / record_attempt_result ...
    let _ = plaintext;
}
# Ok(())
# }
# fn request_for_admission() -> vaelsend_ledger::AdmissionRequest { todo!() }
# const caller_resolved_key_bytes: [u8; 32] = [0; 32];
# const canonical_notification_bytes: &[u8] = b"{}";
# const due_at_ms: i64 = 0;
# const expiry_ms: i64 = 0;
```

## Configuration

`LedgerConfig` (all validated at construction): `budgets`
(global/per-app/per-destination `RateBudget { limit, window_ms }`, limit
0 disables), `retry_policy`, `allow_ambiguous_5xx_retry` (default
false — see 5xx above), `circuit_policy`, `retention`
(`metadata_retention_ms`, `payload_retention_ms`), optional
`fingerprint_key` (16–64 bytes, HMAC-SHA256 fingerprints; never stored or
`Debug`-printed — rotating it invalidates comparison with stored
fingerprints, so rotate only with a retention boundary), and injectable
`now_fn` / `random_fn` seams used by tests. Defaults: 600/min global,
120/min per app, 60/min per destination; 3 attempts, 1s→60s backoff;
circuit opens after 5 failures for 30s; payloads 7d, metadata 90d.

## Retention runbook

```rust,no_run
use vaelsend_ledger::Ledger;

# async fn example(ledger: &Ledger) -> Result<(), Box<dyn std::error::Error>> {
ledger.prune_expired_payloads(500).await?;              // ciphertext first
let batch = ledger.export_archive(cutoff_ms, 500).await?; // metadata only + digest
// Host writes `batch` to its archive store and verifies restoration.
ledger.prune_archived(&batch, &batch.digest, "op:alice").await?;
ledger.prune_rate_counters(cutoff_ms, 500).await?;
# Ok(())
# }
# const cutoff_ms: i64 = 0;
```

Pruning a notification also removes its idempotency record: after the
retention window the same key may be reused as a fresh admission. That
is deliberate — retention bounds how long replay protection lasts.

## State machines

- Notification: `admitted`/`scheduled` → `dispatching` → `completed`
  (all effective deliveries accepted), `partial` (some accepted), `failed`
  (none accepted), `unknown` (none accepted, some ambiguous),
  `dead_letter` (none accepted/unknown, some dead-lettered).
  Superseded (`failed_over`) primaries do not count against the outcome.
- Delivery: `pending` → `leased` → `accepted` | `rejected` | `unknown` |
  `dead_letter` (exhausted/expired) | `failed_over`; retries and manual
  replays return `dead_letter`/`rejected`-cycle deliveries to `pending`
  only as documented in the API.

## Tests

Offline, synthetic fixtures only (injected clock/randomness, temp-dir
SQLite files, no network or credentials):

```sh
cargo test -p vaelsend-ledger
cargo clippy -p vaelsend-ledger --all-targets -- -D warnings
```

Coverage includes persistence/reopen, concurrent claims and identical
admissions collapsing to one, idempotency conflict/replay, every rate
scope, lease fencing and crash recovery, retry backoff bounds and
retry-after, circuit open/half-open, failover rules, dead-letter replay,
payload encryption/expiry, audit guardrails, limits, and verified
archive pruning.

## Known gaps (explicit non-goals for this slice)

- **Server integration is opt-in.** `apps/vaelsend-server` wires this
  crate when `[storage]` is enabled: transactional sync admission,
  per-destination leased dispatch (subset preflight against the current
  `Dispatcher`, no core changes needed), encrypted async scheduling, a
  background worker with startup recovery, and a durable auth audit
  sink. Without `[storage]` the server behaves exactly as before.
- **No KMS/vault client.** Callers resolve the 32-byte payload key and
  the optional fingerprint key themselves; only public labels are stored.
- **No archive file writer.** `export_archive` returns the verified
  batch; writing it durably (and restore drills) is host tooling.
- **SQLite is the only store.** Multi-process use relies on SQLite file
  locking + busy timeouts; there is no cross-host coordination.
