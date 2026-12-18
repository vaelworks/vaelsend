# vaelsend-server

`vaelsend-server` — the VaelSend HTTP server: a `laravel-rust`
application (Laravel routing/middleware/container; handlers are Laravel
handlers — there is intentionally **no direct `axum` dependency**) serving
`POST /v1/notifications` and the `/up` health route on loopback only.

Usage:

```bash
vaelsend-server [--config PATH] [--bind 127.0.0.1:8080]
```

Config resolution: `--config`, else `$VAELSEND_CONFIG`, else
`./vaelsend.toml` if present, else `./config.example.toml`. `--bind` /
`$VAELSEND_BIND` override the file bind; non-loopback binds are refused
at startup, with or without auth. See the repository root README for the
full API contract (request/variant schemas, error-code table,
format-selection rules) and
[`../../config.example.toml`](../../config.example.toml) for an annotated
sample using fake local endpoints.

Optional auth gates `POST /v1/notifications` before its body is read
(uniform `401` + `WWW-Authenticate: Bearer`, zero sends; `/up` stays
public): `mode = "bearer"` is the legacy single sender-only token, and
`mode = "applications"` names identities with roles, scopes,
per-application destination allowlists, and overlapping credentials
(expiry/revocation included) — authenticated actors lacking `send` or
naming a non-allowlisted destination get `403`. Absent `[auth]`
preserves local trust (also sender-only as an actor). Reusable
authorization lives in `auth` (`AuthConfig::authenticate_at` /
`authorize_token` return an `Actor`; `Actor::require_scope` /
`require_admin` guard the admin endpoints). Secret references resolve once
at startup through a `SecretReferenceResolver` (`secrets` module):
plain paths relative to the config directory, `vaelkeep:<name>` under
the operator-projected `<config-dir>/vaelkeep/` mount (projected files
only — no remote API is called or assumed), or a caller-supplied
resolver via `load_config_with_resolver` /
`parse_config_str_with_resolver`; all file-backed values are bounded
and revalidated after resolution, and rotation/revocation is by
restart. `parse_config_str` rejects file references. Sanitized audit
events (credential lifecycle, auth outcomes, denials — never secrets or
paths) go through an `AuditSink` (default: tracing); embedders pass a
ledger sink via `build_application_with_audit` /
`build_router_with_audit`. See the root README's Configuration section
for the full rules.

The `/v1/admin` API (`admin` handlers over the typed `AdminStore`
interface in `admin_store`) serves session/history/queue/providers/
destinations/templates/retention/audit reads, operator replay, and
admin PUT edits by named reference only. Reads require a
viewer/operator/admin role plus the `history` scope and are
actor-scoped (explicit admins read wide) and bounded; replay requires
operator+ and an allowlisted destination; edits require the `admin`
role and scope. Sender/legacy/local actors are refused, and `session`
reports the *effective* role (a restricted admin reports as `operator`).
Responses are `no-store`, cookieless, and CORS-free. The durable adapter
is `ledger_admin::LedgerAdminStore` (shared `Ledger` + operator
destinations; ledger-backed history/queue/timeline/replay, migrated
SQLite settings seeded from TOML destination names/kinds, atomic
mutation+audit, `destination_enabled`/`provider_enabled`/retention
available for runtime wiring), wired via
`build_*_with_durable_and_admin_store`; the shipped binary wires it
whenever `[storage]` is enabled (same shared ledger as the runtime)
and fails admin endpoints closed with `503` without storage. Persisted
provider/destination `enabled` flags gate sync admission, async enqueue,
failover, worker dispatch, and replay. Tests use both a synthetic
in-memory store and the real SQLite adapter with restart persistence.
Retention maintenance lives in the `maintenance` module (`Maintenance`
over the shared ledger + persisted retention settings): opt-in by
default via `[maintenance]` TOML (requires `[storage]`), bounded
`run_once` called by the binary at startup and every `interval_secs`,
leased-job-safe payload pruning, and atomic verified
metadata archiving (digest-named files in the operator-selected
directory, readback-verified before any exact prune; no caller paths,
no overwrites) once archival is enabled and configured.
Secret files open non-blockingly on Unix (FIFO-safe) and VaelKeep
mounted targets are containment-checked on the opened file (internal
projected symlinks pass, escapes fail closed).

With `[storage]` enabled, the same binary admits sync batches
transactionally into the `vaelsend-ledger` SQLite store (optional
`Idempotency-Key` header; `429` + `Retry-After` on rate budgets),
schedules encrypted-at-rest jobs at `POST /v1/notifications/async`
(named applications only), serves own-notification status/attempts at
`GET /v1/notifications/{id}` (`history` scope), runs a background
worker (startup lease recovery, bounded retries/failover under current
permission/config revalidation), and persists auth audit events into
the ledger. The shared `DurableRuntime` handle (container-registered)
exposes the ledger for the later `AdminStore` adapter; no store is
wired by the binary yet. See the root README's durable-storage section.

Examples (all loopback, all safe to run):

```bash
# Fake destination receiver: /ok, /fail, /redirect, /slow, /capture
cargo run -p vaelsend-server --example fixture_receiver
# Client example (mixed accepted/rejected by default)
cargo run -p vaelsend-server --example send_notification
```

The notification handler takes the raw request body (via Laravel's
re-exported Axum types) so malformed JSON always yields VaelSend's stable
error envelope instead of framework error pages; validation, preflight,
and dispatch live in `vaelsend-core`. The framework body limit is
disabled (`LimitBody::none()`) so Laravel's routing-time length check
cannot answer oversized unauthenticated requests with a framework `413`
ahead of the handler's auth gate; the handler enforces the 1 MiB
transport cap itself, after authentication.
