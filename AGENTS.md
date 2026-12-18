# VaelSend — Agent Instructions

Loopback notification relay (`github.com/vaelworks/vaelsend`, Rust):
operators preconfigure destinations (generic webhook, Slack, Teams,
Discord); local callers `POST /v1/notifications` on loopback — under the
default local-trust model, or with a bearer token when `[auth]` is
configured — and get per-destination, per-format results.

## Layout & build rules

- **Integration branch:** `dev` (`main`/`master` do not exist).
- **Toolchain:** Rust `1.100.0` (`edition = "2024"`, `rust-version = "1.100"`),
  workspace resolver `3`, `#![forbid(unsafe_code)]` workspace-wide,
  clippy `all` + `pedantic` clean under `-D warnings`.
- **Workspace crates:**
  - `crates/vaelsend-core`: transport-independent domain logic — strict
    request/variant validation, destination & delivery config validation,
    pluggable drivers, format preflight/selection, bounded dispatch. No
    Laravel/Axum/HTTP-server types here.
  - `apps/vaelsend-server`: the `laravel-rust` application
    (`laravel-rust =0.4.0`, application + handler + TOML config with
    optional bearer/applications auth, replaceable secret resolvers,
    audit sink + binary + loopback tests + examples). **No direct `axum` dependency**: the
    server must stay a Laravel application, not a bare Axum server.
    Laravel's re-exported `laravel::axum` is for serving/raw request
    types only.
- **Scratch/cache:** build artifacts under
  `$NEOTALES_WORK_DIR/.cache/vaelsend/` (`CARGO_TARGET_DIR`) and scratch
  under `$NEOTALES_WORK_DIR/.tmp/vaelsend/` when scratch is needed; never
  commit `target/` or real operator config.

## Verification gates

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Tests are loopback-only (ephemeral ports, raw-TCP fixture receivers).
No test may contact a live provider or use a real credential.

## Non-negotiable invariants

1. **Loopback only, always.** Server bind must validate as a loopback
   address at config load; never widen to `0.0.0.0`/`::`, and optional
   authentication never relaxes this; do not expose the port.
   Authentication is opt-in in three modes: absent `[auth]` preserves
   local trust; legacy `mode = "bearer"` is one startup token; and
   `mode = "applications"` names application identities (1–64) with a
   role (`sender`/`viewer`/`operator`/`admin`), effective scopes
   (`send`/`history`/`admin`; explicit `scopes` apply exactly), a
   required per-app destination allowlist (subset of configured
   destinations, possibly empty), and 1–8 credentials each (overlapping
   for rotation; no shared token values; optional `expires_at` and
   `revoked`). Legacy bearer and local trust authenticate as
   **sender-only actors — never history/admin, no accidental
   administrator**; an `admin` role with restricted scopes likewise
   does not pass scope guards (`Actor::require_scope`/`require_admin`
   check scopes returned by `AuthConfig::authenticate_at`).
   `POST /v1/notifications` is gated **before the body is read** (the
   framework `LimitBody` stays `none()` so its routing-time length
   check cannot preempt the gate with a `413`): absent, wrong,
   malformed, duplicate, expired, or revoked credentials — constant-time
   compared — all get the uniform `401` `unauthorized` envelope plus
   `WWW-Authenticate: Bearer` and send nothing, oversized bodies
   included; an authenticated actor without `send` gets `403` at the
   same pre-body point, and one naming a destination outside its
   allowlist gets `403` after strict parsing, before preflight/dispatch
   (roles never bypass allowlists). `GET /up` stays public. Any
   malformed `[auth]` in either mode fails startup closed. The
   `/v1/admin` API reuses the same actor core server-side: reads require
   a viewer/operator/admin role **and** the `history` scope, replay
   requires operator+ plus `history` and an allowlisted destination,
   edits require the `admin` role **and** `admin` scope; sender, legacy,
   and local-trust actors are refused everywhere in the admin API.
   Reads are actor-scoped (explicit admins read wide) and bounded
   (`?limit=` ≤500); with no `AdminStore` wired every admin endpoint
   fails closed `503` after auth — never simulate data.
2. **No caller URLs, no redirects, no retries.** Destinations come only
   from operator config; the delivery client uses redirect policy
   `none` and performs at most one request per destination per batch.
   Plain-`http` destination URLs are loopback-only; remote requires
   `https`. `src/` (production code paths reachable from the server)
   must never contain outbound `https://` destination URLs — only tests,
   the sample config, and port/host literals in config examples may.
3. **Strict validation before any send.** Unknown/duplicate fields,
   explicit `null` outside arbitrary-JSON payloads, unpaired/absent
   content, and every supplied variant's schema/limits are validated
   up front (`vaelsend-core::parse_notification`), even variants no
   destination selects. Arbitrary JSON (`webhook.payload`,
   `message.blocks`/`embeds`) is bounded: object payload, depth ≤ 8,
   ≤ 256 nodes.
4. **No silent loss or conversion.** Drivers publish preference lists
   (`webhook`→`text`, `slack`/`discord`: `message`→`card`→`markdown`→
   `text`, `teams`: `card`→`markdown`→`text`; `text` always last).
   Preflight the whole batch: any destination that cannot represent a
   supplied format rejects the batch (`422 incompatible_destination`)
   with zero sends. Results report `selected_format` per destination.
   `html`/`email`/`push` must stay unclaimed until a driver truly
   supports them.
5. **Stable, safe errors.** Validation failures use the documented
   `code`/`http_status` table and the
   `{"error":{code,message,field?,destination?}}` envelope; a completed
   batch is always HTTP 200 with ordered
   `accepted`/`rejected`/`unknown` results. Auth rows: uniform
   `401 unauthorized` + `WWW-Authenticate: Bearer` for every credential
   failure (including expired/revoked; the audit event, not the wire,
   records which), and uniform `403 forbidden` (no challenge) for
   authenticated-but-not-authorized (missing `send` scope, or a
   destination outside the actor's allowlist).
   Never echo configured URLs, header values, bearer tokens, downstream
   bodies, config-file contents (including TOML parse errors), or
   secret-file paths/contents in responses, logs, `Debug` output, or
   error messages — `DestinationConfig`, `ServerConfig`, and the token
   types redact in `Debug`.
6. **Bounded everything.** Request ≤16 KiB (1 MiB transport cap before
   that, enforced by the handler after the auth gate), destinations
   1–16, per-send timeout and concurrency from validated delivery
   config, bounded headers per destination, applications 1–64 with
   1–8 credentials each. Startup secret references (`token_file`,
   `url_file`, `header_files`) resolve once at startup through
   `SecretReferenceResolver`: file-backed ones are bounded, regular,
   UTF-8 files ≤4 KiB with exactly one trailing LF/CRLF stripped and
   any other control characters rejected — plain paths relative to the
   config directory, `vaelkeep:<name>` references under the
   operator-projected `<config-dir>/vaelkeep/` mount (projected files
   only; **invent no remote VaelKeep/provider API**). Unix opens are
   non-blocking (`O_NONBLOCK`) with the opened handle's regular-file
   check before any read (a FIFO secret path must never hang startup);
   mounted targets are containment-checked on the opened file
   (canonical target under the canonical mount; internal projected
   symlinks pass, escapes fail closed; non-Unix platforms follow their
   own open semantics — deployment is Unix/Linux). Resolver errors
   are discarded by the config layer (static messages only), resolved
   values are revalidated like inline ones, header-name conflicts
   (inline vs file, or within either source) are rejected
   case-insensitively, and `parse_config_str` rejects references
   outright. Rotation/revocation is by restart only. Audit events
   (`AuditEvent` via `AuditSink`, default tracing sink) are sanitized
   by construction — ids, roles, scopes, failure categories, destination
   names, expiries; never secrets, paths, URLs, or bodies; the ledger
   integration point is `build_*_with_audit` (default sink: tracing).
   Admin data lives behind the typed `AdminStore` interface (named
   references only, never URLs/secrets; mutations carry their audit
   record into the same store call), implemented durably by
   `LedgerAdminStore` over a shared `vaelsend-ledger` SQLite pool
   (history/queue/timeline/replay via ledger APIs — replay is audited
   dead-letter replay only, `unknown` is reconciled never replayed —
   settings in migrated `vs_admin_*` tables seeded from operator
   destination names/kinds, protected references tied to preconfigured
   destination/provider names); synthetic memory stores exist only in
   tests; the shipped binary wires it via
   `build_*_with_durable_and_admin_store` on the same shared ledger the
   runtime uses (no separate storage path or competing runtime) when
   `[storage]` is enabled, and admin endpoints fail closed `503`
   without storage. Persisted provider/destination `enabled` flags are
   enforced before sync admission, async enqueue, failover, worker
   dispatch, and replay (disabled = never sent, never failed over).
   Retention maintenance is operator-TOML-gated (`[maintenance]`,
   requires `[storage]`, startup + periodic from the binary).
   Session reports the
   *effective* role (restricted admin → `operator`), never privileges
   from the configured role label alone. Retention maintenance is an
   opt-in module (`maintenance`, everything off by default, no runtime
   wiring yet): it reads persisted retention settings first, prunes
   expired payloads only when explicitly enabled (leased jobs are
   never touched), archives metadata-only to the operator-selected
   directory from construction config (never caller paths) via atomic
   verified write/readback before any exact prune, honours the
   idempotency minimum age, and never overwrites existing archives.
   Admin responses are
   `no-store`, cookieless, and CORS-free (same-origin only); the example
   client reads bearer tokens from a file only, never argv.
7. **Public repo hygiene.** Zero real hostnames, IPs (beyond loopback
   fixture literals), tokens, or home paths in source, tests, fixtures,
   or docs. The sample config uses fake loopback endpoints, a fake
   header token, and commented-out file-reference examples with
   synthetic paths only (including a commented applications-mode example
   and `vaelkeep:` mounted references); real config (`vaelsend.toml`) and
   real secret files (e.g. under the git-ignored `secrets/`) must never
   be committed. Tests use synthetic tokens in temporary directories only.
8. **Docs ship with schema changes.** Any change to request fields,
   variant schemas/limits, preference lists, config keys (including
   `[auth]` and `*_file` references), or error codes updates the root
   README tables and the relevant doc comments in the same change.
