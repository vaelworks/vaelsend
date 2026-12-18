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
    optional bearer auth and startup-only secret-file resolution +
    binary + loopback tests + examples). **No direct `axum` dependency**: the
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
   Authentication is opt-in: absent `[auth]` preserves the local-trust
   model (any local process may post). With `[auth] mode = "bearer"` +
   `token_file`, `POST /v1/notifications` is gated **before the body is
   read** (the framework `LimitBody` stays `none()` so its routing-time
   length check cannot preempt the gate with a `413`): absent, wrong,
   malformed, or duplicate `Authorization` headers — constant-time
   compared — all get the uniform `401` `unauthorized` envelope plus
   `WWW-Authenticate: Bearer` and send nothing, oversized bodies
   included. `GET /up` stays public. Any malformed `[auth]` (mode,
   missing/unknown keys, unreadable/invalid token file) fails startup
   closed.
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
   `accepted`/`rejected`/`unknown` results. Auth failures are the one
   uniform extra row: `401 unauthorized` + `WWW-Authenticate: Bearer`.
   Never echo configured URLs, header values, bearer tokens, downstream
   bodies, config-file contents (including TOML parse errors), or
   secret-file paths/contents in responses, logs, `Debug` output, or
   error messages — `DestinationConfig`, `ServerConfig`, and the token
   types redact in `Debug`.
6. **Bounded everything.** Request ≤16 KiB (1 MiB transport cap before
   that, enforced by the handler after the auth gate), destinations
   1–16, per-send timeout and concurrency from validated delivery
   config, bounded headers per destination. Startup secret files
   (`token_file`, `url_file`, `header_files`) are bounded, regular,
   UTF-8 files ≤4 KiB, read once at startup relative to the config
   directory, with exactly one trailing LF/CRLF stripped and any other
   control characters rejected; resolved values are revalidated like
   inline ones, header-name conflicts (inline vs file, or within either
   source) are rejected case-insensitively, and `parse_config_str`
   rejects file references outright. Rotation is by restart only.
7. **Public repo hygiene.** Zero real hostnames, IPs (beyond loopback
   fixture literals), tokens, or home paths in source, tests, fixtures,
   or docs. The sample config uses fake loopback endpoints, a fake
   header token, and commented-out file-reference examples with
   synthetic paths only; real config (`vaelsend.toml`) and real secret
   files (e.g. under the git-ignored `secrets/`) must never be committed.
   Tests use synthetic tokens in temporary directories only.
8. **Docs ship with schema changes.** Any change to request fields,
   variant schemas/limits, preference lists, config keys (including
   `[auth]` and `*_file` references), or error codes updates the root
   README tables and the relevant doc comments in the same change.
