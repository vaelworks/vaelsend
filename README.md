# VaelSend

![VaelSend](https://raw.githubusercontent.com/neotales/brand/main/assets/logo.png)

Local-trust notification relay: one strict `POST /v1/notifications` fans a
notification out to operator-preconfigured destinations — generic webhooks,
Slack, Microsoft Teams, and Discord — over a `laravel-rust` application
bound to loopback only.

VaelSend is a first slice. It answers one question well: *given a validated
notification in one of several typed formats, make at most one delivery
attempt per named destination per batch (no delivery guarantee) using its
best supported representation, and report per-destination outcomes honestly.*
Callers authenticate with optional bearer credentials (see
[Authentication](#authentication)): named per-application identities with
roles, scopes, and destination allowlists when the operator configures
them, a single legacy bearer token, or — absent any `[auth]` table — the
historical local-trust model.

## Trust model (read this first)

- **Loopback only.** The server refuses any non-loopback bind address
  (config file, `--bind`, and `VAELSEND_BIND` are all validated). It is
  meant to be reached by local processes on the same machine.
- **Optional bearer authentication in three modes; local trust
  otherwise.** With no `[auth]` table, anyone who can connect to the
  loopback port can send to every configured destination — the documented
  local-trust boundary: do not port-forward, proxy, or tunnel this port
  to a network you do not fully trust. With `[auth] mode = "bearer"` (one
  token from a `token_file`, optionally with `expires_at`/`revoked`),
  every `POST /v1/notifications` must carry exactly one well-formed
  `Authorization: Bearer <token>` header; that token authenticates as a
  *sender-only* legacy actor (all configured destinations, never history
  or admin — a legacy token is never accidentally an administrator). With
  `[auth] mode = "applications"`, named application identities each
  authenticate with their own credentials (several overlapping
  credentials per application for rotation; each may expire or be
  revoked), and act within their role's scopes and destination allowlist
  only. The gate runs before the body is read — including for oversized
  bodies, which get `401`, not `413` — and absent, wrong, malformed,
  duplicate, expired, or revoked credentials all receive the same `401`
  envelope with a `WWW-Authenticate: Bearer` challenge and cause zero
  sends. An authenticated actor that lacks the `send` scope, or that
  names a destination outside its allowlist, gets `403` instead, also
  sending nothing. `GET /up` stays public. Credentials are compared in
  constant time, loaded once at startup, and rotated by replacing the
  secret and restarting the server. Authentication never relaxes the
  loopback bind rule.
- **No caller-supplied URLs.** Requests name destinations; the operator's
  config file supplies URLs and static headers. Unknown destination names
  are rejected before anything is sent.
- **Secrets stay out of logs, errors, and `Debug` output.** Configured
  URLs, header values (webhook tokens), and the bearer token are never
  logged or echoed in responses — including in `Debug` formatting and
  startup errors, which name neither secret values nor the file paths
  they came from; downstream response bodies are never echoed either.
  Destination URL/header values and the bearer token can live in
  separate startup-only files (`url_file`, `header_files`, `token_file`)
  instead of the TOML; see [Configuration](#configuration). Keep the real
  config (`vaelsend.toml`) and any real secret files out of git — they are
  git-ignored; only `config.example.toml` (fake local endpoints, with
  commented file-reference examples) is committed.
- **No redirects, no retries.** The delivery client never follows
  redirects (a `3xx` is a `rejected` result), and implicit transport
  retries are explicitly disabled (`reqwest::retry::never()`): one batch
  makes at most one attempt per destination. **Duplicate risk:** if a
  caller retries a batch whose outcome it did not see (for example after
  an `unknown`/timeout result, where delivery may already have happened),
  destinations can receive duplicates. Callers that need deduplication
  must use idempotency keys at their destinations — VaelSend does not
  add any.

## Quick start

```bash
# Terminal 1: fake local receivers on 127.0.0.1:18081 (/ok, /fail, /slow, …)
cargo run -p vaelsend-server --example fixture_receiver

# Terminal 2: the server, using the sample config (fake local endpoints)
cargo run -p vaelsend-server -- --config config.example.toml

# Terminal 3: partial-failure example — HTTP 200, first accepted, second rejected
curl -s http://127.0.0.1:8080/v1/notifications \
  -H 'content-type: application/json' \
  -d '{"title":"Deploy finished","body":"Build 42 is live.",
       "destinations":["local-webhook","local-broken"],
       "severity":"warning","tags":["prod","ci"]}'
```

Expected shape (status `200` even though one delivery failed):

```json
{"results":[
  {"destination":"local-webhook","kind":"webhook","status":"accepted","selected_format":"text","http_status":200},
  {"destination":"local-broken","kind":"webhook","status":"rejected","selected_format":"text","http_status":500}
]}
```

The same call as a runnable example binary:

```bash
cargo run -p vaelsend-server --example send_notification -- --severity warning --tags prod,ci
```

Health check: `GET /up` (Laravel health route, `200` once serving; public
even when bearer auth is enabled). The sample config above has no `[auth]`
table, so no credential is needed; with bearer auth enabled, add
`-H 'Authorization: Bearer <token>'` to the `curl` or the call is rejected
`401` before the body is examined. The example binary never takes a token
on argv: pass `--bearer-token-file PATH` (or set
`$VAELSEND_BEARER_TOKEN_FILE`) and it reads the credential from that file.

## API: `POST /v1/notifications`

One JSON object, at most **16,384 bytes**. Unknown fields anywhere
(outside arbitrary-JSON payloads, below) are rejected. Explicit `null`
for any known field is rejected — omit the field instead. Every supplied
variant is validated even if a destination does not select it.

### Authentication

Only when the operator configures credentials (`mode = "bearer"` or
`mode = "applications"`, see [Configuration](#configuration)):

- Send exactly one header: `Authorization: Bearer <token>` — scheme
  case-insensitive, exactly one space, then the token with no other
  words. Duplicate `Authorization` headers are rejected even if one
  carries the right token.
- The token is checked in constant time, before the body is read, the
  content type is examined, or anything is parsed or sent. Absent,
  wrong, malformed, duplicate, expired, and revoked credentials all get
  the identical response — `401` with
  `{"error":{"code":"unauthorized","message":"unauthorized"}}` and a
  `WWW-Authenticate: Bearer` header — including for oversized bodies
  (which would otherwise be `413`). Zero sends happen. (Which of those
  it was is recorded only in the audit event, never on the wire.)
- Authentication success yields an *actor*: a named application identity
  with a role and effective scopes. Authorization then distinguishes
  `403` from `401`:
  - An actor without the `send` scope gets `403`
    (`{"error":{"code":"forbidden","message":"forbidden"}}`, no
    challenge header) at the same before-the-body point.
  - An actor with `send` that names a destination outside its
    per-application allowlist gets the same `403` after strict parsing
    but before format preflight or any dispatch — zero sends, including
    to allowlisted destinations in the same batch. Roles do not bypass
    allowlists (an `admin` identity is still confined to its list).
- `GET /up` never requires a credential.

Roles and scopes (applications mode) — a role is an identity class, a
scope is the permission an endpoint actually checks:

| Role | Default scopes | Can send? |
|---|---|---|
| `sender` | `send` | yes, allowlist only |
| `viewer` | `history` | no (`403`) |
| `operator` | `send`, `history` | yes, allowlist only |
| `admin` | `send`, `history`, `admin` | yes, allowlist only |

An application may list explicit `scopes`, which then apply *exactly*
(a restricted `admin` without the `admin` scope does not pass an admin
guard — there is no accidental administrator). The legacy bearer token
and local trust both authenticate as sender-class actors with only the
`send` scope: usable here, refused by history/admin guards. Library
callers reuse the same core: `AuthConfig::authenticate_at` /
`authorize_token` return the `Actor`, and `Actor::require_scope` /
`require_admin` are the guards future history/admin (including async)
endpoints should call.

With no `[auth]` table there is no gate and no header is examined
(local trust, as before).

### Admin API (`/v1/admin`)

Same-origin JSON endpoints for the admin console, all snake_case with
`{ "items": [...] }` list envelopes and the same error envelope shape
(admin errors use the console contract's messages, e.g. `401`
`"Invalid or missing bearer token."`):

- `GET /v1/admin/session` → `{actor, role}` (`role` ∈
  `viewer|operator|admin`) reporting the actor's **effective** role:
  a restricted admin (no `admin` scope) reports as `operator`, so the
  console never shows edit controls the server would refuse, and an
  actor with no read capability has no session (`403`); `GET .../history`, `.../queue`,
  `.../providers`, `.../destinations`, `.../templates`, `.../retention`,
  `.../audit`; `POST .../queue/{id}/replay` → `202 {queue_id, status,
  enqueued_at}`; `PUT .../providers/{id}`, `.../destinations/{id}`,
  `.../templates/{id}`, `.../retention` (full replace, id in path).
- Authorization is server-side and role **and** scope based: reads
  require a viewer/operator/admin role plus the `history` scope;
  replay requires operator+ plus `history` and an allowlisted
  destination; edits require the `admin` role **and** `admin` scope.
  Sender applications, the legacy bearer token, and local trust are
  refused (`403`) everywhere in the admin API, `session` included.
  Library guards are `Actor::require_scope` / `require_admin`.
- Reads are actor-scoped and bounded: non-admin actors see only their
  allowlisted destinations' history/queue/destinations, providers
  referenced by visible destinations, and their own/destination-related
  audit records; explicit admins (role + scope) read wide.
  `?limit=` (1–500, default 100) and `?offset=` bound every list;
  unknown/duplicate query parameters are `400`.
- `PUT` bodies are strict JSON (≤64 KiB, `application/json`, no
  duplicate keys, no unknown fields, no explicit `null`s). Providers,
  destinations, and retention reference secrets **by name only**
  (`credential_ref`/`routing_ref`/`archive_ref` such as
  `vault:destinations/ops-alerts`): URLs, raw-secret shapes, and
  traversal are `400`s, and no URL/header/secret is ever returned.
  Templates validate placeholders (`{{name}}` balanced, declared
  `variables` exactly matching body+subject) and refuse script content.
  Unknown ids are `404 not_found`; conflicts are `409`.
- Every admin response is `Cache-Control: no-store`, sets no cookies,
  and grants no CORS headers (same-origin only — deploy the console
  behind the same-origin proxy; the preview nginx allowlist already
  routes exactly these paths). The bearer token travels only in the
  `Authorization` header.
- Data comes from a typed `AdminStore` (see [Configuration](#configuration)):
  the binary wires the durable ledger adapter whenever `[storage]` is
  enabled; without storage every admin endpoint fails closed with
  `503 admin_store_unavailable` after auth. Successful mutations are
  recorded as audit records inside the store call. Persisted
  provider/destination `enabled` flags are enforced before sync
  sends, async enqueue, failover, worker dispatch, and replay — a
  disabled destination is never sent to and never fails over.

### Fields

| Field | Required | Schema / limits |
|---|---|---|
| `destinations` | yes | Array of 1–16 distinct, non-blank preconfigured destination names. Order is preserved in results. |
| `title` + `body` | paired, optional | The legacy text fallback. Provide **both or neither**, each non-blank: `title` ≤ 200 chars (no control chars), `body` ≤ 4,000 chars (control chars other than `\n \r \t` rejected). |
| `severity` | no | `info` (default), `warning`, `error`, or `critical`. |
| `tags` | no | Array ≤ 8 distinct tags; each trimmed, non-blank, ≤ 32 chars, no control chars. |
| `markdown` | one content source required overall | Non-blank string ≤ 8,000 chars (`\n \r \t` allowed). |
| `html` | optional | Non-blank string ≤ 16,000 chars. Validated and carried, but **no built-in driver supports it yet** (future email driver). |
| `card` | optional | Object `{"title": non-blank ≤200, "text": non-blank ≤4,000, "facts"?: [{"name": non-blank trimmed ≤64 distinct, "value": non-blank ≤256}] ≤8}`. Unknown keys rejected. |
| `message` | optional | Object with at least one of: `text` (non-blank ≤4,000), `blocks` (array ≤8 of arbitrary JSON), `embeds` (array ≤8 of arbitrary JSON). Unknown keys rejected; the contents of `blocks`/`embeds` are arbitrary JSON bounded by depth ≤8 and ≤256 nodes. |
| `email` | optional | Object `{"subject": non-blank ≤200, "text"?: non-blank ≤4,000, "html"?: non-blank ≤16,000}` with at least one of `text`/`html`. **No built-in driver supports it yet.** |
| `push` | optional | Object `{"title": non-blank ≤128, "body": non-blank ≤4,000}`. **No built-in driver supports it yet.** |
| `webhook` | optional | Object with exactly one key, `payload`: a JSON **object** of arbitrary content (depth ≤8, ≤256 nodes; `null`s allowed inside). Sent **verbatim** to generic-webhook destinations — no envelope is added and nothing in it can override destination URL/headers (transport overrides such as extra keys next to `payload` are rejected). |

At least one content source is required: the `title`/`body` pair **or**
at least one variant (variants-only requests are valid and common).
Bodies over a 1 MiB transport cap are also rejected `413` before parsing;
the 16 KiB notification bound is the `payload_too_large` contract below.

### Format selection (per destination, deterministic)

Each driver publishes a preference list (`text` always last). For every
destination, VaelSend selects the first preferred format the request
supplies **and** the driver can represent without dropping content. If a
driver can carry only part of a format (see `message` below), that format
is skipped for that destination and the next preference is tried. Every
result reports `selected_format`. Variants not selected for a destination
are not sent to it — that is the point of supplying alternatives — and
`selected_format` says exactly what was used. Nothing is silently
converted or dropped within a selected format.

Representability also enforces **provider limits on generated fields** —
never by truncating, always by skipping to the next preference or failing
preflight (`can_represent` in `vaelsend-core`):

- **Slack** (Block Kit): header text ≤150 chars (so a `card` title over
  150 chars is not representable as Slack `card`), section text ≤3,000,
  section field text ≤2,000 with ≤10 fields, ≤50 blocks per message.
- **Discord**: `content` ≤2,000 chars (applies to `markdown`, message
  `text`, and the generated legacy labelled text), ≤10 embeds with
  title ≤256 / description ≤4,096 / ≤25 fields (`name` ≤256, `value`
  ≤1,024) / footer ≤2,048 / author ≤256, and ≤6,000 total embed chars.
- **Teams**: the legacy `MessageCard` reference publishes no per-field
  character limits, so the variant bounds themselves are the binding
  generated-payload limits there.

Duplicate JSON object keys are rejected (`invalid_json`) at any depth —
including inside `webhook.payload` and `message.blocks`/`embeds` —
detected from the raw bytes before any JSON value parsing can overwrite
an earlier value.

| Driver kind | Preference order | Payload per format |
|---|---|---|
| `webhook` (generic) | `webhook` → `text` | `webhook.payload` verbatim; else legacy envelope `{"title","body","text","severity","tags"}` |
| `slack` | `message` → `card` → `markdown` → `text` | `message`: native `{"text","blocks"}` object (not representable if it carries `embeds`); `card`: Block Kit header/section/facts blocks + text fallback; `markdown`: verbatim `text`; `text`: `"[SEVERITY] title\nbody\nTags: …"` |
| `discord` | `message` → `card` → `markdown` → `text` | `message`: native `{"content","embeds"}` object (not representable if it carries `blocks`); `card`: one embed from the card (+ fact fields); `markdown`: verbatim `content`; `text`: labelled `content` + one embed |
| `teams` | `card` → `markdown` → `text` | `card`: MessageCard from the card; `markdown`: verbatim section text (first line reused as summary); `text`: MessageCard from title/body. `message` is not supported (Teams' native shape is the card). |

`html`, `email`, and `push` are claimed by **no** built-in driver. They
validate strictly now so future email/push driver kinds can select them
without a wire-format change; today, a request whose only content they
are is rejected as incompatible (below) rather than converted.

**Preflight:** format selection runs for the whole batch before any send.
The first destination (in request order) that cannot represent any
supplied format rejects the entire batch with `422
incompatible_destination` and **zero** requests are made.

Variants-only example (no `title`/`body`):

```bash
curl -s http://127.0.0.1:8080/v1/notifications \
  -H 'content-type: application/json' \
  -d '{"destinations":["local-slack","local-teams"],
       "card":{"title":"Build 42","text":"Live.","facts":[{"name":"Region","value":"eu"}]},
       "severity":"error"}'
# slack selects "card" (Block Kit), teams selects "card" (MessageCard)
```

### Responses

Completed batch — always `200`, even if every delivery failed:

```json
{"results":[
  {"destination":"local-webhook","kind":"webhook","status":"accepted","selected_format":"webhook","http_status":200},
  {"destination":"local-slow","kind":"webhook","status":"unknown","selected_format":"text","error_code":"timeout"}
]}
```

- `status: "accepted"` — destination answered 2xx (`http_status` set).
- `status: "rejected"` — destination answered non-2xx, redirects
  included (`http_status` set; the downstream body is never echoed).
- `status: "unknown"` — timeout (`error_code: "timeout"`) or transport
  failure (`"transport"`): delivery may or may not have happened.
  Exactly-once semantics are impossible here; see duplicate risk above.

Validation/preflight failure — stable envelope, nothing is sent:

```json
{"error":{"code":"unknown_destination","message":"destinations contains a name that is not configured","field":"destinations","destination":"nope"}}
```

| `code` | HTTP | Meaning |
|---|---|---|
| `unauthorized` | 401 | Bearer auth is enabled and the `Authorization` header is absent, wrong, malformed, or duplicated — or the token matches an expired or revoked credential. Uniform envelope plus `WWW-Authenticate: Bearer`; checked before the body, so it wins over every row below; nothing is sent |
| `forbidden` | 403 | Authenticated, but the actor lacks the `send` scope (checked before the body) or named a destination outside its per-application allowlist (checked after strict parsing, before preflight/dispatch). Uniform envelope, no challenge header; nothing is sent |
| `invalid_content_type` | 415 | `Content-Type` is not `application/json` |
| `payload_too_large` | 413 | Body over 16 KiB (or the 1 MiB transport cap) |
| `invalid_json` | 400 | Malformed JSON, non-object body, duplicate keys, trailing data |
| `invalid_type` | 400 | A field has the wrong JSON type |
| `unknown_field` | 400 | Unknown field (top level or inside a variant object); `field` names it |
| `validation_failed` | 422 | Blank/oversized text, unpaired or missing content, bad severity/tags, explicit `null`, variant schema/limit violations; `field` names it |
| `duplicate_destination` | 422 | Same destination name twice |
| `unknown_destination` | 422 | Name not in the operator config; `destination` names it |
| `incompatible_destination` | 422 | A destination cannot represent any supplied format (message lists supplied vs supported formats); `destination` names it |
| `rate_limited` | 429 | Durable mode only: a global/per-app/per-destination budget would overflow; `Retry-After` carries the delay; nothing is stored or sent |
| `idempotency_conflict` | 409 | Durable mode only: the `Idempotency-Key` was reused with a different request fingerprint |
| `circuit_open` | 503 | Durable mode only: a destination circuit breaker is open; `Retry-After` carries the delay |

Error messages never contain configured URLs, header values, bearer
tokens, downstream bodies, or other secrets.

### Durable storage (optional, `[storage]`)

With no `[storage]` table the server behaves exactly as above. With
`[storage] enabled = true` and `path = "<sqlite-file>"`, admission is
transactional through `vaelsend-ledger` (SQLite via `neotales-dbapi`):
the notification, per-destination deliveries, rate-budget charges, and
audit event commit together before any send, and each send happens
under a fenced lease (`validate_lease` immediately before network I/O;
no database transaction is ever held across a send). The sync wire
format and destination order are unchanged; an optional
`Idempotency-Key` header (app-scoped) makes retries replay the stored
result instead of re-sending, and conflicting reuse is a `409`.
Operator rate budgets (`[storage.rates]`: `global_limit`,
`app_limit`, `destination_limit`, each with `*_window_ms`; `0` disables)
reject whole batches with `429` + `Retry-After` before any send.

Two further endpoints exist when storage is enabled (they answer `503`
otherwise). `POST /v1/notifications/async` schedules an
encrypted-at-rest job (requires a named application actor with `send`;
`[storage] async_enabled = true` plus `key_file`/`key_id` resolved at
startup through the secret resolver) with body
`{"notification": {...}, "idempotency_key": "...", "scheduled_at_ms"?, "expires_at_ms"?, "failover"?}`;
per-request failover mappings additionally require the `admin` scope.
`GET /v1/notifications/{id}` (requires `history` scope; actor-scoped to
the owning application) returns the notification status plus ordered
deliveries and attempts. A background worker recovers expired leases at
startup and processes due jobs: it revalidates current actor
permissions and destination configuration before every send, retries
definitive rejections (429) with bounded jittered backoff only when
`retry_enabled` (provider `Retry-After` delta-seconds/HTTP-date values
captured by core are honoured — never retrying earlier than indicated;
holds beyond 7 days dead-letter instead of being clamped down), and fails over only to operator-approved, preflighted
targets when `failover_enabled` — never on ambiguous outcomes (5xx is
ambiguous by default here: recorded `unknown`, never auto-retried) and
never to destinations outside the actor's allowlist. Auth audit events
persist into the same ledger (`DurableAuditSink`); the binary wraps the
same shared ledger into the durable `AdminStore` adapter
(`build_*_with_durable_and_admin_store`) so `/v1/admin` history/queue/
settings/audit read the live ledger, and persisted provider/destination
`enabled` flags are enforced before sync admission, async enqueue,
failover planning, worker dispatch, and replay (a disabled destination
is refused with `422 destination_disabled` on the notification paths
and `403` on replay, and never fails over). With `[storage]` disabled
none of this exists and behaviour is exactly the legacy path.

**Maintenance (`[maintenance]`, operator-only).** Optional TOML table,
valid only with `[storage]` enabled: `enabled`, `prune_payloads_enabled`,
`archive_prune_enabled`, `archive_dir` (relative to the config file),
`interval_secs` (1–86400, default 3600), `batch_limit` (1–1000, default
100), `actor`. Any other setting while `enabled` is absent/false, or
`enabled = true` without storage, is a startup error. Precedence: these
TOML flags gate whether maintenance runs payload pruning and archive
deletion at all; the persisted admin retention settings (editable via
the admin API) gate archival itself (`archive_enabled`) and drive the
eligibility cutoff, floored by the ledger's metadata-retention minimum
age. The binary runs one pass at startup and then every
`interval_secs`, aborting the loop at shutdown; failures are logged by
static code and never stop the loop or the server.


## Configuration

```bash
vaelsend-server [--config PATH] [--bind 127.0.0.1:8080]
```

Resolution: `--config`, else `$VAELSEND_CONFIG`, else `./vaelsend.toml`
if present, else `./config.example.toml`. `--bind` / `$VAELSEND_BIND`
override the file `bind`. See [`config.example.toml`](config.example.toml)
for the annotated shape:

- `bind` — loopback `ip:port` only (default `127.0.0.1:8080`). Mandatory
  with or without auth; there is no option to widen it.
- `[delivery]` — `timeout_ms` (100–30,000; default 3,000) per send,
  `max_concurrency` (1–16; default 4) simultaneous sends per batch.
- `[auth]` — optional, in exactly one of two modes. Absent means local
  trust (no credential checked). Any other mode, fields from the wrong
  mode, a missing required field, or an unknown key is a startup error —
  the server fails closed rather than starting unauthenticated. There is
  no inline-token setting in either mode; tokens come only from secret
  references (see the file rules below) and must be non-empty visible
  ASCII with no spaces or controls.
  - `mode = "bearer"` (legacy single token): `token_file`, plus optional
    `expires_at` (RFC 3339 instant; the credential is invalid at and
    after it) and `revoked = true`. Authenticates as the sender-only
    `legacy-bearer` actor for all configured destinations — never
    history/admin.
  - `mode = "applications"`: named identities, 1–64 applications, each
    `[[auth.applications]]` with `id` (unique), `role`
    (`sender`/`viewer`/`operator`/`admin`), optional `scopes` (exact
    subset of `send`/`history`/`admin`; omitted means the role's
    defaults from the table above), a required `destinations` allowlist
    (may be empty to allow none; every name must be a configured
    destination, duplicates rejected), and 1–8
    `[[auth.applications.credentials]]`, each with a `token_file` plus
    optional `expires_at`/`revoked` as above. Multiple credentials per
    application overlap during rotation; no two credentials anywhere may
    share a token value. A revoked credential never authenticates
    (presenting its token is a `401`, like an expired one) and an expired
    one stops authenticating at its instant — both take effect on the
    restart that reloads the config.
- `[[destinations]]` — `name`, `kind`
  (`webhook`/`generic`, `slack`, `teams`, `discord`), and exactly one of
  `url` (inline) or `url_file` (path). Optional static headers come from
  `[destinations.headers]` (inline values), `[destinations.header_files]`
  (a map of header name to file path), or both together (≤8 after
  resolution). Names are 1–64 chars of lowercase letters, digits, `-`,
  `_`. Plain `http` URLs are allowed only for loopback hosts; remote
  destinations must use `https` so header tokens are never sent in
  cleartext by accident. URLs with credentials or fragments are
  rejected. 1–256 destinations, unique names.

Conflicts and revalidation for file-sourced values: specifying both
`url` and `url_file` is a startup error, as is any header name supplied
twice — including once inline and once via `header_files`, or twice
within either source — when the names differ only by letter case (HTTP
header names are case-insensitive). Resolved URLs and headers are
revalidated by exactly the same rules as inline ones, after resolution.

**Secret reference rules** (for every `token_file`, `url_file`, and
`header_files` entry): references are resolved once at startup through
a replaceable `SecretReferenceResolver` (`load_config_with_resolver` /
`parse_config_str_with_resolver` accept a caller-supplied one; the
config layer discards resolver error details and fails startup with a
static message). The default composite resolver dispatches as follows:
a plain path resolves relative to the config file's directory
(absolute paths are used as-is), not the process working directory;
a `vaelkeep:<name>` reference resolves under the operator-projected
mount `<config-dir>/vaelkeep/<name>` — that is how `VaelKeep`-held
secrets arrive, projected as files by the operator's deployment
tooling. No `VaelKeep` (or any other remote) API is called or assumed;
a future remote source would implement the same resolver interface.
Mount names cannot escape the mount (`..`, absolute, or backslash
forms are rejected), and containment is enforced on the *opened file*:
the canonicalized target must stay under the canonicalized mount root
and the opened handle is revalidated against the mount before reading
(Linux: `/proc/self/fd` target; other Unix: device/inode identity), so
projected symlinks resolving *inside* the mount work while any symlink
escape — final or intermediate — fails closed. File-backed resolution
requires a regular UTF-8 file of at most 4,096 bytes whose contents
have exactly one trailing LF or CRLF stripped (editors add one; a
second newline, a bare CR, a tab, or any other control character — or
an empty file — is rejected). On Unix, secret files are opened
`O_RDONLY|O_NONBLOCK` and the opened handle must prove a regular file
before anything is read, so a FIFO/device at a secret path is rejected
promptly instead of blocking in `open(2)`; on non-Unix targets the
open follows the platform's behaviour for special files (supported
deployment is Unix/Linux).
Unreadable, non-regular, oversized, non-UTF-8, or invalid secrets are
startup errors whose messages name neither the reference nor the
contents. `parse_config_str` has no resolver and rejects every file
reference. Because resolution happens once at startup, **rotation and
revocation mean replacing the secret/config and restarting the
server**; running processes keep the values they loaded. Protect the
files like the secrets they are (owner-only permissions, outside git;
the sample paths under `secrets/` are git-ignored).

**Audit.** The server emits sanitized audit events (`vaelsend_server::AuditEvent`)
through an `AuditSink`: credential lifecycle at startup (loaded /
expired / revoked per credential) and, per request, authentication
success/failure (with the failure category: missing, malformed,
duplicate, unknown, expired, revoked), scope denials, and allowlist
denials. Events contain application ids, roles, scopes, failure
categories, configured destination names, and expiry instants only —
never tokens, header values, paths, URLs, or bodies. The default sink
logs them as structured `tracing` events; a ledger integration
implements `AuditSink` and passes it to `build_application_with_audit`
/ `build_router_with_audit`.

**Admin store.** `/v1/admin` data (history/queue projections,
provider/destination/template/retention records, operational audit
trail) lives behind the typed `AdminStore` interface
(`vaelsend_server::AdminStore`, records in `admin_store`), implemented
durably by `LedgerAdminStore` (`vaelsend_server::ledger_admin`): history,
queue, timelines, and replay come from `vaelsend-ledger` APIs (replay is
the ledger's audited dead-letter replay — `unknown` deliveries must be
reconciled first, never replayed, and sync rows have no payload to
replay); settings persist in SQLite `vs_admin_*` tables on the shared
ledger pool (own migration), seeded from the operator's TOML
destinations (names/kinds only) plus one editable sample template
(`Sample: Deploy finished` — clearly labelled starter content, not real
data; pre-existing unmodified sample rows are relabelled on
construction) and disabled-by-default retention, with each mutation and
its audit record committed atomically. Protected references map to preconfigured names
(destination names are operator-configured only; credential/routing
refs are tied to the seeded provider/destination names). Construct it
from a shared `Ledger` via `LedgerAdminStore::new` /
`from_ledger_and_destinations` and wire it with
`build_*_with_admin_store`; the shipped binary wires it (via
`build_*_with_durable_and_admin_store`) whenever `[storage]` is enabled,
and its admin endpoints fail closed with `503 admin_store_unavailable`
when storage is disabled. Enabled-state
(`destination_enabled`/`provider_enabled`) and retention reads are
exposed on the adapter for that runtime wiring. Tests exercise the
contract against both a synthetic in-memory store and the real
SQLite-backed adapter (including restart persistence).

**Maintenance.** `vaelsend_server::Maintenance` (new `maintenance`
module) is the bounded, opt-in retention API the binary calls once at
startup and then periodically when `[maintenance]` is enabled in TOML
(operator-only flags; see below) — it owns no dispatcher. Construction takes the shared
`Ledger`, the `AdminStore` (for persisted retention settings), and a
`MaintenanceConfig` that disables everything by default: a master
switch, a separate payload-prune opt-in, and a separate archive-prune
(deletion) opt-in, plus the operator-selected archive directory (the
only source of archive paths; per-run callers cannot supply paths) and
a batch limit (≤1000). A run reads the persisted retention settings
first (failure aborts before any destructive action), optionally prunes
expired payloads (the ledger skips notifications with leased
deliveries, so active jobs never lose payloads), then — when archival
is enabled in settings and a directory is configured — exports a
metadata-only archive batch at a cutoff floored by both the persisted
retention days and the ledger's metadata-retention (idempotency)
minimum age, writes it under a stable digest-derived name via
temp-file + fsync + hard-link publish (never overwrites), verifies it
by bounded readback against its digest, and only then (with the prune
opt-in) exact-prunes the verified batch. Re-runs are idempotent;
corrupt pre-existing archives refuse the prune and are left untouched.

Sends are bounded-concurrency but results always follow request order.

## Architecture & layout

| Path | What it is |
|---|---|
| `crates/vaelsend-core` | Transport-independent domain logic: strict parsing/validation, destination/delivery config validation, per-kind drivers with preference lists, preflight + bounded dispatch. No HTTP server code. |
| `crates/vaelsend-ledger` | Durable delivery ledger over SQLite (via `neotales-dbapi` + migrations): transactional admission/idempotency/rate budgets, leased attempts, bounded retry/circuits/failover/dead letters, encrypted async payloads, audited manual replay and reconciliation, retention/archives, plus admin read/replay helpers (`admin_queries`). No HTTP or network I/O. |
| `apps/vaelsend-server` | The `laravel-rust` application: routing, middleware, container-registered dispatcher, auth config, audit sink, and admin store handle; the `POST /v1/notifications` handler (authentication to an actor and the `send`-scope check before the raw body is read, destination allowlist after strict parsing, before dispatch) and the `/v1/admin` handlers (role+scope authorization, actor-scoped bounded reads, audited replay/edits by named reference, backed by the typed `AdminStore` interface implemented durably by `ledger_admin::LedgerAdminStore` over the shared ledger — absent store fails closed); TOML config loading with startup-only secret resolution behind a replaceable resolver (local files and `VaelKeep` mounted references); loopback binary, loopback integration tests, and runnable examples. The workspace takes **no direct `axum` dependency** — handlers are Laravel handlers; `laravel::axum` is only the framework's re-export used for serving and the raw request type. |
| `config.example.toml` | Sample operator config with fake local fixture endpoints. |
| `eng/` | Repository gates (see `eng/README.md`). |

Alertmanager is a **separate future protocol**, not this API: an
Alertmanager webhook receiver has its own payload/dedup semantics and
will get its own adapter endpoint in a later slice, translated into
variants at that boundary. Nothing about `/v1/notifications` should be
assumed to be Alertmanager-compatible.

## Roadmap

Done in this slice: generic webhook (incl. verbatim `webhook.payload`),
Slack, Microsoft Teams, Discord; typed variants `markdown`, `card`,
`message` (+ validated `html`/`email`/`push` for future drivers);
loopback-only server; preflight format selection; optional bearer-token
caller authentication with file-backed secrets (`token_file`, `url_file`,
`header_files`); named application identities with overlapping credentials,
expiry/revocation, roles/scopes, and per-app destination allowlists;
replaceable secret resolvers (including `VaelKeep` mounted references);
sanitized audit events behind an `AuditSink` ledger interface; and the
`/v1/admin` API (session, actor-scoped history/queue/config/audit reads,
authorized replay, named-reference admin edits) behind a typed
`AdminStore` interface awaiting its durable ledger adapter, and the
optional `[storage]` durable runtime (transactional sync admission with
idempotency, encrypted async scheduling, background worker with bounded
retries/failover, durable auth audit sink).

Planned channels (each a future driver kind selecting existing variants
where honest): **email** (SMTP/SES — selects `email`/`html`), **push**
(Web Push/APNs/FCM — selects `push`), **SMS**, **Telegram**, **Matrix**,
**Mattermost / Rocket.Chat**, **Google Chat**, **ntfy / Gotify**,
**PagerDuty / Opsgenie-style incident creation**, **syslog / MQTT**
sinks. Also planned: the durable `AdminStore` ledger adapter (history/
queue/audit persistence behind the existing interface), and the separate
Alertmanager adapter protocol.

Not planned as silent conversions: a driver will only claim a format it
can carry without loss (hence `html` stays unclaimed until an email
driver exists).

## Development

```bash
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

Tests run entirely on loopback (ephemeral ports): raw-TCP fixture
receivers stand in for destinations and capture payloads; the real
server is served on an ephemeral loopback port. No live providers, no
secrets. See `AGENTS.md` for the invariants contributors must keep.

## License

MIT — see [LICENSE](LICENSE).
