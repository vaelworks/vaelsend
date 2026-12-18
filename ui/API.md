# VaelSend Admin API — server handoff contract

Same-origin base: **`/v1/admin`**. The admin SPA is served static from `ui/build`
(same origin), so the server must route `/v1/admin/*` to the admin handlers and
never swallow those paths into the SPA fallback. All JSON is **snake_case**.
List endpoints return **`{ "items": [...] }`**. Timestamps are RFC 3339 strings.

## AuthN / AuthZ

- **Bearer in memory only.** The SPA sends `Authorization: Bearer <token>` from
  in-memory state. No cookies, no `localStorage`/`sessionStorage`, no token in
  the URL. The server should accept the header only; the UI never persists it.
- `GET /session` resolves the bearer to an actor and role:

  ```http
  GET /v1/admin/session
  Authorization: Bearer <token>

  200 OK
  { "actor": "ops-lead@local", "role": "operator" }   // role ∈ viewer | operator | admin
  ```

- **Roles:** `viewer` reads everything · `operator` may also
  `POST /queue/{id}/replay` · `admin` may also `PUT` providers, destinations,
  templates, retention. The server must enforce this; the UI only mirrors it
  (disabled buttons with an explanatory note).
- Errors never echo bearer tokens, configured URLs, header values, downstream
  bodies, or config contents:

  ```http
  401 Unauthorized
  { "error": { "code": "unauthorized", "message": "Invalid or missing bearer token." } }

  403 Forbidden
  { "error": { "code": "forbidden", "message": "This role cannot perform that action." } }
  ```

## Endpoints

| Method & path                      | Role     | Response shape                           |
| ---------------------------------- | -------- | ---------------------------------------- |
| `GET /v1/admin/session`            | any      | `AdminSession`                           |
| `GET /v1/admin/history`            | any      | `{ items: HistoryItem[] }`, newest first |
| `GET /v1/admin/queue`              | any      | `{ items: QueueItem[] }`                 |
| `GET /v1/admin/providers`          | any      | `{ items: Provider[] }`                  |
| `GET /v1/admin/destinations`       | any      | `{ items: Destination[] }`               |
| `GET /v1/admin/templates`          | any      | `{ items: Template[] }`                  |
| `GET /v1/admin/retention`          | any      | `RetentionConfig`                        |
| `GET /v1/admin/audit`              | any      | `{ items: AuditItem[] }`, newest first   |
| `POST /v1/admin/queue/{id}/replay` | operator | `ReplayResult` (202 or 200)              |
| `PUT /v1/admin/providers/{id}`     | admin    | updated `Provider`                       |
| `PUT /v1/admin/destinations/{id}`  | admin    | updated `Destination`                    |
| `PUT /v1/admin/templates/{id}`     | admin    | updated `Template`                       |
| `PUT /v1/admin/retention`          | admin    | updated `RetentionConfig`                |

Analytics: the Overview chart is **derived by the UI from `GET /history`**
(hourly buckets of `created_at` × `status`). No separate analytics endpoint is
required. In simulation mode the same derivation runs over fixture history and
the UI labels it "Simulated analytics".

## Response examples

```json
// GET /v1/admin/history → 200
{ "items": [
  {
    "id": "hist-9042",
    "created_at": "2026-12-18T09:31:00Z",
    "destination": "ops-alerts",
    "destination_kind": "slack",
    "title": "Deploy finished — Build 42 is live",
    "severity": "info",
    "status": "accepted",
    "selected_format": "card",
    "http_status": 200,
    "tags": ["prod", "ci"],
    "attempts": 1,
    "timeline": [
      { "at": "2026-12-18T09:31:00Z", "event": "queued", "detail": "Validated and accepted for delivery" },
      { "at": "2026-12-18T09:31:01Z", "event": "sent", "detail": "Handed to the destination driver" },
      { "at": "2026-12-18T09:31:02Z", "event": "accepted", "detail": "Destination answered 2xx" }
    ]
  }
] }

// GET /v1/admin/queue → 200
{ "items": [
  {
    "id": "queue-311",
    "destination": "eng-deploys",
    "destination_kind": "teams",
    "title": "Queue depth rising on workers",
    "severity": "warning",
    "enqueued_at": "2026-12-18T09:05:00Z",
    "attempts": 0,
    "status": "queued"
  },
  {
    "id": "queue-310",
    "destination": "ops-alerts",
    "destination_kind": "slack",
    "title": "Disk above 85% on build host",
    "severity": "warning",
    "enqueued_at": "2026-12-18T07:37:00Z",
    "attempts": 2,
    "next_retry_at": "2026-12-18T09:55:00Z",
    "status": "retrying",
    "error_code": "timeout"
  }
] }

// GET /v1/admin/providers → 200
{ "items": [
  {
    "id": "prov-slack-ops",
    "name": "Slack — operations",
    "kind": "slack",
    "credential_ref": "vault:providers/slack-ops",
    "enabled": true,
    "updated_at": "2026-12-15T08:00:00Z"
  }
] }

// GET /v1/admin/destinations → 200
{ "items": [
  {
    "id": "dest-ops-alerts",
    "name": "ops-alerts",
    "kind": "slack",
    "provider_id": "prov-slack-ops",
    "routing_ref": "vault:destinations/ops-alerts",
    "enabled": true,
    "updated_at": "2026-12-17T08:00:00Z"
  }
] }

// GET /v1/admin/templates → 200
{ "items": [
  {
    "id": "tpl-deploy",
    "name": "Deploy finished",
    "format": "card",
    "body": "Build {{build}} is live in {{environment}}.\nSeverity: {{severity}}",
    "variables": ["build", "environment", "severity"],
    "updated_at": "2026-12-17T13:00:00Z"
  }
] }

// GET /v1/admin/retention → 200
{
  "history_retention_days": 30,
  "audit_retention_days": 180,
  "archive_enabled": true,
  "archive_ref": "vault:archives/vaelsend-history",
  "updated_at": "2026-12-16T07:00:00Z"
}

// GET /v1/admin/audit → 200
{ "items": [
  {
    "id": "audit-771",
    "at": "2026-12-18T08:53:00Z",
    "actor": "ops-lead@local",
    "role": "operator",
    "action": "queue.replay",
    "target": "queue-308",
    "detail": "Manual replay confirmed by operator"
  }
] }
```

Field enums: `status` ∈ `accepted | rejected | unknown | queued` (queue items:
`queued | retrying | held`) · `severity` ∈ `info | warning | error | critical` ·
`destination_kind` / provider `kind` ∈ `webhook | slack | teams | discord` ·
template `format` ∈ `text | markdown | card | message`.

## Request examples

Replay (operator+) — no request body required:

```http
POST /v1/admin/queue/queue-310/replay
Authorization: Bearer <token>

202 Accepted
{ "queue_id": "queue-310", "status": "queued", "enqueued_at": "2026-12-18T09:40:00Z" }
```

Updates (admin) — full replace; `id` is in the path, never in the body.
**Named references only:** `credential_ref`, `routing_ref`, and `archive_ref`
are names (for example `vault:providers/slack-ops`). The server must reject
values that look like URLs or raw secrets, and must never return a URL, header
value, or secret in any admin response.

```http
PUT /v1/admin/providers/prov-slack-ops
Content-Type: application/json
Authorization: Bearer <token>

{
  "name": "Slack — operations",
  "kind": "slack",
  "credential_ref": "vault:providers/slack-ops",
  "enabled": true
}
→ 200 { "id": "prov-slack-ops", ...same fields..., "updated_at": "2026-12-18T09:41:00Z" }

PUT /v1/admin/destinations/dest-ops-alerts
{ "name": "ops-alerts", "kind": "slack", "provider_id": "prov-slack-ops",
  "routing_ref": "vault:destinations/ops-alerts", "enabled": true }
→ 200 updated Destination

PUT /v1/admin/templates/tpl-deploy
{ "name": "Deploy finished", "format": "card",
  "body": "Build {{build}} is live in {{environment}}.\nSeverity: {{severity}}",
  "variables": ["build", "environment", "severity"] }
→ 200 updated Template   // "subject" is optional

PUT /v1/admin/retention
{ "history_retention_days": 30, "audit_retention_days": 180,
  "archive_enabled": true, "archive_ref": "vault:archives/vaelsend-history" }
→ 200 updated RetentionConfig
```

Validation failures use the envelope
`{ "error": { "code": "...", "message": "...", "field": "..."? } }` with the
matching HTTP status (400 validation, 401 unauthenticated, 403 forbidden,
404 unknown id, 409 conflict). Unknown queue/provider/destination/template ids
on `POST`/`PUT` return `404` with `code: "not_found"`.

## Client mapping

`src/lib/api/types.ts` is the typed mirror of this contract;
`src/lib/api/adminClient.ts` implements it for both modes. Simulation mode
(`FixtureAdminServer`) implements the same semantics in memory and is entered
**only** by explicit operator choice — a live-mode failure throws and is shown
in the UI; fixtures are never substituted automatically.
