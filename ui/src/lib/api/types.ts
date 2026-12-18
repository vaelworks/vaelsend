/**
 * Typed contract for the same-origin VaelSend admin API (`/v1/admin`).
 *
 * Wire format: snake_case JSON. List endpoints return `{ "items": [...] }`.
 * The bearer token is memory-only: it lives in {@link AdminClient} for the
 * page session and is never written to cookies or web storage. See
 * `ui/API.md` for the exact request/response examples the server must match.
 */

/** Role returned by `GET /v1/admin/session`. Viewer reads, operator replays, admin edits. */
export type AdminRole = "viewer" | "operator" | "admin";

/** `GET /v1/admin/session` response. */
export interface AdminSession {
  /** Human-readable actor identity (for example `ops-lead@local`). */
  actor: string;
  role: AdminRole;
}

/** Delivery outcome for one destination (`accepted` / `rejected` / `unknown` / `queued`). */
export type DeliveryStatus = "accepted" | "rejected" | "unknown" | "queued";

/** One step in a delivery timeline (drill-down for a history row). */
export interface TimelineEvent {
  /** RFC 3339 timestamp. */
  at: string;
  /** Short event label, for example `queued`, `sent`, `accepted`, `timeout`. */
  event: string;
  /** Optional human-readable detail. Never contains URLs, headers, or downstream bodies. */
  detail?: string;
}

/** One row of `GET /v1/admin/history` (`items`). */
export interface HistoryItem {
  id: string;
  /** RFC 3339 timestamp when the batch was received. */
  created_at: string;
  /** Named destination from operator config (never a URL). */
  destination: string;
  destination_kind: DestinationKind;
  /** Optional short title/preview of the notification. */
  title: string;
  severity: "info" | "warning" | "error" | "critical";
  status: DeliveryStatus;
  /** Format the driver selected for this destination, for example `text` or `card`. */
  selected_format: string;
  http_status?: number;
  error_code?: string;
  tags: string[];
  attempts: number;
  timeline: TimelineEvent[];
}

/** One row of `GET /v1/admin/queue` (`items`). */
export interface QueueItem {
  id: string;
  destination: string;
  destination_kind: DestinationKind;
  title: string;
  severity: HistoryItem["severity"];
  /** RFC 3339 timestamp when the item was enqueued. */
  enqueued_at: string;
  attempts: number;
  /** RFC 3339 next retry time, when scheduled. */
  next_retry_at?: string;
  status: "queued" | "retrying" | "held";
  error_code?: string;
}

/** Driver kind shared by providers and destinations. */
export type DestinationKind = "webhook" | "slack" | "teams" | "discord";

/** One row of `GET /v1/admin/providers` (`items`). Configuration by named reference only. */
export interface Provider {
  id: string;
  name: string;
  kind: DestinationKind;
  /**
   * Named reference to the credential material (for example
   * `vault:providers/slack-ops`). This is a name, never a secret value,
   * URL, or header value.
   */
  credential_ref: string;
  enabled: boolean;
  updated_at?: string;
}

/** `PUT /v1/admin/providers/{id}` request body (full replace; `id` comes from the path). */
export type UpdateProviderRequest = Omit<Provider, "id" | "updated_at">;

/** One row of `GET /v1/admin/destinations` (`items`). Named references only. */
export interface Destination {
  id: string;
  name: string;
  kind: DestinationKind;
  /** Provider id this destination routes through. */
  provider_id: string;
  /**
   * Named routing reference (for example `vault:destinations/ops-alerts`).
   * The actual URL/headers stay in operator config; the UI never sees them.
   */
  routing_ref: string;
  enabled: boolean;
  updated_at?: string;
}

/** `PUT /v1/admin/destinations/{id}` request body (full replace). */
export type UpdateDestinationRequest = Omit<Destination, "id" | "updated_at">;

/** Content format a template renders. */
export type TemplateFormat = "text" | "markdown" | "card" | "message";

/** One row of `GET /v1/admin/templates` (`items`). */
export interface Template {
  id: string;
  name: string;
  format: TemplateFormat;
  /** Optional subject line (email-style templates). */
  subject?: string;
  /** Template body with `{{variable}}` placeholders. Rendered escaped; never as HTML. */
  body: string;
  /** Variable names declared by the body, for example `["title", "severity"]`. */
  variables: string[];
  updated_at?: string;
}

/** `PUT /v1/admin/templates/{id}` request body (full replace). */
export type UpdateTemplateRequest = Omit<Template, "id" | "updated_at">;

/** `GET /v1/admin/retention` response and `PUT /v1/admin/retention` body. */
export interface RetentionConfig {
  history_retention_days: number;
  audit_retention_days: number;
  archive_enabled: boolean;
  /** Named archive reference (for example `vault:archives/vaelsend-history`). */
  archive_ref: string;
  updated_at?: string;
}

/** One row of `GET /v1/admin/audit` (`items`). */
export interface AuditItem {
  id: string;
  /** RFC 3339 timestamp. */
  at: string;
  actor: string;
  role: AdminRole;
  /** Action taken, for example `queue.replay` or `destination.update`. */
  action: string;
  /** Target resource id or name. */
  target: string;
  detail?: string;
}

/** `POST /v1/admin/queue/{id}/replay` response. */
export interface ReplayResult {
  /** Queue item id that was replayed. */
  queue_id: string;
  status: "queued";
  /** RFC 3339 timestamp when the replay was enqueued. */
  enqueued_at: string;
}

/** List envelope returned by every `GET ...` collection endpoint. */
export interface ListResponse<T> {
  items: T[];
}

/** Error envelope returned by the admin API on failure. */
export interface AdminErrorBody {
  error: {
    code: string;
    message: string;
    field?: string;
  };
}

/** Role ordering: viewer < operator < admin. */
export const ROLE_RANK: Record<AdminRole, number> = {
  viewer: 0,
  operator: 1,
  admin: 2,
};

/** Returns true when `role` is at least `minimum` in the viewer/operator/admin order. */
export function roleAtLeast(role: AdminRole, minimum: AdminRole): boolean {
  return ROLE_RANK[role] >= ROLE_RANK[minimum];
}

/** Operators and admins may replay queue items; viewers are read-only. */
export function canReplay(role: AdminRole): boolean {
  return roleAtLeast(role, "operator");
}

/** Only admins may edit providers, destinations, templates, and retention. */
export function canEdit(role: AdminRole): boolean {
  return roleAtLeast(role, "admin");
}
