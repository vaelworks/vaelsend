import type {
  AdminSession,
  AuditItem,
  Destination,
  HistoryItem,
  Provider,
  QueueItem,
  ReplayResult,
  RetentionConfig,
  Template,
  TimelineEvent,
  UpdateDestinationRequest,
  UpdateProviderRequest,
  UpdateTemplateRequest,
} from "./types.js";

/**
 * Synthetic fixture backend. This is the *explicit* simulation mode: the UI
 * only uses it when the operator chooses "Simulation fixtures" in the mode
 * switch. The live client never falls back to these fixtures on failure.
 * All names, references, and timestamps here are synthetic.
 */

function hoursAgo(h: number): string {
  return new Date(Date.now() - h * 3_600_000).toISOString();
}

function minutesAgo(m: number): string {
  return new Date(Date.now() - m * 60_000).toISOString();
}

function timeline(
  createdAt: string,
  outcome: TimelineEvent["event"],
  detail?: string,
): TimelineEvent[] {
  const t = new Date(createdAt).getTime();
  const at = (offsetMs: number) => new Date(t + offsetMs).toISOString();
  return [
    {
      at: createdAt,
      event: "queued",
      detail: "Validated and accepted for delivery",
    },
    { at: at(900), event: "sent", detail: "Handed to the destination driver" },
    { at: at(1_800), event: outcome, ...(detail ? { detail } : {}) },
  ];
}

const FIXTURE_PROVIDERS: Provider[] = [
  {
    id: "prov-slack-ops",
    name: "Slack — operations",
    kind: "slack",
    credential_ref: "vault:providers/slack-ops",
    enabled: true,
    updated_at: hoursAgo(72),
  },
  {
    id: "prov-teams-eng",
    name: "Teams — engineering",
    kind: "teams",
    credential_ref: "vault:providers/teams-eng",
    enabled: true,
    updated_at: hoursAgo(50),
  },
  {
    id: "prov-discord-community",
    name: "Discord — community",
    kind: "discord",
    credential_ref: "vault:providers/discord-community",
    enabled: false,
    updated_at: hoursAgo(120),
  },
  {
    id: "prov-webhook-local",
    name: "Generic webhook — local",
    kind: "webhook",
    credential_ref: "vault:providers/webhook-local",
    enabled: true,
    updated_at: hoursAgo(9),
  },
];

const FIXTURE_DESTINATIONS: Destination[] = [
  {
    id: "dest-ops-alerts",
    name: "ops-alerts",
    kind: "slack",
    provider_id: "prov-slack-ops",
    routing_ref: "vault:destinations/ops-alerts",
    enabled: true,
    updated_at: hoursAgo(30),
  },
  {
    id: "dest-eng-deploys",
    name: "eng-deploys",
    kind: "teams",
    provider_id: "prov-teams-eng",
    routing_ref: "vault:destinations/eng-deploys",
    enabled: true,
    updated_at: hoursAgo(26),
  },
  {
    id: "dest-community",
    name: "community",
    kind: "discord",
    provider_id: "prov-discord-community",
    routing_ref: "vault:destinations/community",
    enabled: false,
    updated_at: hoursAgo(96),
  },
  {
    id: "dest-local-audit",
    name: "local-audit",
    kind: "webhook",
    provider_id: "prov-webhook-local",
    routing_ref: "vault:destinations/local-audit",
    enabled: true,
    updated_at: hoursAgo(4),
  },
];

const FIXTURE_TEMPLATES: Template[] = [
  {
    id: "tpl-deploy",
    name: "Deploy finished",
    format: "card",
    body: "Build {{build}} is live in {{environment}}.\nSeverity: {{severity}}",
    variables: ["build", "environment", "severity"],
    updated_at: hoursAgo(20),
  },
  {
    id: "tpl-incident",
    name: "Incident opened",
    format: "markdown",
    subject: "[{{severity}}] {{title}}",
    body: "**{{title}}**\n\n{{body}}\n\nTags: {{tags}}",
    variables: ["title", "body", "severity", "tags"],
    updated_at: hoursAgo(14),
  },
  {
    id: "tpl-digest",
    name: "Daily digest line",
    format: "text",
    body: "{{accepted}} accepted, {{rejected}} rejected in the last 24h.",
    variables: ["accepted", "rejected"],
    updated_at: hoursAgo(48),
  },
];

function fixtureHistory(): HistoryItem[] {
  // Representative simulated series: a deterministic PRNG plus a
  // time-of-day volume curve (quiet overnight, morning ramp, midday
  // peak, evening taper) so the 24-hour chart has a credible shape
  // instead of isolated spikes on empty hours.
  let state = 42;
  const rand = (): number => {
    state |= 0;
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T>(arr: readonly T[]): T =>
    arr[Math.floor(rand() * arr.length)] as T;

  const DESTS = [
    {
      name: "ops-alerts",
      kind: "slack" as const,
      formats: ["card", "message", "markdown", "text"],
      titles: [
        "Deploy finished — build is live",
        "Disk above 85% on build host",
        "Certificate expires in 7 days",
        "Runner pool latency rising",
        "Nightly job completed",
        "Alert threshold reached: error rate",
      ],
    },
    {
      name: "eng-deploys",
      kind: "teams" as const,
      formats: ["card", "markdown", "text"],
      titles: [
        "Release tagged and deployed",
        "CI gate failed on main",
        "Preview environment ready",
        "Feature flag enabled: billing-v2",
        "Build queue cleared",
        "Hotfix rolled out to production",
      ],
    },
    {
      name: "local-audit",
      kind: "webhook" as const,
      formats: ["webhook", "text"],
      titles: [
        "Nightly reconciliation complete",
        "Backup verification passed",
        "Audit export finished",
        "Retention sweep completed",
        "Daily digest generated",
      ],
    },
  ];
  const TAG_POOL = ["prod", "ci", "infra", "release", "audit", "tls", "backup"];

  function httpWeight(hourOfDay: number): number {
    if (hourOfDay >= 10 && hourOfDay <= 16) return 1.7;
    if (hourOfDay >= 6 && hourOfDay <= 9) return 1.1;
    if (hourOfDay >= 17 && hourOfDay <= 21) return 0.9;
    if (hourOfDay >= 22 || hourOfDay <= 5) return 0.35;
    return 0.7;
  }

  const generated: HistoryItem[] = [];
  const now = Date.now();
  for (let bucket = 0; bucket < 30; bucket += 1) {
    const bucketStart = now - (2 + bucket) * 3_600_000;
    const hourOfDay = new Date(bucketStart).getHours();
    const count = Math.round(httpWeight(hourOfDay) * (0.9 + rand() * 0.9));
    for (let n = 0; n < count; n += 1) {
      const at = new Date(
        bucketStart - Math.floor(rand() * 3_600_000),
      ).toISOString();
      const ageHours = (now - new Date(at).getTime()) / 3_600_000;
      const dest = pick(DESTS);
      const roll = rand();
      let status: HistoryItem["status"] =
        roll < 0.74
          ? "accepted"
          : roll < 0.88
            ? "rejected"
            : roll < 0.96
              ? "unknown"
              : "queued";
      if (status === "queued" && ageHours > 2.5) status = "accepted";
      const sevRoll = rand();
      const severity: HistoryItem["severity"] =
        sevRoll < 0.62
          ? "info"
          : sevRoll < 0.86
            ? "warning"
            : sevRoll < 0.97
              ? "error"
              : "critical";
      const finalStatus =
        severity === "critical" && status === "accepted" ? "rejected" : status;
      const httpStatus =
        finalStatus === "accepted"
          ? pick([200, 200, 204])
          : finalStatus === "rejected"
            ? pick([500, 502, 503, 429])
            : undefined;
      const errorCode =
        finalStatus === "rejected"
          ? httpStatus === 429
            ? "rate_limited"
            : "downstream_5xx"
          : finalStatus === "unknown"
            ? pick(["timeout", "transport"])
            : undefined;
      const timelineEvent =
        finalStatus === "queued"
          ? "queued"
          : finalStatus === "accepted"
            ? "accepted"
            : finalStatus === "rejected"
              ? "rejected"
              : "unknown";
      generated.push({
        id: "hist-pending",
        created_at: at,
        destination: dest.name,
        destination_kind: dest.kind,
        title: pick(dest.titles),
        severity,
        status: finalStatus,
        selected_format: pick(dest.formats),
        ...(httpStatus ? { http_status: httpStatus } : {}),
        ...(errorCode ? { error_code: errorCode } : {}),
        tags: [
          ...new Set([
            pick(TAG_POOL),
            ...(rand() < 0.4 ? [pick(TAG_POOL)] : []),
          ]),
        ],
        attempts: finalStatus === "queued" ? 0 : 1,
        timeline:
          finalStatus === "queued"
            ? [{ at, event: "queued", detail: "Waiting for a delivery slot" }]
            : timeline(
                at,
                timelineEvent,
                finalStatus === "accepted"
                  ? "Destination answered 2xx"
                  : finalStatus === "rejected"
                    ? "Destination answered non-2xx"
                    : "Timed out waiting for the destination; delivery is uncertain",
              ),
      });
    }
  }

  const pinned: HistoryItem[] = [
    {
      id: "hist-pending",
      created_at: minutesAgo(12),
      destination: "ops-alerts",
      destination_kind: "slack",
      title: "Deploy finished — Build 42 is live",
      severity: "info",
      status: "accepted",
      selected_format: "card",
      http_status: 200,
      tags: ["prod", "ci"],
      attempts: 1,
      timeline: timeline(
        minutesAgo(12),
        "accepted",
        "Destination answered 2xx",
      ),
    },
    {
      id: "hist-pending",
      created_at: minutesAgo(38),
      destination: "eng-deploys",
      destination_kind: "teams",
      title: "CI gate failed on main",
      severity: "error",
      status: "rejected",
      selected_format: "card",
      http_status: 500,
      error_code: "downstream_5xx",
      tags: ["ci"],
      attempts: 1,
      timeline: timeline(
        minutesAgo(38),
        "rejected",
        "Destination answered non-2xx",
      ),
    },
    {
      id: "hist-pending",
      created_at: hoursAgo(1.5),
      destination: "eng-deploys",
      destination_kind: "teams",
      title: "Queue depth rising on workers",
      severity: "warning",
      status: "queued",
      selected_format: "card",
      tags: ["infra"],
      attempts: 0,
      timeline: [
        {
          at: hoursAgo(1.5),
          event: "queued",
          detail: "Waiting for a delivery slot",
        },
      ],
    },
  ];

  return [...pinned, ...generated]
    .sort((a, b) => b.created_at.localeCompare(a.created_at))
    .map((item, i) => ({ ...item, id: `hist-${9100 - i}` }));
}

const FIXTURE_QUEUE: QueueItem[] = [
  {
    id: "queue-311",
    destination: "eng-deploys",
    destination_kind: "teams",
    title: "Queue depth rising on workers",
    severity: "warning",
    enqueued_at: minutesAgo(32),
    attempts: 0,
    status: "queued",
  },
  {
    id: "queue-310",
    destination: "ops-alerts",
    destination_kind: "slack",
    title: "Disk above 85% on build host",
    severity: "warning",
    enqueued_at: hoursAgo(2),
    attempts: 2,
    next_retry_at: minutesAgo(-18),
    status: "retrying",
    error_code: "timeout",
  },
  {
    id: "queue-309",
    destination: "local-audit",
    destination_kind: "webhook",
    title: "Backup verification passed",
    severity: "info",
    enqueued_at: hoursAgo(31),
    attempts: 3,
    status: "held",
    error_code: "downstream_5xx",
  },
];

const FIXTURE_AUDIT: AuditItem[] = [
  {
    id: "audit-771",
    at: minutesAgo(44),
    actor: "ops-lead@local",
    role: "operator",
    action: "queue.replay",
    target: "queue-308",
    detail: "Manual replay confirmed by operator",
  },
  {
    id: "audit-770",
    at: hoursAgo(6),
    actor: "oncall@local",
    role: "admin",
    action: "destination.update",
    target: "dest-ops-alerts",
    detail: "Routing reference rotated",
  },
  {
    id: "audit-769",
    at: hoursAgo(20),
    actor: "oncall@local",
    role: "admin",
    action: "template.update",
    target: "tpl-deploy",
    detail: "Card body revised",
  },
];

const FIXTURE_RETENTION: RetentionConfig = {
  history_retention_days: 30,
  audit_retention_days: 180,
  archive_enabled: true,
  archive_ref: "vault:archives/vaelsend-history",
  updated_at: hoursAgo(52),
};

/** In-memory simulation backend with the same semantics as the live client. */
export class FixtureAdminServer {
  session: AdminSession = { actor: "ops-lead@local", role: "operator" };
  history: HistoryItem[] = fixtureHistory();
  queue: QueueItem[] = [...FIXTURE_QUEUE];
  providers: Provider[] = [...FIXTURE_PROVIDERS];
  destinations: Destination[] = [...FIXTURE_DESTINATIONS];
  templates: Template[] = [...FIXTURE_TEMPLATES];
  retention: RetentionConfig = { ...FIXTURE_RETENTION };
  audit: AuditItem[] = [...FIXTURE_AUDIT];

  getSession(): AdminSession {
    return { ...this.session };
  }
  listHistory(): HistoryItem[] {
    return this.history.map((h) => ({
      ...h,
      timeline: [...h.timeline],
      tags: [...h.tags],
    }));
  }
  listQueue(): QueueItem[] {
    return this.queue.map((q) => ({ ...q }));
  }
  listProviders(): Provider[] {
    return this.providers.map((p) => ({ ...p }));
  }
  listDestinations(): Destination[] {
    return this.destinations.map((d) => ({ ...d }));
  }
  listTemplates(): Template[] {
    return this.templates.map((t) => ({ ...t, variables: [...t.variables] }));
  }
  getRetention(): RetentionConfig {
    return { ...this.retention };
  }
  listAudit(): AuditItem[] {
    return this.audit.map((a) => ({ ...a }));
  }

  replayQueueItem(id: string): ReplayResult {
    const item = this.queue.find((q) => q.id === id);
    if (!item) throw new Error(`Unknown queue item: ${id}`);
    item.status = "queued";
    item.attempts = 0;
    delete item.next_retry_at;
    delete item.error_code;
    item.enqueued_at = new Date().toISOString();
    return { queue_id: id, status: "queued", enqueued_at: item.enqueued_at };
  }

  updateProvider(id: string, body: UpdateProviderRequest): Provider {
    const idx = this.providers.findIndex((p) => p.id === id);
    if (idx < 0) throw new Error(`Unknown provider: ${id}`);
    const updated: Provider = {
      ...this.providers[idx],
      ...body,
      id,
      updated_at: new Date().toISOString(),
    };
    this.providers[idx] = updated;
    return { ...updated };
  }

  updateDestination(id: string, body: UpdateDestinationRequest): Destination {
    const idx = this.destinations.findIndex((d) => d.id === id);
    if (idx < 0) throw new Error(`Unknown destination: ${id}`);
    const updated: Destination = {
      ...this.destinations[idx],
      ...body,
      id,
      updated_at: new Date().toISOString(),
    };
    this.destinations[idx] = updated;
    return { ...updated };
  }

  updateTemplate(id: string, body: UpdateTemplateRequest): Template {
    const idx = this.templates.findIndex((t) => t.id === id);
    if (idx < 0) throw new Error(`Unknown template: ${id}`);
    const updated: Template = {
      ...this.templates[idx],
      ...body,
      id,
      variables: [...body.variables],
      updated_at: new Date().toISOString(),
    };
    this.templates[idx] = updated;
    return { ...updated };
  }

  updateRetention(body: RetentionConfig): RetentionConfig {
    this.retention = { ...body, updated_at: new Date().toISOString() };
    return { ...this.retention };
  }
}
