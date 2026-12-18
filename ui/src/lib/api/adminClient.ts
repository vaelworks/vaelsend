import { FixtureAdminServer } from "./fixtures.js";
import type {
  AdminSession,
  AuditItem,
  Destination,
  HistoryItem,
  ListResponse,
  Provider,
  QueueItem,
  ReplayResult,
  RetentionConfig,
  Template,
  UpdateDestinationRequest,
  UpdateProviderRequest,
  UpdateTemplateRequest,
} from "./types.js";

/**
 * Typed client for the same-origin admin API (`/v1/admin`).
 *
 * Two explicit modes, chosen by the operator in the UI:
 *
 * - `"simulation"` — in-memory synthetic fixtures ({@link FixtureAdminServer}).
 * - `"live"` — same-origin `/v1/admin` requests with a memory-only bearer.
 *
 * There is deliberately **no automatic fallback**: a live-mode failure
 * throws {@link AdminApiError} and surfaces as an error in the UI. Falling
 * back to fixtures would present invented data as if it were real.
 */
export type AdminClientMode = "simulation" | "live";

/** Error thrown by the live client. `status` is 0 for a network failure. */
export class AdminApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly field?: string;

  constructor(status: number, code: string, message: string, field?: string) {
    super(message);
    this.name = "AdminApiError";
    this.status = status;
    this.code = code;
    this.field = field;
  }
}

export interface AdminClientOptions {
  mode: AdminClientMode;
  /** Memory-only bearer token. Never persisted by this client. */
  token?: string;
  /** Injectable fetch/resolver for tests. */
  fetchFn?: typeof fetch;
  /** Simulation backend instance (tests can seed a custom one). */
  fixtures?: FixtureAdminServer;
}

/**
 * Same-origin `/v1/admin` client. In live mode every request sends
 * `Authorization: Bearer <token>` (when a token is set) and expects the
 * snake_case JSON contract documented in `ui/API.md`.
 */
export class AdminClient {
  readonly mode: AdminClientMode;
  #token: string | undefined;
  #fetchFn: typeof fetch;
  #fixtures: FixtureAdminServer;

  constructor(options: AdminClientOptions) {
    this.mode = options.mode;
    this.#token = options.token;
    this.#fetchFn = options.fetchFn ?? ((...args) => globalThis.fetch(...args));
    this.#fixtures = options.fixtures ?? new FixtureAdminServer();
  }

  /** Replaces the memory-only bearer token and clears it from the old value. */
  setToken(token: string | undefined): void {
    this.#token = token;
  }

  /** Simulation session override (fixture mode only; ignored in live mode). */
  setSimulationSession(session: AdminSession): void {
    if (this.mode === "simulation") this.#fixtures.session = { ...session };
  }

  /** `GET /v1/admin/session` — actor and role for the current bearer. */
  async getSession(): Promise<AdminSession> {
    if (this.mode === "simulation") return this.#fixtures.getSession();
    return this.#request<AdminSession>("/v1/admin/session");
  }

  /** `GET /v1/admin/history` — delivery history, newest first. */
  async listHistory(): Promise<HistoryItem[]> {
    if (this.mode === "simulation") return this.#fixtures.listHistory();
    const res =
      await this.#request<ListResponse<HistoryItem>>("/v1/admin/history");
    return res.items;
  }

  /** `GET /v1/admin/queue` — pending/held deliveries available for replay. */
  async listQueue(): Promise<QueueItem[]> {
    if (this.mode === "simulation") return this.#fixtures.listQueue();
    const res = await this.#request<ListResponse<QueueItem>>("/v1/admin/queue");
    return res.items;
  }

  /** `GET /v1/admin/providers` — providers configured by named credential reference. */
  async listProviders(): Promise<Provider[]> {
    if (this.mode === "simulation") return this.#fixtures.listProviders();
    const res = await this.#request<ListResponse<Provider>>(
      "/v1/admin/providers",
    );
    return res.items;
  }

  /** `GET /v1/admin/destinations` — destinations configured by named routing reference. */
  async listDestinations(): Promise<Destination[]> {
    if (this.mode === "simulation") return this.#fixtures.listDestinations();
    const res = await this.#request<ListResponse<Destination>>(
      "/v1/admin/destinations",
    );
    return res.items;
  }

  /** `GET /v1/admin/templates` — notification templates. */
  async listTemplates(): Promise<Template[]> {
    if (this.mode === "simulation") return this.#fixtures.listTemplates();
    const res = await this.#request<ListResponse<Template>>(
      "/v1/admin/templates",
    );
    return res.items;
  }

  /** `GET /v1/admin/retention` — history/audit retention and archive settings. */
  async getRetention(): Promise<RetentionConfig> {
    if (this.mode === "simulation") return this.#fixtures.getRetention();
    return this.#request<RetentionConfig>("/v1/admin/retention");
  }

  /** `GET /v1/admin/audit` — operator audit trail, newest first. */
  async listAudit(): Promise<AuditItem[]> {
    if (this.mode === "simulation") return this.#fixtures.listAudit();
    const res = await this.#request<ListResponse<AuditItem>>("/v1/admin/audit");
    return res.items;
  }

  /** `POST /v1/admin/queue/{id}/replay` — operator/admin only (server enforces). */
  async replayQueueItem(id: string): Promise<ReplayResult> {
    if (this.mode === "simulation") return this.#fixtures.replayQueueItem(id);
    return this.#request<ReplayResult>(
      `/v1/admin/queue/${encodeURIComponent(id)}/replay`,
      {
        method: "POST",
      },
    );
  }

  /** `PUT /v1/admin/providers/{id}` — admin only (server enforces). */
  async updateProvider(
    id: string,
    body: UpdateProviderRequest,
  ): Promise<Provider> {
    if (this.mode === "simulation")
      return this.#fixtures.updateProvider(id, body);
    return this.#request<Provider>(
      `/v1/admin/providers/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  }

  /** `PUT /v1/admin/destinations/{id}` — admin only (server enforces). */
  async updateDestination(
    id: string,
    body: UpdateDestinationRequest,
  ): Promise<Destination> {
    if (this.mode === "simulation")
      return this.#fixtures.updateDestination(id, body);
    return this.#request<Destination>(
      `/v1/admin/destinations/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  }

  /** `PUT /v1/admin/templates/{id}` — admin only (server enforces). */
  async updateTemplate(
    id: string,
    body: UpdateTemplateRequest,
  ): Promise<Template> {
    if (this.mode === "simulation")
      return this.#fixtures.updateTemplate(id, body);
    return this.#request<Template>(
      `/v1/admin/templates/${encodeURIComponent(id)}`,
      {
        method: "PUT",
        body: JSON.stringify(body),
      },
    );
  }

  /** `PUT /v1/admin/retention` — admin only (server enforces). */
  async updateRetention(body: RetentionConfig): Promise<RetentionConfig> {
    if (this.mode === "simulation") return this.#fixtures.updateRetention(body);
    return this.#request<RetentionConfig>("/v1/admin/retention", {
      method: "PUT",
      body: JSON.stringify(body),
    });
  }

  async #request<T>(path: string, init?: RequestInit): Promise<T> {
    const headers = new Headers(init?.headers);
    headers.set("Accept", "application/json");
    if (init?.body !== undefined)
      headers.set("Content-Type", "application/json");
    if (this.#token) headers.set("Authorization", `Bearer ${this.#token}`);

    let response: Response;
    try {
      response = await this.#fetchFn(path, { ...init, headers });
    } catch {
      // No fallback: a network failure in live mode is an error, never fixtures.
      throw new AdminApiError(
        0,
        "network_error",
        "Could not reach the admin API.",
      );
    }

    if (!response.ok) {
      let code = "request_failed";
      let message = `Admin API request failed (${response.status}).`;
      let field: string | undefined;
      try {
        const body = (await response.json()) as {
          error?: { code?: string; message?: string; field?: string };
        };
        if (body.error?.code) code = body.error.code;
        if (body.error?.message) message = body.error.message;
        field = body.error?.field;
      } catch {
        // Non-JSON error body: keep the generic message; never echo the body.
      }
      throw new AdminApiError(response.status, code, message, field);
    }

    return (await response.json()) as T;
  }
}

/**
 * Creates a client in the explicitly chosen mode. The mode is never inferred
 * from a failed request: simulation is entered only when the operator picks it.
 */
export function createAdminClient(options: AdminClientOptions): AdminClient {
  return new AdminClient(options);
}
