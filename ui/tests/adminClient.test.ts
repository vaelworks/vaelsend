import { describe, expect, it, vi } from "vitest";
import { AdminApiError, AdminClient } from "../src/lib/api/adminClient";
import { FixtureAdminServer } from "../src/lib/api/fixtures";
import { roleAtLeast } from "../src/lib/api/types";

describe("AdminClient simulation mode", () => {
  it("serves the full contract from explicit fixtures", async () => {
    const client = new AdminClient({
      mode: "simulation",
      fixtures: new FixtureAdminServer(),
    });
    const session = await client.getSession();
    expect(session.role).toBe("operator");
    expect((await client.listHistory()).length).toBeGreaterThan(0);
    expect((await client.listQueue()).length).toBeGreaterThan(0);
    expect((await client.listProviders())[0]?.credential_ref).toMatch(
      /^vault:/,
    );
    expect((await client.listDestinations())[0]?.routing_ref).toMatch(
      /^vault:/,
    );
    expect((await client.listTemplates()).length).toBeGreaterThan(0);
    expect((await client.getRetention()).archive_ref).toMatch(/^vault:/);
    expect((await client.listAudit()).length).toBeGreaterThan(0);
  });

  it("replays a queue item and updates configuration in memory", async () => {
    const client = new AdminClient({
      mode: "simulation",
      fixtures: new FixtureAdminServer(),
    });
    const [first] = await client.listQueue();
    const result = await client.replayQueueItem(first!.id);
    expect(result).toEqual({
      queue_id: first!.id,
      status: "queued",
      enqueued_at: expect.any(String),
    });

    const updated = await client.updateDestination(
      first!.destination === "eng-deploys"
        ? "dest-eng-deploys"
        : "dest-ops-alerts",
      {
        name: "ops-alerts-renamed",
        kind: "slack",
        provider_id: "prov-slack-ops",
        routing_ref: "vault:destinations/ops-alerts",
        enabled: true,
      },
    );
    expect(updated.name).toBe("ops-alerts-renamed");
  });
});

describe("AdminClient live mode", () => {
  it("sends the memory-only bearer and unwraps {items:[...]} lists", async () => {
    const fetchFn = vi.fn(
      async () =>
        new Response(JSON.stringify({ items: [{ id: "q1" }] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    ) as unknown as typeof fetch;
    const client = new AdminClient({
      mode: "live",
      token: "secret-token",
      fetchFn,
    });
    await expect(client.listQueue()).resolves.toEqual([{ id: "q1" }]);
    const [, init] = (fetchFn as unknown as ReturnType<typeof vi.fn>).mock
      .calls[0] as [string, RequestInit];
    expect(new Headers(init?.headers).get("authorization")).toBe(
      "Bearer secret-token",
    );
  });

  it("never falls back to fixtures on a live failure", async () => {
    const fetchFn = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            error: { code: "unauthorized", message: "bad token" },
          }),
          {
            status: 401,
            headers: { "content-type": "application/json" },
          },
        ),
    ) as unknown as typeof fetch;
    const client = new AdminClient({ mode: "live", token: "bad", fetchFn });
    await expect(client.listHistory()).rejects.toMatchObject({
      name: "AdminApiError",
      status: 401,
      code: "unauthorized",
    });
    expect(AdminApiError).toBeDefined();
  });

  it("maps network failures to a typed error without fixture substitution", async () => {
    const fetchFn = vi.fn(async () => {
      throw new TypeError("fetch failed");
    }) as unknown as typeof fetch;
    const client = new AdminClient({ mode: "live", fetchFn });
    await expect(client.getSession()).rejects.toMatchObject({
      status: 0,
      code: "network_error",
    });
  });
});

describe("roles", () => {
  it("orders viewer < operator < admin", () => {
    expect(roleAtLeast("viewer", "viewer")).toBe(true);
    expect(roleAtLeast("viewer", "operator")).toBe(false);
    expect(roleAtLeast("operator", "operator")).toBe(true);
    expect(roleAtLeast("operator", "admin")).toBe(false);
    expect(roleAtLeast("admin", "admin")).toBe(true);
  });
});
