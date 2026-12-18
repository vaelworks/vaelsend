import { describe, expect, it } from "vitest";
import {
  deriveVolume,
  historyScope,
  outcomeTotals,
  sumVolume,
} from "../src/lib/analytics";
import type { HistoryItem } from "../src/lib/api/types";

const NOW = new Date("2026-12-18T12:30:00.000Z");

function item(createdAt: string, status: HistoryItem["status"]): HistoryItem {
  return {
    id: `hist-${createdAt}-${status}`,
    created_at: createdAt,
    destination: "ops-alerts",
    destination_kind: "slack",
    title: "Synthetic",
    severity: "info",
    status,
    selected_format: "text",
    tags: [],
    attempts: status === "queued" ? 0 : 1,
    timeline: [{ at: createdAt, event: status }],
  };
}

describe("deriveVolume window", () => {
  it("excludes future timestamps, including later in the current hour", () => {
    const points = deriveVolume(
      [
        item("2026-12-18T12:59:00.000Z", "accepted"),
        item("2026-12-18T14:00:00.000Z", "rejected"),
      ],
      NOW,
    );
    expect(sumVolume(points).total).toBe(0);
  });

  it("includes the current hour and the oldest plotted bucket, excludes older", () => {
    // Window start = floor(now to hour) − 23h = 2026-12-17T13:00Z.
    const points = deriveVolume(
      [
        item("2026-12-17T12:59:00.000Z", "accepted"), // 1m before window
        item("2026-12-17T13:00:00.000Z", "accepted"), // first bucket
        item("2026-12-18T12:29:00.000Z", "queued"), // current hour
      ],
      NOW,
    );
    const totals = sumVolume(points);
    expect(totals.accepted).toBe(1);
    expect(totals.queued).toBe(1);
    expect(totals.total).toBe(2);
  });
});

describe("chart caption regression (24h sums, not loaded totals)", () => {
  it("sumVolume counts only plotted buckets while loaded totals count everything", () => {
    const history = [
      item("2026-12-18T12:05:00.000Z", "accepted"),
      item("2026-12-18T11:45:00.000Z", "accepted"),
      item("2026-12-18T10:15:00.000Z", "rejected"),
      item("2026-12-17T06:00:00.000Z", "accepted"), // ~30h old: loaded, not plotted
      item("2026-12-18T15:00:00.000Z", "unknown"), // future: loaded, not plotted
    ];
    const chart = sumVolume(deriveVolume(history, NOW));
    const loaded = outcomeTotals(history);
    expect(chart).toEqual({
      accepted: 2,
      rejected: 1,
      unknown: 0,
      queued: 0,
      total: 3,
    });
    expect(loaded.total).toBe(5);
    expect(loaded.accepted).toBe(3);
    expect(loaded.unknown).toBe(1);
  });
});

describe("historyScope", () => {
  it("reports loaded count and the span between oldest and newest", () => {
    const scope = historyScope([
      item("2026-12-17T06:30:00.000Z", "accepted"),
      item("2026-12-18T12:00:00.000Z", "accepted"),
      item("2026-12-18T12:30:00.000Z", "rejected"),
    ]);
    expect(scope.count).toBe(3);
    expect(scope.spanHours).toBe(30);
  });

  it("handles empty and single-item histories", () => {
    expect(historyScope([])).toEqual({ count: 0, spanHours: 0 });
    expect(
      historyScope([item("2026-12-18T12:00:00.000Z", "accepted")]),
    ).toEqual({
      count: 1,
      spanHours: 0,
    });
  });
});
