import type { DeliveryStatus, HistoryItem } from "./api/types.js";

/** One hourly bucket of the volume series. */
export interface VolumePoint {
  /** Bucket start label, for example `14:00`. */
  label: string;
  accepted: number;
  rejected: number;
  unknown: number;
  queued: number;
  total: number;
}

/**
 * Derives the last-24-hours volume series from delivery history. In live
 * mode this is computed from `GET /v1/admin/history`; in simulation mode the
 * same derivation runs over fixture history and the UI labels it simulated.
 * Buckets are hourly and always present (zero-filled) so the chart axis is
 * stable even for quiet periods.
 */
export function deriveVolume(
  history: HistoryItem[],
  now = new Date(),
): VolumePoint[] {
  const hourMs = 3_600_000;
  const start = Math.floor(now.getTime() / hourMs) * hourMs - 23 * hourMs;
  const points: VolumePoint[] = Array.from({ length: 24 }, (_, i) => {
    const d = new Date(start + i * hourMs);
    const label = `${String(d.getHours()).padStart(2, "0")}:00`;
    return { label, accepted: 0, rejected: 0, unknown: 0, queued: 0, total: 0 };
  });
  for (const item of history) {
    const t = new Date(item.created_at).getTime();
    // Future timestamps never enter the plotted window, even when they
    // fall inside the current hour's bucket.
    if (Number.isNaN(t) || t > now.getTime()) continue;
    const idx = Math.floor((t - start) / hourMs);
    if (idx < 0 || idx >= points.length) continue;
    const key: DeliveryStatus = item.status;
    const point = points[idx];
    if (point) {
      point[key] += 1;
      point.total += 1;
    }
  }
  return points;
}

/** Outcome totals used for the KPI row and the outcome table. */
export interface OutcomeTotals {
  accepted: number;
  rejected: number;
  unknown: number;
  queued: number;
  total: number;
  /** Accepted share of completed (accepted + rejected) deliveries, 0–1. */
  acceptanceRate: number;
}

/** Outcome sums over exactly the buckets a volume chart plots. */
export type VolumeTotals = Omit<OutcomeTotals, "acceptanceRate">;

/**
 * Sums a volume series back up. Use this for the chart caption so the
 * numbers describe the plotted 24-hour window — never the full loaded
 * history, which may span longer (see {@link historyScope}).
 */
export function sumVolume(points: VolumePoint[]): VolumeTotals {
  const totals: VolumeTotals = {
    accepted: 0,
    rejected: 0,
    unknown: 0,
    queued: 0,
    total: 0,
  };
  for (const point of points) {
    totals.accepted += point.accepted;
    totals.rejected += point.rejected;
    totals.unknown += point.unknown;
    totals.queued += point.queued;
    totals.total += point.total;
  }
  return totals;
}

/** Scope of the loaded history behind the analytics views. */
export interface HistoryScope {
  /** Number of loaded history items. */
  count: number;
  /** Whole hours between the oldest and newest loaded items (0 when < 2). */
  spanHours: number;
}

/**
 * Describes how much history is actually loaded, so captions can
 * disclose it next to windowed figures (for example the 24-hour chart
 * over a 30-hour loaded history).
 */
export function historyScope(history: HistoryItem[]): HistoryScope {
  const times = history
    .map((item) => new Date(item.created_at).getTime())
    .filter((t) => !Number.isNaN(t));
  if (times.length < 2) return { count: history.length, spanHours: 0 };
  const spanHours = Math.round(
    (Math.max(...times) - Math.min(...times)) / 3_600_000,
  );
  return { count: history.length, spanHours };
}

export function outcomeTotals(history: HistoryItem[]): OutcomeTotals {
  const totals: OutcomeTotals = {
    accepted: 0,
    rejected: 0,
    unknown: 0,
    queued: 0,
    total: history.length,
    acceptanceRate: 0,
  };
  for (const item of history) totals[item.status] += 1;
  const completed = totals.accepted + totals.rejected;
  totals.acceptanceRate = completed === 0 ? 0 : totals.accepted / completed;
  return totals;
}
