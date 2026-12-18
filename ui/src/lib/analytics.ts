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
