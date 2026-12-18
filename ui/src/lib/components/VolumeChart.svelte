<script lang="ts">
  import type { VolumePoint } from "$lib/analytics.js";

  /**
   * Stacked hourly volume (accepted / rejected / unknown / queued).
   * Hand-rolled SVG: the chart is a domain visual, so it stays bespoke
   * while every surrounding control remains a shadcn-svelte primitive.
   * A visually hidden data table carries the same values for screen
   * readers, and the page renders a visible aligned table beneath it.
   */
  let { points }: { points: VolumePoint[] } = $props();

  const SERIES = [
    {
      key: "accepted",
      label: "Accepted",
      color: "var(--color-chart-2)",
      swatch: "bg-chart-2",
    },
    {
      key: "rejected",
      label: "Rejected",
      color: "var(--color-chart-1)",
      swatch: "bg-chart-1",
    },
    {
      key: "unknown",
      label: "Unknown",
      color: "var(--color-chart-3)",
      swatch: "bg-chart-3",
    },
    {
      key: "queued",
      label: "Queued",
      color: "var(--color-chart-5)",
      swatch: "bg-chart-5",
    },
  ] as const;

  const W = 720;
  const H = 220;
  const PAD = { top: 10, right: 8, bottom: 28, left: 32 };
  const plotW = W - PAD.left - PAD.right;
  const plotH = H - PAD.top - PAD.bottom;

  const maxTotal = $derived(Math.max(1, ...points.map((p) => p.total)));
  /** Integer y-axis ticks (1..max, capped) so labels never repeat. */
  const ticks = $derived(
    Array.from({ length: Math.min(maxTotal, 10) }, (_, i) => i + 1),
  );
  const slot = $derived(points.length === 0 ? 0 : plotW / points.length);
  const barW = $derived(Math.max(2, slot * 0.62));

  function y(value: number): number {
    return PAD.top + plotH - (value / maxTotal) * plotH;
  }
  function height(value: number): number {
    return (value / maxTotal) * plotH;
  }
</script>

<div class="volume-chart-scroll">
  <svg
    viewBox="0 0 {W} {H}"
    class="h-auto w-full"
    role="img"
    aria-label="Hourly delivery volume for the last 24 hours, stacked by outcome"
  >
    {#each ticks as tick (tick)}
      {@const fraction = tick / maxTotal}
      <line
        x1={PAD.left}
        x2={W - PAD.right}
        y1={PAD.top + plotH * (1 - fraction)}
        y2={PAD.top + plotH * (1 - fraction)}
        stroke="var(--vael-border-subtle)"
        stroke-width="1"
      />
      <text
        x={PAD.left - 6}
        y={PAD.top + plotH * (1 - fraction) + 3}
        text-anchor="end"
        class="fill-[var(--vael-text-muted)]"
      >
        {tick}
      </text>
    {/each}

    {#each points as point, i (point.label + i)}
      {@const x = PAD.left + i * slot + (slot - barW) / 2}
      {@const cum = { accepted: 0, rejected: 0, unknown: 0, queued: 0 }}
      {#each SERIES as series (series.key)}
        {@const v = point[series.key]}
        {#if v > 0}
          {@const base = cum.accepted + cum.rejected + cum.unknown + cum.queued}
          <rect
            {x}
            y={y(base + v)}
            width={barW}
            height={height(v)}
            fill={series.color}
          >
            <title>{point.label} — {series.label}: {v}</title>
          </rect>
          {(cum[series.key] = base + v)}
        {/if}
      {/each}
      {#if i % 4 === 0 || i === points.length - 1}
        <text
          x={x + barW / 2}
          y={H - 8}
          text-anchor="middle"
          class="fill-[var(--vael-text-muted)]"
        >
          {point.label}
        </text>
      {/if}
    {/each}

    <line
      x1={PAD.left}
      x2={W - PAD.right}
      y1={PAD.top + plotH}
      y2={PAD.top + plotH}
      stroke="var(--vael-border-default)"
      stroke-width="1"
    />
  </svg>

  <ul
    class="text-muted-foreground mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs"
    aria-label="Chart legend"
  >
    {#each SERIES as series (series.key)}
      <li class="flex items-center gap-1.5">
        <span
          aria-hidden="true"
          class="inline-block size-2.5 rounded-[2px] {series.swatch}"
        ></span>
        {series.label}
      </li>
    {/each}
  </ul>

  <table class="sr-only">
    <caption>Hourly delivery volume, last 24 hours</caption>
    <thead>
      <tr>
        <th scope="col">Hour</th>
        <th scope="col">Accepted</th>
        <th scope="col">Rejected</th>
        <th scope="col">Unknown</th>
        <th scope="col">Queued</th>
        <th scope="col">Total</th>
      </tr>
    </thead>
    <tbody>
      {#each points as point, i (point.label + i)}
        <tr>
          <th scope="row">{point.label}</th>
          <td>{point.accepted}</td>
          <td>{point.rejected}</td>
          <td>{point.unknown}</td>
          <td>{point.queued}</td>
          <td>{point.total}</td>
        </tr>
      {/each}
    </tbody>
  </table>
</div>
