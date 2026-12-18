# VaelSend Admin (`ui/`)

Static SPA admin console for the loopback notification relay. SvelteKit 3 +
Svelte 5 + TypeScript 6 + Tailwind CSS v4, with `shadcn-svelte` primitives for
every standard control and `@lucide/svelte` icons.

## Run

```bash
pnpm install
pnpm dev        # http://127.0.0.1:45831 (VaelSend owns this loopback port)
pnpm check      # svelte-check + tsc --noEmit
pnpm test       # vitest (zero-cyan guard + admin client contract)
pnpm build      # static SPA into ui/build; then the VaelJS script
                # eng/externalize-bootstrap.vts (run with `vjs`; a failure
                # fails the build) externalizes the SvelteKit bootstrap so
                # the build boots under a strict CSP (script-src 'self',
                # no inline script)
pnpm preview    # preview the production build on 127.0.0.1:45831
```

## Data modes

The sign-in screen offers two data sources, chosen explicitly:

- **Simulation fixtures** (initial mode): synthetic, in-memory data
  (`src/lib/api/fixtures.ts`). Clearly badged "Simulation fixtures" in the UI;
  the overview analytics are labelled simulated and derived from fixture
  history. No provider is contacted.
- **Live API (`/v1/admin`)**: same-origin requests per [`API.md`](API.md).
  A live failure is shown as an error — fixture data is **never** substituted
  automatically.

Sign-in uses a memory-only bearer token: held in component/client state for
the page session, never written to cookies or web storage. Roles come from
`GET /v1/admin/session`: viewer reads, operator replays queue items, admin
edits configuration. In simulation mode the role is chosen locally and
labelled as such.

## Layout

- `src/lib/api/types.ts` — typed `/v1/admin` contract (snake_case, `{items}`).
- `src/lib/api/adminClient.ts` — `AdminClient` (simulation + live modes).
- `src/lib/api/fixtures.ts` — synthetic `FixtureAdminServer`.
- `src/lib/analytics.ts` — history → hourly volume + outcome totals.
- `src/lib/components/VolumeChart.svelte` — stacked SVG volume chart with a
  screen-reader data table.
- `src/lib/components/ui/` — `shadcn-svelte` primitives (copy-in).
- `src/routes/+page.svelte` — the admin app (overview, history/timeline,
  queue + confirmed replay, destinations, providers, templates + safe
  preview, retention/archive, audit).

Provider, destination, and archive configuration use **named references
only** (for example `vault:providers/slack-ops`): the UI never asks for or
displays a URL, header value, or secret.

## Theming

White canvas, ink typography, compact graphite left navigation, warm-red
accent. Tokens are `--vael-*` semantic variables bound to Tailwind v4 and
`shadcn-svelte` in `src/app.css`; zero cyan/teal/sky per
`tests/zero-cyan.test.ts`.
