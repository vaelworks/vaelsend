/**
 * Build-time feature flags from Vite env vars.
 *
 * `VITE_SIMULATION_ONLY=true pnpm build` produces a static-only
 * deployment with no Live mode at all: no Live tab, no token field,
 * and no code path to the network admin API (the client is forced to
 * simulation fixtures). The default build is the normal app with both
 * modes. The flag is read once at build time via direct
 * `import.meta.env` access so Vite can fold it into the bundle.
 */

/** Parses a raw env value: only the exact string `"true"` enables the flag. */
export function parseSimulationOnly(value: string | undefined): boolean {
  return value === "true";
}

/**
 * True when this build is simulation-only (`VITE_SIMULATION_ONLY=true`
 * at build time). In that mode the UI never offers Live sign-in and
 * never constructs a network-backed client.
 */
export const SIMULATION_ONLY: boolean =
  import.meta.env.VITE_SIMULATION_ONLY === "true";
