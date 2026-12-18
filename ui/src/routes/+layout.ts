/**
 * Static SPA: no SSR. The Rust server serves `ui/build/index.html` as the
 * fallback and serves real assets directly; `/v1/admin` stays same-origin
 * so the typed client needs no CORS configuration.
 */
export const ssr = false;
export const prerender = false;
