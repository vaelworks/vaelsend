# vaelsend-core

Transport-independent VaelSend domain logic: strict notification
parsing/validation, operator destination & delivery configuration,
pluggable per-kind payload drivers, format preflight/selection, and
bounded, ordered, no-retry dispatch. No HTTP server, Laravel, or Axum
types live here — `apps/vaelsend-server` is a thin adapter over this API.

Key entry points:

- `parse_notification(bytes, &configured_names)` — strict validation of
  the paired `title`/`body` text fallback plus typed variants
  (`markdown`, `html`, `card`, `message`, `email`, `push`,
  `webhook.payload`), returning `Notification` or a stable-code
  `ValidationIssue`.
- `DestinationConfig::new` / `DeliveryConfig::new` — operator config
  validation (loopback-only plain http, header rules including
  case-insensitive header-name uniqueness, bounds). `DestinationConfig`'s
  `Debug` output redacts the URL and header values, so resolved
  file-backed secrets can never leak through formatting.
- `NotificationDriver` — implement `kind`, `supported_formats`
  (preference order, `text` last), `can_represent` (must also enforce
  the provider's limits for every generated payload field — Slack
  header/section/field limits, Discord content/embed limits), and
  `payload`; register via `Dispatcher::with_drivers`.
- `Dispatcher::preflight` / `send_batch` — `preflight` returns an opaque
  `DispatchPlan` (the only way to dispatch); `send_batch(notification,
  &plan)` re-verifies the plan for the whole batch before any send, then
  delivers with bounded concurrency, returning ordered
  `DestinationResult`s with `selected_format`. The HTTP client is built
  with redirects off and `reqwest::retry::never()`.
