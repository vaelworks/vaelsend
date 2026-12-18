# vaelsend-server

`vaelsend-server` — the VaelSend HTTP server: a `laravel-rust`
application (Laravel routing/middleware/container; handlers are Laravel
handlers — there is intentionally **no direct `axum` dependency**) serving
`POST /v1/notifications` and the `/up` health route on loopback only.

Usage:

```bash
vaelsend-server [--config PATH] [--bind 127.0.0.1:8080]
```

Config resolution: `--config`, else `$VAELSEND_CONFIG`, else
`./vaelsend.toml` if present, else `./config.example.toml`. `--bind` /
`$VAELSEND_BIND` override the file bind; non-loopback binds are refused
at startup. See the repository root README for the full API contract
(request/variant schemas, error-code table, format-selection rules) and
[`../../config.example.toml`](../../config.example.toml) for an annotated
sample using fake local endpoints.

Examples (all loopback, all safe to run):

```bash
# Fake destination receiver: /ok, /fail, /redirect, /slow, /capture
cargo run -p vaelsend-server --example fixture_receiver
# Client example (mixed accepted/rejected by default)
cargo run -p vaelsend-server --example send_notification
```

The notification handler takes the raw request body (via Laravel's
re-exported Axum types) so malformed JSON always yields VaelSend's stable
error envelope instead of framework error pages; validation, preflight,
and dispatch live in `vaelsend-core`.
