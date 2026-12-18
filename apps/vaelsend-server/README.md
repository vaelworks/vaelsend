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
at startup, with or without auth. See the repository root README for the
full API contract (request/variant schemas, error-code table,
format-selection rules) and
[`../../config.example.toml`](../../config.example.toml) for an annotated
sample using fake local endpoints.

Optional `[auth] mode = "bearer"` + `token_file` gates
`POST /v1/notifications` before its body is read (uniform `401` +
`WWW-Authenticate: Bearer`, zero sends; `/up` stays public); absent
`[auth]` preserves local trust. Destination `url_file` / `header_files`
and the auth `token_file` are startup-only files resolved relative to
the config directory, bounded and revalidated after resolution — rotate
by replacing the file and restarting. `parse_config_str` rejects file
references. See the root README's Configuration section for the rules.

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
and dispatch live in `vaelsend-core`. The framework body limit is
disabled (`LimitBody::none()`) so Laravel's routing-time length check
cannot answer oversized unauthenticated requests with a framework `413`
ahead of the handler's auth gate; the handler enforces the 1 MiB
transport cap itself, after authentication.
