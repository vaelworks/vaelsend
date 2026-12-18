# VaelSend preview deployment — Traefik test VM

Test-deployment packaging for the VaelSend admin preview: pinned
containers, a Compose stack, a static-UI reverse proxy with an explicit
admin allowlist, and the preflight / verification / rollback runbook.
Target allocation is the **Traefik** test VM from
`atlas/infra/test-hosting-vms.md`, recipe 2 (`traefik.enable=true` on
`traefik-proxy`, TLS inherited from the `websecure` entrypoint), on the
reviewed subdomain **`vaelsend`** under that VM's apex.

> **Status: packaging only — nothing here is deployed.** The base commit
> for this branch (`eb63223`) has no `/v1/admin/*` routes, no server-side
> admin authentication, no persistence store, and no `ui/` tree yet.
> This directory is the forward contract those slices must satisfy;
> every deployment gate below stays closed until they land and this
> branch is integrated on top of them. See [Gaps and blockers](#gaps-and-blockers).

## Architecture

```
browser / operator (Tailscale network)
  |
  |  https://vaelsend.<traefik-apex>      host derived via eng/vars only
  v
Traefik edge (existing host stack, websecure entrypoint)
  wildcard TLS inherited — NO router tls label (see below)
  |
  |  docker network: traefik-proxy (external, VM-local)
  v
vaelsend-server container IP :8081  <── labels live here (namespace owner)
  └── shared network namespace:
        nginx proxy :8081
          ├── static UI (Svelte ui/build, baked into proxy image)
          └── allowlisted /v1/admin/* ──► 127.0.0.1:8080 vaelsend-server
 127.0.0.1:8082 nginx internal health (same-namespace only)
 127.0.0.1:18081 synthetic fixture (optional `synthetic` profile)
```

Key properties:

- **The Rust server never moves off loopback.** It binds
  `127.0.0.1:8080` inside its container namespace, exactly as its own
  config validation requires. The proxy shares that namespace
  (`network_mode: service:vaelsend-server`), so the proxy's loopback is
  the server's loopback — the only path in is through the proxy, and
  the proxy is an allowlist, not a tunnel. From the `traefik-proxy`
  network the container IP serves only the proxy port; the Rust port
  refuses connections there (verified in the checklist below).
- **No published ports.** Neither service declares `ports:`. The only
  listener reachable from another container is the proxy's `:8081` on
  the VM-local Docker network; Traefik is already the VM's TLS edge.
- **Traefik labels sit on the namespace-owning container**
  (`vaelsend-server`) and target port `8081`. With
  `network_mode: service:*` the proxy has no network endpoint of its
  own for Traefik's Docker provider to discover; the shared endpoint
  belongs to the server container. This is the one deliberate
  deviation-in-detail from the recipe's labeling example, and the
  first-deploy route probe below is what proves it.
- **No router-level `tls` label, ever.** In Traefik v3 any router `tls`
  key replaces the `websecure` wildcard certificate and falls back to
  the TRAEFIK DEFAULT CERT. Omitting it inherits the fleet wildcard.
- **Budget: at most 512 MiB / 0.5 CPU total.** Server 256 MiB/0.30 +
  proxy 128 MiB/0.10 by default (384 MiB/0.40); the opt-in synthetic
  fixture brings the ceiling to exactly 512 MiB/0.50. `memswap_limit`
  is pinned to `mem_limit` so the budget cannot be borrowed from swap.
- **Persistence is a named volume**: `vaelsend-preview-data` mounted at
  `/data`, fixed name, preserved across every rollback (see below).
- **System-admin-only, root-run, from protected staging.** Only
  `system-admin` deploys — running Compose as root from
  `/etc/neotales/vaelsend-preview/` (root:root, mode `0700`). The
  build context is a physically separate, versioned, secret-free copy
  (`build-<reviewed-revision>/`: compose file, Dockerfiles,
  `nginx.conf`, `.dockerignore`, staged binaries, `ui-build/` only —
  no `.env`, config, or secret files inside it, ever). Protected
  files sit outside that context as siblings in the same parent,
  referenced by absolute paths via an explicit `--env-file`. No other
  account runs these Compose commands, and nothing is edited in place
  on the VM.
- **Secret files mount separately from the TOML**: a mandatory
  operator-provisioned read-only directory (system-admin) holds the
  token/key files the TOML references by path (`token_file`, plus any
  `url_file`/`header_files` in the integrated schema), mounted at
  `/run/secrets/vaelsend-secrets:ro` — a subdirectory of the config
  directory, because references resolve relative to it at startup.
  No real values ever appear in this repo (see the config contract).

## Files

| File | Purpose |
|---|---|
| `compose.yaml` | The two-container stack (+ opt-in fixture profile), Traefik labels, caps, TOML secret + read-only secrets-directory mounts, named volume. |
| `Dockerfile.server` | Prebuilt `vaelsend-server` on digest-pinned `debian:trixie-slim`, uid 10001, loopback bind. |
| `Dockerfile.proxy` | Static UI + `nginx.conf` on digest-pinned `nginx:1.28-alpine`, uid 101. |
| `Dockerfile.fixture` | Prebuilt `fixture_receiver` for the `synthetic` profile, loopback bind only. |
| `nginx.conf` | Edge proxy: static UI, admin allowlist, refusal of everything else, CSP, no access logs. |
| `.dockerignore` | Deny-by-default build context: permits only the exact Dockerfiles, `nginx.conf`, the two staged binaries, and `ui-build/` assets. |
| `preflight.vts` | Static validator (VaelJS): no Docker, no network. See below. |
| `.env.example` | Operator environment variable names; values derived at deploy time. |

## Route allowlist (the whole proxying surface)

The proxy forwards **only** these method+path combinations to
`127.0.0.1:8080`. Every one requires an `Authorization` header at the
proxy (presence only — the proxy never sees or validates the token)
**and** server-side authentication in `vaelsend-server`.

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/admin/session` | exact |
| GET | `/v1/admin/history` | exact |
| GET | `/v1/admin/queue` | exact |
| POST | `/v1/admin/queue/{id}/replay` | single-segment id, 1–128 chars of `[A-Za-z0-9._~-]`, alphanumeric first |
| GET | `/v1/admin/providers` | exact |
| PUT | `/v1/admin/providers/{id}` | id shape as above |
| GET | `/v1/admin/destinations` | exact |
| PUT | `/v1/admin/destinations/{id}` | id shape as above |
| GET | `/v1/admin/templates` | exact |
| PUT | `/v1/admin/templates/{id}` | id shape as above |
| GET, PUT | `/v1/admin/retention` | exact; read or update |
| GET | `/v1/admin/audit` | exact |

Everything else is refused at the proxy and never reaches Rust:
`POST /v1/notifications` (loopback-local callers only, by design),
`/up` and `/health*` on the edge listener, any other `/v1/*` path, any
wrong method on a known shape (`405`), trailing-slash, doubled-slash,
case-variant, and encoded spellings (they may answer `404`/`405` or the
SPA shell — the failure condition is any admin data or any proxied
response, never the status code alone). Query strings pass through on
allowlisted GETs; they never substitute for the Authorization header.

## Staging artifacts (operator host, before any VM work)

Artifacts are built from the **reviewed, integrated commit** (never from
a dirty working tree), following the repo cache rules
(`CARGO_TARGET_DIR=$NEOTALES_WORK_DIR/.cache/vaelsend/`):

```bash
cargo build --release -p vaelsend-server --bin vaelsend-server --example fixture_receiver
# Svelte static build produces ui/build in the integrated tree.

mkdir -p eng/preview/artifacts
cp "$CARGO_TARGET_DIR/release/vaelsend-server"  eng/preview/artifacts/vaelsend-server
cp "$CARGO_TARGET_DIR/release/examples/fixture_receiver" eng/preview/artifacts/fixture_receiver
rsync -a ui/build/ eng/preview/ui-build/
```

`artifacts/` and `ui-build/` are git-ignored. Record the SHA-256 of
each staged binary in the deployment log (outside the repo);
`preflight.vts --require-artifacts` prints them and refuses non-ELF or
non-executable staging. The runtime base must match the builder glibc:
Rust 1.100 on Debian 13 (`debian:trixie-slim`), not bookworm.

This local staging is unprivileged simulation only. For the actual
deployment, `system-admin` copies the reviewed public inputs —
`compose.yaml`, the three `Dockerfile.*`, `nginx.conf`, and
`.dockerignore`, plus the staged artifacts and `ui-build/` — into a
versioned, secret-free build directory
`/etc/neotales/vaelsend-preview/build-<reviewed-revision>/` under the
protected parent (root:root, mode `0700`), and verified hashes against
the deployment log. That directory is the only Compose build context:
no filled `.env`, operator config, or secret files are ever copied
inside it; those stay outside the build context as siblings in the
parent, referenced by absolute paths. A pre-build listing gate (Deploy
section) proves the separation before any image build runs.

## Operator config contract (mounted later by system-admin)

The server config is staged by `system-admin` only. Nobody else reads
its contents; this plan names **properties**, never values:

- path supplied at deploy time via `VAELSEND_CONFIG_FILE`, mounted by
  Compose as a read-only secret at `/run/secrets/vaelsend.toml`; staged
  in the protected parent owned by uid 10001 mode `0400`, so container
  readability does not depend on Compose honoring secret uid/mode;
- binds loopback only (the binary also enforces this; Compose passes
  `--bind 127.0.0.1:8080` explicitly);
- destinations are **synthetic loopback targets only** — names such as
  `synthetic-ok` pointing at `http://127.0.0.1:18081/ok` (the fixture
  in the same namespace). Shape at the current base:

  ```toml
  bind = "127.0.0.1:8080"

  [delivery]
  timeout_ms = 3000
  max_concurrency = 2

  [[destinations]]
  name = "synthetic-ok"
  kind = "webhook"
  url = "http://127.0.0.1:18081/ok"

  [[destinations]]
  name = "synthetic-fail"
  kind = "webhook"
  url = "http://127.0.0.1:18081/fail"

  # Integrated applications-mode shape at 8affec6 (commented here: this
  # branch's base predates it). Two dedicated review identities — path
  # references only, never values. preview-admin is review-only:
  # history+admin scopes, NO send scope, empty destination allowlist
  # (cannot send, cannot replay). preview-sender is separate: send
  # scope only, allowlist limited to the synthetic destinations above.
  # [auth]
  # mode = "applications"
  #
  # [[auth.applications]]
  # id = "preview-admin"
  # role = "admin"
  # scopes = ["history", "admin"]
  # destinations = []
  #
  # [[auth.applications.credentials]]
  # token_file = "vaelsend-secrets/preview-admin-token"
  #
  # [[auth.applications]]
  # id = "preview-sender"
  # role = "sender"
  # scopes = ["send"]
  # destinations = ["synthetic-ok", "synthetic-fail"]
  #
  # [[auth.applications.credentials]]
  # token_file = "vaelsend-secrets/preview-sender-token"
  ```

- applications-mode auth (integrated schema) with exactly the two
  dedicated review identities from the example — `preview-admin`
  (role admin, `history`+`admin` scopes, **no `send` scope**, empty
  destination allowlist: review/edit only, cannot send or replay) and
  `preview-sender` (role sender, `send` scope only, allowlist limited
  to the synthetic destinations above). Credentials resolve at startup
  from files in the mounted secrets directory. Only system-admin
  performs credentialed verification, and no credential value is ever
  disclosed to anyone else — verification runs in the protected parent
  with header files that never leave it;
- any persistence/history path under `/data` (the named volume);
- delivery bounds kept small (`timeout_ms`, `max_concurrency` within
  the server's own validated limits).

Protected staging layout on the VM (system-admin stages every entry;
the parent is root-only, the projected directory/files belong to the
container uid):

```text
/etc/neotales/vaelsend-preview/          root:root  0700
├── build-<reviewed-revision>/           root:root  0750   <- secret-free build context
│   ├── compose.yaml
│   ├── Dockerfile.server / Dockerfile.proxy / Dockerfile.fixture
│   ├── nginx.conf, .dockerignore
│   ├── artifacts/vaelsend-server, artifacts/fixture_receiver
│   └── ui-build/
├── .env                                 root:root  0600   <- explicit --env-file (absolute)
├── vaelsend.toml                        uid 10001  0400   <- sibling, outside context
└── vaelsend-secrets/                    uid 10001  0500   <- sibling, outside context
    ├── preview-admin-token              uid 10001  0400
    └── preview-sender-token             uid 10001  0400
```

Protected files are siblings **outside the build context**, referenced
by the absolute paths in the `--env-file` env (never copied into
`build-<reviewed-revision>/`); argv and logs never carry values from
any of these files.

**Referenced secret files live in a separate read-only directory.**
TOML `*_file` references (each application credential's `token_file`
in applications mode, and any destination `url_file`/`header_files`)
are resolved by the
server once at startup, relative to the config directory, and are
bounded regular UTF-8 files (≤ 4 KiB, one trailing LF/CRLF stripped).
They are provisioned by system-admin in the directory named by
`VAELSEND_SECRETS_DIR`, mounted read-only at
`/run/secrets/vaelsend-secrets:ro` — separately from the TOML secret
file at `/run/secrets/vaelsend.toml` — so a reference looks like
`token_file = "vaelsend-secrets/preview-admin-token"`. The TOML carries path
references only, never values; rotation is by server restart only
(restarting `vaelsend-server` briefly withdraws its Traefik route —
plan rotations as such). Attestation covers file names, sizes, and
modes only, never contents.

**Permission caveats (read mounts and the TOML secret).** Bind mounts
preserve host ownership and permissions — there is no uid remapping —
so the staged modes above are the contract: secrets directory owned
by uid 10001 mode `0500` (traverse+list for the owner only, and the
mount is read-only besides), each referenced file owned by uid 10001
mode `0400`. Likewise, local (non-Swarm) Compose file secrets may
ignore the declared `uid`/`gid`/`mode` depending on Compose version,
in which case host file permissions govern the
`/run/secrets/vaelsend.toml` mount instead — which is why the TOML is
staged owned by uid 10001 mode `0400` in its own right rather than
relying on the Compose declaration. Verify with the in-namespace
probes below; never make a real token file world-readable to satisfy
a mount — fix ownership instead.

**First-start volume ownership.** Let Compose create
`vaelsend-preview-data` on first `up`: Docker copy-up initializes a
fresh named volume from the image `/data` ownership (10001:10001,
mode `0750`) in `Dockerfile.server`. Do not pre-create the volume as
root — a pre-existing root-owned volume masks that ownership and
uid 10001 cannot write. The probes below catch this before any admin
PUT is exercised.

Real provider URLs, real tokens, and non-loopback destinations have no
place in this preview at any point, including during admin PUT tests:
providers/destinations created through the preview UI stay synthetic.

## Preflight

### 1. Static (any host, no Docker)

```bash
vjs eng/preview/preflight.vts
vjs eng/preview/preflight.vts --require-artifacts --with-fixture
vjs eng/preview/preflight.vts --derive-host   # resolves vaelsend.<traefik apex> via Atlas eng/vars
```

Run this as any unprivileged simulation user: it needs no Docker
socket, no credentials, and no host access (only the optional
`--derive-host` mode reads Atlas eng/vars on the operator host, to
resolve the host exactly as the runbook prescribes).

The static pass asserts: required files present; no `ports:`; no
floating image tags; loopback-only address literals; proxy in the
server's namespace; Traefik labels with `websecure` and **no** router
`tls` key; digest-pinned image env guards; memory/CPU split; named
volume; read-only rootfs; nginx listeners, logging-off, strict CSP
(no inline/eval escape hatches), and that the proxied surface is
exactly the 10 locations in the table above, every one requiring and
forwarding `Authorization` to loopback Rust and nowhere else.

### 2. Baseline, capacity, and route (on the Traefik VM, system-admin only, root-run)

Every command in this section (and Deploy/Verification/Rollback) is run
by `system-admin` only, as root, from the versioned secret-free build
directory `/etc/neotales/vaelsend-preview/build-<reviewed-revision>/`,
with the eng/vars-derived host and absolute protected paths loaded via
the explicit `--env-file /etc/neotales/vaelsend-preview/.env` (the
filled env file is a sibling outside the context, root-only `0600`).
No other account runs Compose here. Stop at the first failed gate.

```bash
# Allocation sanity (fleet baseline: 12 GiB RAM / 128 GB disk VM).
free -m
df -h /
# Gates: available RAM >= 2048 MiB and available root >= 10 GiB.

# Baseline (before deploy): record current listeners and prove the
# preview host has no router yet — later probes are diffed against this.
sudo ss -tlnp
curl -s -o /dev/null -w '%{http_code}\n' "https://$VAELSEND_PREVIEW_HOST/"
# Baseline gates: no vaelsend listeners present (8080/8081/8082 belong
# inside the future namespace only); host answers 404 (no router yet).

# Edge stack healthy, network present, no name collisions, no rival route.
sudo docker ps --format '{{.Names}}\t{{.Status}}'
sudo docker network inspect traefik-proxy --format '{{.Name}}'
sudo docker ps --format '{{.Names}}' | grep -c vaelsend-preview || true
# Gates: Traefik container running; traefik-proxy exists; zero existing
# vaelsend-preview-* containers (a previous stack must be rolled back
# or deliberately adopted first — never run two at once).

# Wildcard TLS actually covers this host (no -k anywhere).
openssl s_client -connect "$VAELSEND_PREVIEW_HOST:443" \
  -servername "$VAELSEND_PREVIEW_HOST" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
# Gate: SAN covers the wildcard apex; subject is NOT the Traefik default cert.

# Digest pinning is resolved here and recorded in the deployment log.
sudo docker buildx imagetools inspect debian:trixie-slim
sudo docker buildx imagetools inspect nginx:1.28-alpine
# Set VAELSEND_RUNTIME_IMAGE / VAELSEND_PROXY_IMAGE to
# <repo>:<exact-tag>@sha256:<digest> from this output. Mismatch with the
# log from static preflight = stop and re-review.

# Rendered config audit before anything starts.
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env config
# Gates: no ports section anywhere; caps as documented; labels show
# entrypoints=websecure, loadbalancer port 8081, and NO tls key;
# host equals the eng/vars-derived value; secret mounts read-only.
```

Also confirm, by attestation from system-admin (names, sizes, and modes
only, never file contents): the config file exists at
`VAELSEND_CONFIG_FILE` and is readable by container uid 10001 in its
own right (see the uid/gid/mode caveat above); the secrets directory
at `VAELSEND_SECRETS_DIR` exists, is mounted read-only, and each
referenced token/key file is a regular file of at most 4 KiB readable
by uid 10001; `[auth]` applications mode is enabled server-side with
exactly the two review identities above (`preview-admin`:
history+admin scopes, no send, empty allowlist; `preview-sender`:
send only, synthetic-only allowlist), attested by id/role/scopes/
allowlist — never by credential value. The credential files are fresh
test-only credentials minted for this preview only (never production
application credentials), and are revoked/removed after it.
Destinations are synthetic
loopback only; and persistence is under `/data`. If any property
cannot be attested, the deploy does not start. (A server that boots
successfully with `[auth]` configured has already proven its
credential files resolved — the integrated server fails startup
closed on an unreadable or invalid token file.)

## Deploy

System-admin only, root-run from the versioned secret-free build
directory. Final pre-build gate first — prove the context contains
only public inputs and that protected files are outside it as
siblings referenced by absolute paths:

```bash
cd /etc/neotales/vaelsend-preview/build-<reviewed-revision>
find . -type f | sort
# Gate: ONLY ./compose.yaml, ./Dockerfile.{server,proxy,fixture},
# ./nginx.conf, ./.dockerignore, ./artifacts/vaelsend-server,
# ./artifacts/fixture_receiver (synthetic profile only), and
# ./ui-build/**. Any .env, vaelsend.toml, secret path, or other file
# inside the context = stop, restage, re-verify. (.dockerignore is
# the second barrier; this physical separation is the first.)
test -f /etc/neotales/vaelsend-preview/vaelsend.toml \
  && test -d /etc/neotales/vaelsend-preview/vaelsend-secrets \
  && test -f /etc/neotales/vaelsend-preview/.env
# Gate: protected siblings exist outside the context; Compose reaches
# them only via the absolute paths in the explicit --env-file below.

sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env build
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env up -d
# Synthetic dispatch tests only:
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env --profile synthetic up -d
```

Re-running `up -d` against an unchanged stack is the no-op check: it
must report containers already running/healthy rather than recreating
into a second application of anything. The fixture profile is never
started for a plain admin-UI review.

## Verification (isolated access)

Run every row; any unexpected success on a refusal row, or any admin
data without server-side authentication, means **roll back first,
investigate second**.

Only system-admin performs credentialed verification, and no
credential value is disclosed to anyone else. Credentials are
protected input only: system-admin stages one-line header files in
the protected parent (mode `0400`, e.g. `preview-admin.header`
containing the `Authorization:` line), probes pass them with
`curl -H @<file>` — no token value ever appears in argv, shell
history, or logs — and the header files are deleted when the session
ends. The bogus-token probe uses a synthetic fake value.

### Edge (through Traefik TLS, no `-k`)

| Probe | Expected |
|---|---|
| `GET https://$VAELSEND_PREVIEW_HOST/` | `200`, HTML shell of the static UI; certificate validates, SAN is the fleet wildcard |
| Browser load of the UI | App boots with no CSP errors in console (the build externalizes the SvelteKit bootstrap — strict VaelJS step since 9125ec9 — so `script-src 'self'` needs no inline allowance; any CSP error = stop, hash-only reviewed fix, never inline widening) |
| `POST /v1/notifications` (any body) | Refused at proxy (`404`), nothing reaches Rust |
| `GET /up`, `/health`, `/healthz` | `404` — Rust health is never proxied |
| `GET /v1/admin/history` without `Authorization` | Proxy `401` with the generic JSON error; no upstream body |
| `GET /v1/admin/history` with a bogus bearer token | Reaches Rust and is refused there with the uniform `401` (failed credential). A `200` here is a hard stop: server-side auth is missing |
| `GET /v1/admin/history` with the preview-sender credential | Server `403` — sender actors are refused across the admin API (no admin role, no history scope), even though the proxy forwarded the header |
| `GET /v1/admin/history` with the preview-admin credential (system-admin only, protected header file) | `200` admin data — the only positive admin probe in this list. A `503` here means no durable AdminStore is wired (fail-closed by design, see gaps): also a hard stop for this preview, not a pass |
| `DELETE /v1/admin/providers/<id>`, `POST /v1/admin/providers` (no id) | `405` / `404` at proxy |
| `/v1/admin/history/`, `//v1/admin/history`, spellings with encoded slashes or dot segments, uppercase variants | Never proxied admin data (proxy refusal or SPA shell) |
| `GET /v1/notifications-ish`, `/api/…`, arbitrary `/v1/*` | Refused (`404`); the SPA shell is acceptable, upstream JSON is not |

### Inside the shared namespace (loopback only)

```bash
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-proxy wget -qO- http://127.0.0.1:8082/healthz
# 200 "ok" — internal listener only.

sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-proxy wget -qO- http://127.0.0.1:8080/up
# 200 — Rust itself, reachable solely from inside the namespace.

# First-start ownership/readability gates (metadata and exit codes only;
# never cat a secret file to "check" it):
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-server test -w /data && echo "volume writable by uid 10001"
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-server test -r /run/secrets/vaelsend.toml && echo "toml readable"
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-server test -r /run/secrets/vaelsend-secrets/<attested-file-name>
# ^ repeat per attested referenced file (names only, from system-admin).
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-server ls -l /run/secrets/vaelsend.toml /run/secrets/vaelsend-secrets
# Names/sizes/modes only — this is the diagnostic if the uid/gid/mode
# caveat above applies on this Compose version.

sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env exec vaelsend-proxy wget -qO- http://127.0.0.1:8080/v1/admin/history
# Refused by the SERVER (401/403) with no Authorization header sent:
# proves server-side auth does not trust the loopback peer.
```

If `test -w /data` fails — the signature of a volume pre-created as
root instead of copy-up from the image — stop the stack, fix ownership
once with the pinned runtime image, and re-probe before proceeding:

```bash
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env stop vaelsend-server vaelsend-proxy
sudo docker run --rm -v vaelsend-preview-data:/data --entrypoint chown \
  "$VAELSEND_RUNTIME_IMAGE" 10001:10001 /data
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env up -d
```

Never "fix" a mount by widening permissions to world-writable or
world-readable; fix ownership to uid/gid 10001 instead.

### Off-namespace refusals

```bash
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env ps
sudo docker port vaelsend-preview-server || true
sudo docker port vaelsend-preview-proxy || true
# Both empty: no host port is published by this stack.

sudo docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'
# Within the documented caps; fixture present only under its profile.

# From the Traefik container, the Rust port must refuse on the container IP:
sudo docker exec "$(sudo docker ps -qf name=traefik)" wget -qO- \
  "http://$(sudo docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' vaelsend-preview-server):8080/up" \
  || echo "refused as expected"
```

### Logs

The proxy writes no access log and has no `log_format`, so no
Authorization value can be logged by that layer; the Rust server logs
no header values either. Confirm without printing secrets into tickets:

```bash
sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env logs --since 10m 2>/dev/null | grep -ci authorization
# Gate: 0. Never paste raw logs anywhere; counts and redacted excerpts only.
```

## Rollback

Rollback means: withdraw the route, stop the stack, **preserve the
volume**. System-admin only, root-run from the protected staging
directory, in order:

1. **Withdraw the route first.** Stop the namespace-owning server
   container — its Traefik labels are the discovery surface, so the
   router disappears from the edge immediately:

   ```bash
   sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env stop vaelsend-server vaelsend-proxy
   ```

2. **Stop the stack without touching data:**

   ```bash
   sudo docker compose --env-file /etc/neotales/vaelsend-preview/.env --profile synthetic down
   ```

   `down` **without `-v`** keeps the named volume. Never run
   `down -v`, never `sudo docker volume rm vaelsend-preview-data`, and never
   prune volumes as part of a preview rollback. Weekly host cleanup
   likewise never deletes named volumes; volume deletion is a separate,
   reviewed action after inspection.
3. **Confirm the withdrawal:** `curl -s -o /dev/null -w '%{http_code}\n'
   "https://$VAELSEND_PREVIEW_HOST/"` now returns Traefik's `404`, and
   `sudo docker volume inspect vaelsend-preview-data` still succeeds.
4. **Redeploy the previous reviewed build** by restaging its artifacts
   (previous binaries + previous `ui/build`) into the protected staging
   directory (hashes verified, reviewed files only), rebuilding
   images, and repeating the verification table. Images are retained
   locally after rollback for forensics; do not delete them during an
   incident. Staged credential/header files stay in the protected
   parent for investigation until a separate reviewed cleanup removes
   them.
5. The preserved volume is inspected (and only then pruned, if ever) by
   a separate reviewed step with its contents handled as sensitive
   operational data, synthetic or not.

## Gaps and blockers

Nothing in this directory deploys until every item here is closed by
the integrated build and re-verified with `preflight.vts`:

1. **Admin API exists in the integrated build (8affec6), not at this
   branch's base.** `/v1/admin/*`
   routes, the exact path/method matrix, and the `{id}` shape assumed
   above must be confirmed against the integrated implementation;
   `nginx.conf` and the validator's expected-route list are updated in
   the same change if the real shapes differ (including whether the
   session route is singular as written here).
2. **Server-side authorization core exists at 8affec6; the store does
   not.** Applications mode (roles, scopes, per-app destination
   allowlists — including the `preview-admin` no-send separation and
   the separate synthetic-only `preview-sender` above) and the admin
   role/scope guards are implemented server-side in the integrated
   build, and sender, legacy-bearer, and local-trust actors are
   refused across the admin API. A durable `LedgerAdminStore`
   implementation exists in the integrated build, but the shipped
   binary wires no store yet (the runtime branch owns that wiring):
   with no store wired into the binary, every admin
   endpoint fails closed `503` after auth — never simulate data. This
   preview therefore deploys only once the ledger adapter is wired and
   persisted under `/data`; the bogus-token (`401`), sender-token
   (`403`), and direct-loopback probes above remain the acceptance
   tests that the proxy is not the only gate.
3. **Persistence contract is unconfirmed.** The named volume is mounted
   at `/data`, but the exact store path/config key belongs to the
   ledger slice. The read-only secret mount also assumes admin PUTs
   persist to the volume store, not by rewriting the TOML config; if
   the integrated build rewrites its config file, the mount must become
   a writable, volume-backed config arrangement before deploy. The
   secrets-directory scheme (`token_file = "vaelsend-secrets/<name>"`,
   a config-relative subdirectory of the config directory) likewise
   must be confirmed against the integrated resolver at first deploy —
   successful startup with `[auth]` configured plus the `test -r`
   probes are the proof; if the resolver rejects the subdirectory
   component, adjust mount and reference together in the same change
   before enabling auth.
4. **No digests are committed.** `VAELSEND_RUNTIME_IMAGE` and
   `VAELSEND_PROXY_IMAGE` must be resolved to `@sha256:` digests on the
   VM at preflight and recorded in the deployment log; the exact
   `nginx:1.28-alpine` tag must be proven to exist there. This change
   landed with static validation only — no Docker operations were run
   to resolve or verify them.
5. **CSP basis is the externalized bootstrap (9125ec9).** The UI build
   externalizes the SvelteKit bootstrap script via a strict VaelJS
   step (a failure fails the build), so the shipped `ui/build` boots
   under `script-src 'self'` with no inline script — the policy in
   `nginx.conf` needs no inline/eval allowance. The first-deploy
   browser probe still gates: any CSP console error = stop; the only
   permitted fix is a reviewed hash for that exact script, never
   widening to inline allowances.
6. **Shared-namespace Traefik discovery is proven only at first
   deploy.** Labels-on-the-owner is the documented workaround; if the
   edge probe shows no route, stop and review a file-provider fallback
   separately — do not improvise labels onto the proxy container.
7. **The fixture is opt-in and log-silent for a reason.** It prints
   captured bodies; Compose sets its logging driver to `none`. Keep
   the profile off unless a synthetic dispatch test is the explicit
   purpose of the session, and keep its destinations loopback-only.
