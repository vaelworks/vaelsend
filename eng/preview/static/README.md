# VaelSend static-only simulation preview

Simulation-only packaging: serve the static Svelte UI assets in a
browser with **no backend at all**. One pinned, non-root nginx
container serves `ui-build/` assets and refuses every API/health
path at the edge. There is no server process, no fixture, no secret
file, and no volume in this deployment.

> **Why static-only:** the full preview stack (`../README.md`) needs
> operator-provisioned secret files, which cannot currently be
> written by `system-admin`. Until that capability exists, this
> stack lets reviewers verify the UI shell, asset caching, TLS
> routing, and CSP exactly as they will behave in the full stack —
> nothing more. Runtime API calls from the UI are refused by design
> (see route policy); that is expected simulation behaviour.
>
> **Status: packaging only — nothing here is deployed.** The static
> UI assets follow separately: `ui-build/` is staged into the build
> context by a follow-up step and is not committed in this repo.
> The image build fails closed until it is present.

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
vaelsend-static container IP :8081  (single container, own namespace)
  └── nginx (uid 101, read-only rootfs)
        ├── static UI assets (ui-build/, baked into the image)
        ├── ALL /v1 and /v1/* refused (404) — there is no upstream
        ├── /up, /health, /healthz refused on the edge listener
        └── 127.0.0.1:8082/healthz internal only (probes/healthcheck)
```

Properties:

- **No upstream exists.** The nginx config contains no proxying at
  all; API-shaped paths cannot reach any process because there is
  no process behind the proxy to reach.
- **No published ports.** The service declares no `ports:`. The only
  listener reachable from another container is `:8081` on the
  VM-local Docker network, fronted by the host Traefik TLS edge.
- **No secrets, no volumes, no env file.** This deployment needs
  only two non-secret parameters (derived host, digest-pinned image
  ref), exported in the system-admin root shell. Nothing is read
  from secret files because there are none.
- **No router-level `tls` label, ever.** In Traefik v3 any router
  `tls` key replaces the `websecure` wildcard certificate and falls
  back to the TRAEFIK DEFAULT CERT. Omitting it inherits the fleet
  wildcard (Atlas `test-hosting-vms.md`, Traefik recipe).
- **Budget: 128 MiB / 0.1 CPU** for the single asset server, with
  swap pinned to the memory cap.
- **Mutually exclusive with the full stack.** Both stacks claim the
  same host; never run them at the same time. The baseline gate
  below proves no rival router/container exists before deploy.

## Files

| File | Purpose |
|---|---|
| `compose.yaml` | The single static service: Traefik labels, caps, healthcheck. No secrets, volumes, or env file. |
| `Dockerfile.static` | Static assets on digest-pinned `nginx:1.28-alpine`, uid 101; in-image normalization (dirs `0550`, files `0440`, symlinks rejected) plus a uid-101 readability proof for the config and every asset at build. |
| `nginx.conf` | Asset serving only: strict CSP, immutable caching, refusal of all `/v1`, `/v1/*`, and health paths on the edge. |
| `.dockerignore` | Deny-by-default context: permits only `Dockerfile.static`, `nginx.conf`, and `ui-build/` assets. |
| `preflight.vts` | Static validator (VaelJS) for this packaging: no Docker, no network, no credentials. |

## Route policy (the whole surface)

| Request | Result |
|---|---|
| `GET`/`HEAD` static assets, SPA routes | `200` from `ui-build/` |
| `GET`/`HEAD /_app/immutable/*` | `200`, single `Cache-Control: public, max-age=31536000, immutable` header (one-year lifetime, no duplicate max-age) |
| `GET /index.html` (and SPA fallback) | `200`, `Cache-Control: no-cache`, full security headers |
| any method on `/v1` or `/v1/*` (incl. `/v1/notifications`, `/v1/admin/*`) | `404` at the edge proxy — refused, never forwarded |
| `/up`, `/health`, `/healthz` on the edge listener | `404` |
| non-GET/HEAD on static paths | `405` |
| dotfile segments | `404` |
| `GET /healthz` on `127.0.0.1:8082` (same namespace only) | `200` internal probe; not reachable via Traefik |

The strict CSP (`default-src 'self'`, no inline/eval allowances)
matches the tested build: the UI build externalizes the SvelteKit
bootstrap via a strict VaelJS step (since 9125ec9; a failure fails
the build), so the shipped assets boot under `script-src 'self'`
with no inline script. The first-deploy browser probe still gates:
any CSP console error = stop, and the only permitted fix is a
reviewed hash for that exact script.

## Staging (separate, secret-free, versioned)

Locally, copy the reviewed public inputs from `eng/preview/static/`
into a versioned build directory — on the VM under the protected
parent `/etc/neotales/vaelsend-static/` (root:root, mode `0700`):

```text
/etc/neotales/vaelsend-static/            root:root  0700
└── build-<reviewed-revision>/            root:root  0750   <- secret-free build context
    ├── compose.yaml
    ├── Dockerfile.static
    ├── nginx.conf, .dockerignore
    └── ui-build/                          <- staged by follow-up step
```

There is no env file and there are no secret files to stage: the
only parameters are the non-secret exports in the Deploy section.
The deny-by-default `.dockerignore` is the second barrier; the
pre-build listing gate below is the proof. Record the SHA-256 of
every staged file in the deployment log (outside the repo).

## Preflight

### 1. Static (any host, no Docker)

Run as any unprivileged simulation user: no Docker socket, no
credentials, and no host access needed (only the optional
`--derive-host` mode reads Atlas eng/vars on the operator host, to
resolve the host exactly as the runbook prescribes).

```bash
vjs eng/preview/static/preflight.vts
vjs eng/preview/static/preflight.vts --derive-host   # vaelsend.<traefik apex> via eng/vars
vjs eng/preview/static/preflight.vts --require-ui    # once ui-build/ is staged here
```

The static pass asserts: required files present; no published
ports; no secrets/volumes/env file/dependencies in Compose;
Traefik labels with `websecure` and no router `tls` key;
digest-pinned image guard; memory/CPU caps; `.dockerignore`
deny-by-default permitting only the static Dockerfile, `nginx.conf`,
and `ui-build/`; nginx with no upstream proxying, logging off,
strict CSP, and refusal of `/v1`, `/v1/*`, and health paths.

### 2. Baseline, capacity, and route (Traefik VM, system-admin only, root-run)

Every command below is run by `system-admin` only, as root, from the
versioned build directory, with the non-secret parameters exported
(there is no env file to load). Stop at the first failed gate.

```bash
cd /etc/neotales/vaelsend-static/build-<reviewed-revision>
export VAELSEND_STATIC_HOST=vaelsend.<traefik-domainApex-from-eng-vars>
# Baseline (before deploy): record listeners and prove no router yet.
sudo ss -tlnp
curl -s -o /dev/null -w '%{http_code}\n' "https://$VAELSEND_STATIC_HOST/"
# Baseline gates: no vaelsend-static listeners; host answers 404.

free -m
df -h /
# Gates: available RAM >= 2048 MiB and available root >= 10 GiB.

sudo docker ps --format '{{.Names}}\t{{.Status}}'
sudo docker network inspect traefik-proxy --format '{{.Name}}'
sudo docker ps --format '{{.Names}}' | grep -c vaelsend-static || true
# Gates: Traefik running; traefik-proxy exists; zero vaelsend-static
# containers; the full vaelsend-preview stack is NOT running
# (same host — never both stacks at once).

openssl s_client -connect "$VAELSEND_STATIC_HOST:443" \
  -servername "$VAELSEND_STATIC_HOST" </dev/null 2>/dev/null \
  | openssl x509 -noout -subject -issuer -dates -ext subjectAltName
# Gate: SAN covers the wildcard apex; subject is NOT the Traefik default cert.

sudo docker buildx imagetools inspect nginx:1.28-alpine
export VAELSEND_STATIC_PROXY_IMAGE=nginx:1.28-alpine@sha256:<digest-from-this-output>
# Gate: digest recorded in the deployment log; mutable tag alone refused.

sudo docker compose config
# Gates: no ports, no secrets/volumes; caps as documented; labels show
# entrypoints=websecure, loadbalancer port 8081, NO tls key; host matches
# the eng/vars-derived value.
```

## Deploy

Final pre-build gate first — prove the context beside it contains
only the public inputs listed above (plus `ui-build/` once staged):

```bash
find . -type f | sort
# Gate: ONLY ./compose.yaml, ./Dockerfile.static, ./nginx.conf,
# ./.dockerignore, and ./ui-build/**. Anything else = stop, restage.

sudo docker compose build
```

**Do not start the service yet.** Order is mandatory:
build → isolated smoke → `compose up`, and the last step is
forbidden until the smoke passes completely.

### Pre-cutover isolated smoke (mandatory, after build, before up)

The previous static deployment was rolled back: the root page
served, but hashed assets failed — nested staging directories
arrived root:root `0750`, which the uid-101 workers could not
traverse, and the distro-shipped webroot is root-owned by default.
Host permissions are never the fix (do not chmod host staging
trees). The image instead creates a dedicated webroot
(`/srv/vaelsend-static`, owned 101:101) before copying assets,
normalizes modes in-image (dirs `0550`, files `0440`, symlinks
rejected), and proves readability as uid 101 at build. Before any
edge exposure, prove the built image alone serves every hashed asset
in isolation — real nginx, `--network none`, **no published
ports**, no Traefik labels, not on any proxy network. First confirm
no stale smoke container with this exact name exists
(`sudo docker ps -a --filter name=vaelsend-static-smoke` empty):

```bash
sudo docker run --rm -d --network none --name vaelsend-static-smoke \
  vaelsend-static:preview
for attempt in $(seq 1 30); do
  sudo docker exec vaelsend-static-smoke wget -qO- \
    http://127.0.0.1:8082/healthz >/dev/null 2>&1 && break
  sleep 1
done
sudo docker exec vaelsend-static-smoke wget -qO- \
  http://127.0.0.1:8082/healthz >/dev/null

# Successful, nonempty enumeration; count must equal staged ui-build.
ASSETS=$(mktemp)
sudo docker exec vaelsend-static-smoke \
  find /srv/vaelsend-static -type f | sort > "$ASSETS"
test -s "$ASSETS"
test "$(wc -l < "$ASSETS")" -gt 0
test "$(wc -l < "$ASSETS")" = "$(find ui-build -type f | wc -l)"

# Every asset: fetched successfully (status/body) via loopback; for
# every immutable asset, exactly one correct `Cache-Control` header per immutable asset (asserted individually, never sampled).
fail=0
while IFS= read -r file; do
  rel=${file#/srv/vaelsend-static}
  if ! headers=$(sudo docker exec vaelsend-static-smoke \
      wget -S -O- "http://127.0.0.1:8081$rel" 2>&1 >/dev/null); then
    echo "FAIL $rel (request)"; fail=1; continue
  fi
  case "$rel" in
    /_app/immutable/*)
      count=$(printf '%s\n' "$headers" | grep -ci '^Cache-Control:')
      value=$(printf '%s\n' "$headers" | grep -i '^Cache-Control:' \
        | sed 's/^[^:]*:[[:space:]]*//' | tr -d '\r')
      if [ "$count" != 1 ] \
        || [ "$value" != "public, max-age=31536000, immutable" ]; then
        echo "FAIL $rel Cache-Control count=$count value=$value"; fail=1
      fi
      ;;
  esac
done < "$ASSETS"

# Root, index, and SPA fallback: identical body digest + exactly one
# no-cache header each (regression: `/` once returned 200 HTML
# without no-cache by bypassing the index location). Edge refusals
# are re-asserted here too, all before cutover:
sudo docker exec vaelsend-static-smoke sh -c '
set -eu
cd /srv/vaelsend-static
expected=$(sha256sum index.html | cut -d" " -f1)
for p in / /index.html /vaelsend-static-spa-check; do
  headers=$(wget -S -O /tmp/smoke-body "http://127.0.0.1:8081$p" 2>&1 >/dev/null)
  test "$(printf "%s\n" "$headers" | grep -ci "^Cache-Control:")" = 1
  printf "%s\n" "$headers" | grep -qi "^Cache-Control: no-cache"
  test "$(sha256sum /tmp/smoke-body | cut -d" " -f1)" = "$expected"
done
for p in /v1 /v1/admin/history /v1/notifications /up /health /healthz; do
  if wget -qO- "http://127.0.0.1:8081$p" >/dev/null 2>&1; then
    echo "FAIL $p unexpectedly succeeded"; exit 1
  fi
done
wget -S -O- --post-data=x http://127.0.0.1:8081/index.html \
  >/dev/null 2>/tmp/smoke-post-headers || true
grep -q "405" /tmp/smoke-post-headers
' || fail=1

# Digest: in-container file hashes must diff-clean against the
# staged ui-build hashes (all assets, currently 32).
EXPECTED=$(mktemp); ACTUAL=$(mktemp)
(cd ui-build && find . -type f -exec sha256sum {} +) \
  | sort -k2 > "$EXPECTED"
sudo docker exec vaelsend-static-smoke sh -c \
  'cd /srv/vaelsend-static && find . -type f -exec sha256sum {} +' \
  | sort -k2 > "$ACTUAL"
diff "$EXPECTED" "$ACTUAL" || fail=1

# Stop ONLY this exact smoke container (--rm removes it on stop).
# Never force-remove or prune other resources; if stop fails,
# inspect this exact container manually and touch nothing else.
sudo docker stop vaelsend-static-smoke || fail=1
test "$fail" = 0
```

Approved alternative transport (system-admin only): enter the smoke
container's network namespace from the host with `nsenter`
(`sudo nsenter -t $(sudo docker inspect -f '{{.State.Pid}}' vaelsend-static-smoke) -n curl -fsS -D - -o /dev/null http://127.0.0.1:8081<asset>`)
and apply the identical per-asset assertions. Never substitute a
published port for this isolation.

Gate: enumeration succeeded and is nonempty with a count matching
staged `ui-build/`; **every** asset fetched successfully
(status/body); every immutable asset carries exactly one correct
`Cache-Control` header (`public, max-age=31536000, immutable` — no
duplicate max-age); container digests diff-clean against staged
hashes. Root, index, and SPA-fallback responses must also share the
`index.html` body digest with exactly one `no-cache` header each,
and the edge refusals (`/v1` + health `404`, static `POST` `405`)
must hold inside the isolated container. Any failure means do not
deploy; fix the image/context,
never host permissions, and never force-clean other resources.

### Step 3 — start via Compose (only after the smoke passes)

```bash
sudo docker compose up -d
```

Re-running `up -d` unchanged is the no-op check: containers must
report already running/healthy, not a second application.

## Verification (isolated access)

Diff every result against the baseline recorded above. Any
unexpected listener, published port, or API-shaped response is a
hard stop: roll back first, investigate second.

| Probe | Expected |
|---|---|
| `GET https://$VAELSEND_STATIC_HOST/` and `GET /index.html` | Both `200` with identical body digest and exactly one `Cache-Control: no-cache` header each; certificate validates against the fleet wildcard (no `-k`) |
| `GET` an unknown SPA route | `200`, same body digest and single `no-cache` header as `/` and `/index.html` (internal redirect, never a direct directory-index serve) |
| Browser load of the UI | Shell boots, no CSP console errors; runtime API calls fail by design (refused below) |
| Hashed asset under `/_app/immutable/` | `200` with long-lived immutable caching |
| `GET /v1`, `GET /v1/admin/history`, `POST /v1/notifications` | `404` at the edge — refused, nothing upstream exists to receive them |
| Any `/v1/*` with a synthetic bogus `Authorization` header | Still `404` (no credential is honoured; there is no backend) |
| `GET /up`, `/health`, `/healthz` (edge) | `404` |
| `POST` to a static path | `405` |
| Encoded/doubled-slash spellings of API paths | Never API data (refusal, or the SPA shell at most) |

```bash
sudo docker compose exec vaelsend-static wget -qO- http://127.0.0.1:8082/healthz
# 200 "ok" — internal loopback listener only.

sudo docker compose ps
sudo docker port vaelsend-static || true
# Port list empty: no host port is published by this stack.
sudo ss -tlnp
# Diff against baseline: no new host listeners (8080/8081/8082 stay
# inside the container namespace; 8081 is reached only via the
# traefik-proxy Docker network).

sudo docker stats --no-stream --format '{{.Name}}\t{{.MemUsage}}\t{{.CPUPerc}}'
# Within the documented 128 MiB / 0.1 CPU caps.

sudo docker compose logs --since 10m 2>/dev/null | grep -ci authorization
# Gate: 0. Access logging is off; never paste raw logs into tickets.
```

## Rollback

System-admin only, root-run from the versioned build directory:

1. **Withdraw the route first** — stop the only container; its
   Traefik labels are the discovery surface, so the router
   disappears from the edge immediately:

   ```bash
   sudo docker compose stop vaelsend-static
   ```

2. **Remove the stack.** There are no volumes and no secret files
   in this deployment, so nothing needs preserving:

   ```bash
   sudo docker compose down
   ```

3. **Confirm withdrawal:** the edge host answers Traefik `404`
   again, matching the baseline. Images are retained locally for
   forensics; staging contents are retained until a separate
   reviewed cleanup removes them.

## Gaps

1. **UI assets follow separately.** The build fails closed until
   `ui-build/` (with `index.html`) is staged into the context.
   Until then this stack cannot deploy — by design.
2. **Simulation only.** The UI shell renders, but every runtime
   API call is refused (`404`). No session, history, queue, or
   config data exists in this deployment; do not judge data
   flows from it.
3. **Full preview remains blocked** on secret-file provisioning
   (the reason this static stack exists). Nothing here unblocks
   `/v1/admin/*` or `/v1/notifications`; those stay loopback-only
   in the full stack when it deploys.
4. **No digests are committed.** `VAELSEND_STATIC_PROXY_IMAGE`
   must be resolved to an `@sha256:` digest at preflight and
   recorded in the deployment log.
5. **Mutual exclusivity.** The static and full stacks claim the
   same host and must never run concurrently; the baseline gate
   enforces this at deploy time.
