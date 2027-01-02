# Installation

## Requirements

| | Minimum | Notes |
|---|---|---|
| Docker | 24+ with Compose v2 | `docker compose version` |
| RAM | 2 GB | 4 GB+ if you enable inline CVE scanning under load |
| Disk | 10 GB | Grows with cached artifacts; see [Operations](operations.md#storage) |
| CPU | 2 cores | The registry is I/O bound, not CPU bound |

Nothing else is needed on the host. Postgres, Valkey, and the application are
all containers, and the application image is built locally from the included
`Dockerfile` — nothing is pulled from an image registry.

Postgres and Valkey sit on an internal network (`backend`) that only the app
joins; it has no route out. The app and the optional scanner share a second
network for the published port, upstream traffic and the scanner API. The
scanner, which unpacks untrusted image layers, cannot open a connection to
either data service, and both of them need a password.

The app container runs unprivileged, on a read-only root filesystem, with all
Linux capabilities dropped and a PID limit. Only the data volume and a small
tmpfs are writable. If you add a sidecar or change the entrypoint, expect to
adjust that rather than assume a writable filesystem.

---

## Quick start

```bash
git clone <your-fork> minireg
cd minireg
cp .env.example .env

# Generate the secrets
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
python3 -c "import secrets; print('CREDENTIAL_KEY=' + secrets.token_urlsafe(48))"
python3 -c "import secrets; print('POSTGRES_PASSWORD=' + secrets.token_urlsafe(32))"
python3 -c "import secrets; print('REDIS_PASSWORD=' + secrets.token_urlsafe(32))"

$EDITOR .env          # paste those in, and set PUBLIC_URL
chmod 600 .env        # it holds every secret this deployment has

docker compose up -d --build
```

**The app refuses to start in production with a placeholder or short
`SECRET_KEY`.** It signs session cookies and, unless `CREDENTIAL_KEY` is set
separately, derives the key that encrypts stored upstream credentials — so a
guessable value lets anyone mint an admin session and read every credential you
have saved. The startup check inspects the value rather than merely testing
that one is present, because the shipped example would pass that.

Setting `CREDENTIAL_KEY` separately is what lets you rotate `SECRET_KEY` later
without losing every stored upstream credential.

Then read the initial admin password. If you left `BOOTSTRAP_ADMIN_PASSWORD`
blank, one is generated and written to a `0600` file on the data volume:

```bash
docker compose exec minireg python -c "print(open('/data/initial-admin-password').read())"
```

(`python -c` rather than `cat`: the image may be built on a hardened base with
no shell utilities in it. See [Hardened base image](#hardened-base-image).)

It is deliberately not printed to the container log: Docker's json-file driver
keeps stdout for the life of the container, so anyone with the docker socket
or a log shipper could read it indefinitely. Sign in, change the password, then
delete the file:

```bash
docker compose exec minireg python -c "import os; os.remove('/data/initial-admin-password')"
```

Open the `PUBLIC_URL` you configured and sign in.

Running the backend from a checkout with `uvicorn` instead of the image? The
web UI is served from `backend/app/static`, which is gitignored and only built
by the Dockerfile, so rebuild it first (`cd frontend && npm ci && npm run
build`) or you get a stale or missing UI. See the README's Development section.

---

## The one setting that must be right

**`PUBLIC_URL`.**

Every tarball URL in an npm packument and every file URL in a PyPI simple-index
page is rendered against it. If it doesn't match the address clients actually
use — scheme, host, *and* port — then metadata will look perfectly correct while
`npm install` fails with connection errors, because the client is being told to
fetch artifacts from an address that doesn't resolve.

| Deployment | `PUBLIC_URL` |
|---|---|
| Local testing | `http://localhost:8000` |
| Behind a TLS proxy | `https://registry.example.com` |
| Non-standard port | `https://registry.example.com:8443` |

Change it later and you must restart the app. Packuments and simple pages
already rendered into Valkey keep the old URLs until they expire, within
`META_CACHE_TTL` (60s by default). Restarting the app does not clear them —
Valkey is a separate container — and **Storage → Run garbage collection** does
not either. To clear them at once, flush Valkey, which holds nothing but
caches, locks and rate-limit counters:

```bash
docker compose exec redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli FLUSHDB'
```

---

## First-run checklist

1. **Sign in** and change the admin password (**Account**).
2. **Add upstreams** (**Upstreams → Add upstream**):

   | Ecosystem | Type | URL | Tier |
   |---|---|---|---|
   | npm | npm registry | `https://registry.npmjs.org` | 1 |
   | PyPI | PyPI simple index | `https://pypi.org/simple` | 1 |
   | cargo | cargo sparse index | `https://index.crates.io` | 1 |

   Without at least one upstream, only packages published directly to this
   registry will resolve.

   These three serve their files from separate CDN hosts, which are already in
   the default `UPSTREAM_ARTIFACT_HOSTS`. If you add an upstream that serves
   artifacts from somewhere else, add that host too or downloads will fail with
   a 502 naming it — artifact URLs come out of upstream metadata, so they are
   only fetched from hosts you have allowed.
3. **Test each upstream** with the *Test* button.
4. **Reserve your internal namespaces** if you have an internal upstream. On
   that upstream, set **Reserved names** to something like `@corp/*`. Names
   matching it are then only ever resolved from upstreams that claim them, so a
   public registry cannot answer for an internal package — which is the shape
   of a dependency-confusion attack.
5. **Create an API token** (**API tokens → New token**). Scope it: a token can
   never grant scopes it does not itself hold, so a `read` token stays a read
   token even if it leaks.
6. **Point a client at it** — see [Using the registry](usage.md).

### Publishing your own packages

Publishing is refused for any name an upstream already serves — that is what
stops one leaked publish token replacing `lodash` for everyone using the
mirror. For genuinely private packages, either use a namespace no public
registry has (`@yourcompany/*`), or have an admin add the name to the
`publish_namespaces` setting.

The first person to publish a name owns it. Only they, or an admin with an
admin-scoped credential, can publish further versions, move dist-tags,
deprecate, or unpublish it. A version that is unpublished cannot be republished
with different content.

---

## Behind a reverse proxy

Client addresses drive rate limiting, the login throttle, the CLI approval
screen and every audit record, so the registry is careful about where it gets
them from.

Two settings govern it, and the defaults are right for the shipped topology
(proxy on the same host, app bound to loopback):

| Variable | Default | Meaning |
|---|---|---|
| `TRUSTED_PROXY_IPS` | the private ranges plus loopback | Peers whose forwarding headers are read at all |
| `TRUSTED_PROXY_HOPS` | `1` | How many proxies are in front |

A request from anywhere outside `TRUSTED_PROXY_IPS` is treated as coming
straight from the client and its `X-Forwarded-For` is ignored entirely. From a
trusted peer, the address is taken **`TRUSTED_PROXY_HOPS` entries from the
right**. Everything further left was written by the caller.

That means **either style of proxy config is safe**. Appending is the common
one and works because your proxy's entry ends up rightmost:

```
client sends nothing        ->  "203.0.113.9"                 -> 203.0.113.9
client forges a header      ->  "1.2.3.4, 203.0.113.9"        -> 203.0.113.9
```

Overwriting works too, and leaves a single entry. Add a hop for each additional
proxy: behind Cloudflare in front of your own nginx, set `TRUSTED_PROXY_HOPS=2`.

### nginx

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name registry.example.com;

    ssl_certificate     /etc/ssl/certs/registry.pem;
    ssl_certificate_key /etc/ssl/private/registry.key;

    # Cap each request at the proxy as well as in the app. This example
    # matches MAX_PUBLISH_BYTES (160 MiB); raise it if you accept larger
    # requests, such as single-request OCI layer uploads.
    client_max_body_size 160m;
    proxy_read_timeout 300s;
    proxy_buffering off;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

### Caddy

```caddy
registry.example.com {
    reverse_proxy 127.0.0.1:8000
    request_body {
        max_size 160MB
    }
}
```

Caddy sets `X-Forwarded-For` correctly on its own; no `header_up` is needed.

### Traefik

```yaml
labels:
  - traefik.enable=true
  - traefik.http.routers.minireg.rule=Host(`registry.example.com`)
  - traefik.http.routers.minireg.tls=true
  - traefik.http.routers.minireg.middlewares=minireg-body-limit
  - traefik.http.middlewares.minireg-body-limit.buffering.maxrequestbodybytes=167772160
  - traefik.http.services.minireg.loadbalancer.server.port=8000
```

Traefik buffers request bodies with this middleware and rejects any request
over 160 MiB. This example matches `MAX_PUBLISH_BYTES`. Set the proxy limit
to fit the largest request you intend to accept, including OCI upload requests
if you accept layers in larger chunks or in a single request.

Then set `PUBLIC_URL=https://registry.example.com` and, if the proxy is on the
same host, leave `BIND_ADDRESS=127.0.0.1` so the app is not directly reachable.

---

## Exposing it directly

Only if you are not using a proxy:

```env
BIND_ADDRESS=0.0.0.0
PORT=8000
# Nothing in front of the app, so nothing may claim to be a proxy.
TRUSTED_PROXY_IPS=
```

**Set `TRUSTED_PROXY_IPS=` (empty) when you do this.** It defaults to the
private ranges because the shipped layout reaches the container over the Docker
bridge. Bind to `0.0.0.0` on a LAN without clearing it and every machine on
that LAN is treated as a trusted proxy, free to set its own address in a
header — and with it, its own rate-limit bucket and audit trail.

Do not expose the app directly outside a trusted LAN. There is no TLS in the
app itself, so API tokens travel in cleartext over HTTP. The app limits the
bodies it reads, but a reverse proxy can reject oversized requests before they
reach the app. Use a TLS reverse proxy with a request body limit.

### The trusted-gateway log lines

Two log lines watch for the mistake above.

**At startup, an INFO line** says when `TRUSTED_PROXY_IPS` trusts the
container's own gateway, which the default private ranges do:

```
TRUSTED_PROXY_IPS trusts 172.18.0.1, this container's gateway. Docker's port relay connects from that address, …
```

Docker's port relay connects from that gateway, so everything that reaches
the published port arrives from a trusted address. That is the shipped layout
and it is safe while only your reverse proxy can reach the port
(`BIND_ADDRESS=127.0.0.1`). Nothing to do.

**A WARNING, once per process,** the first time a request arrives from the
gateway with no `X-Forwarded-For`:

```
A request arrived from 172.18.0.1, this container's gateway, with no X-Forwarded-For. …
```

A reverse proxy always adds that header, so this is a client reaching the
published port directly. Such a client could have sent its own
`X-Forwarded-For` and chosen the address used for its rate-limit bucket and
the audit log. Fix it in one of three ways:

- keep the app behind the proxy and bind the port to loopback
  (`BIND_ADDRESS=127.0.0.1`);
- narrow `TRUSTED_PROXY_IPS` to the proxy's own address;
- with nothing in front, set `TRUSTED_PROXY_IPS=` (empty), as above.

If the request was your own `curl` to the port from the Docker host, the
warning is harmless.

---

## Hardened base image

Both images (the registry and the scanner) build on `python:3.14-slim` by
default. They can instead be built on a
[Docker Hardened Image](https://docs.docker.com/dhi/), whose runtime has no
shell, package manager or `curl`. Pass a matching pair: the `-dev` variant
installs the dependencies, and the plain variant ships them.

```bash
docker build \
  --build-arg PYTHON_BUILDER_IMAGE=dhi.io/python:3.14-debian13-dev \
  --build-arg PYTHON_RUNTIME_IMAGE=dhi.io/python:3.14-debian13 \
  -t minireg .
```

The same two arguments work for `scanner/Dockerfile`. Use the `debian13`
variants, not `alpine`: the hashed lock and Trivy are built for glibc, the
same as slim. `dhi.io` needs a Docker login, or point the arguments at a mirror
that serves it. In CI, set `USE_DHI=true`, and set `DHI_PYTHON_IMAGE` too for a
mirror.

Both bases behave the same way: uid 10001 (10002 for the scanner), a
read-only root, and the same `/data` layout. Every command in these docs that
runs inside the container uses `python`, so they work on either base. With no
shell in the image, debug it with `docker debug` rather than
`docker compose exec minireg sh`.

---

## Upgrading

```bash
git pull
docker compose up -d --build
```

Schema changes are applied at startup: tables are created if missing, and new
*additive* columns are applied from a list in `backend/app/db.py`, under a
Postgres advisory lock so replicas starting together do not race each other.
There is no migration framework, so anything destructive (a drop, a rename, a
type change) has to be handled manually — see
[Operations](operations.md#backups).

Back up the database before upgrading.

### Upgrading to this release

Operator-visible changes:

- **`POSTGRES_PASSWORD` and `REDIS_PASSWORD` are now required.** The compose
  file refuses to start without them. `POSTGRES_PASSWORD` no longer falls back
  to `minireg`: if your `.env` never set it, the existing database still has
  that password, so either set `POSTGRES_PASSWORD=minireg` or change it in the
  database first (`docker compose exec postgres psql -U minireg -c "ALTER USER
  minireg PASSWORD '<new>'"`) and then in `.env`. `REDIS_PASSWORD` is new:
  generate one (`python3 -c "import secrets; print(secrets.token_urlsafe(32))"`);
  Valkey holds only caches, so nothing needs migrating. Both go into URLs, so
  keep them URL-safe.
- **Two new columns on `package_versions`** (`has_advisories`,
  `is_malicious`) are added and backfilled from the stored advisory links at
  startup. A version that has no advisories is no longer caught by a CVE range
  starting at 0, and a version named by a `MAL-*` advisory is blocked
  whenever the CVE policy is enabled, also with **Only block when a fix
  exists** on. See [Package policy](policy.md#cve-policy).
- **Postgres and Valkey moved to an internal network.** They are on `backend`
  (no route out, only the app attached); the scanner stays on `minireg` with
  the app. `docker compose up -d` recreates the containers. Anything else you
  attached to the old network to reach Postgres or Valkey must join
  `minireg_backend` instead. Flushing Valkey now needs the password, e.g.
  `docker compose exec redis sh -c 'REDISCLI_AUTH="$REDIS_PASSWORD" valkey-cli FLUSHDB'`.
- **Private-address upstreams need the flag for metadata too.**
  `UPSTREAM_ALLOW_PRIVATE_ADDRESSES` and `UPSTREAM_ALLOW_PLAINTEXT_HTTP` now
  govern packument, simple-page, index and search requests, not only artifact
  downloads. An internal upstream on a private address or plain `http://`
  that worked before stops resolving (it shows as unhealthy) until you set
  the flag. Metadata redirects are also checked hop by hop now. See
  [Upstream trust](configuration.md#upstream-trust).
- **To stop serving what an upstream supplied, delete it; disabling is a
  pause.** Deleting an upstream now removes, at once, the cached versions and
  artifacts that it alone supplied. Disabling stops fetches from it and marks
  the ecosystem stale, but keeps serving what is cached. See
  [Changing, disabling and deleting upstreams](configuration.md#changing-disabling-and-deleting-upstreams).
- **A higher tier now displaces lower-tier versions.** When a tier answers for
  a name with at least one version, versions cached from a lower tier that it
  does not list are removed, and the log says so.
- **Outbound proxies are honoured again.** Package upstream traffic follows
  `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`.
- **Cross-site writes with the session cookie are refused** with `403`.
  Scripts that drive the API with a cookie copied from a browser should use an
  API token.
- **Read-only tokens can no longer manage tokens.** Listing, creating and
  revoking tokens needs a session or an admin-scoped token.
- **`STORAGE_QUOTA_BYTES` now evicts** least-recently-used cached upstream
  artifacts instead of failing downloads once the quota is reached.
- **Docker clients that list only single-platform manifest types** in
  `Accept` now get `MANIFEST_UNKNOWN` for a multi-platform index, instead of an
  index they cannot parse. docker, containerd and podman are unaffected.
- **Two new log lines about trusted proxies**: an INFO line at startup and a
  one-time WARNING. See [The trusted-gateway log lines](#the-trusted-gateway-log-lines).
- **The first refresh after the upgrade is a full fetch.** Conditional
  revalidation only starts once a package has been refetched and its
  validators stored.

Python dependencies install from `backend/requirements.lock` with
`--require-hashes`, so two builds of the same commit install byte-identical
dependencies. After changing `backend/requirements.txt`, regenerate it:

```bash
docker run --rm -v "$PWD/backend:/w" -w /w python:3.14-slim sh -c \
  'pip install -q pip-tools && pip-compile --generate-hashes \
   --no-emit-index-url -o requirements.lock requirements.txt'
```

Generate it inside `python:3.14-slim`, matching the runtime image: markers and
backport packages differ between interpreter versions, so a lock built on a
different Python can install the wrong set. Check the result has no
`--index-url` line before committing — `pip-compile` bakes in whatever the
generating machine's pip config points at, which for anyone using this registry
is an authenticated URL.

---

## What is not exposed

Worth knowing before you go looking for it:

| | |
|---|---|
| `/api/docs`, `/api/openapi.json` | Disabled unless `ENVIRONMENT=dev`. They enumerate every admin route and schema. |
| `/api/metrics` | Admin only. Counters for requests, statuses and fail-open CVE scans. |
| `/api/health/detailed` | Public, but anonymous callers get booleans. Error strings and disk figures need an admin. |
| `/health` | Public and unauthenticated. Runs a real database query, so a wedged pool fails the container healthcheck. |

---

## Uninstalling

```bash
docker compose down          # stop, keep data
docker compose down -v       # stop and delete all data
```

`-v` removes the Postgres database, the Valkey cache, and every cached artifact.
Packages published directly to this registry cannot be recovered from an
upstream — back up the `package-storage` volume first if you have any.
