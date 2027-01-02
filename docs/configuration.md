# Configuration

Every environment variable and admin setting. Configuration lives in two
places, and the split is deliberate:

* **`.env`** — infrastructure. Requires a restart. Database URLs, secrets, the
  public URL, timeouts, feature switches.
* **The admin UI** — policy. Applies immediately, no restart. Upstreams, block
  rules, CVE thresholds, users.

If a setting affects *what the registry serves*, it lives in the UI. If it
affects *how the registry runs*, it lives in `.env`.

---

## Environment reference

### Identity

| Variable | Default | Notes |
|---|---|---|
| `PUBLIC_URL` | `http://localhost:8000` | **Must** match what clients use. See [Installation](installation.md#the-one-setting-that-must-be-right). |
| `APP_NAME` | `minireg` | Used in the `User-Agent` sent to upstreams. |
| `ENVIRONMENT` | `prod` | `dev` enables CORS for the Vite dev server on `:5173`. |
| `LOG_LEVEL` | `INFO` | `DEBUG` is very chatty under load. |

### Secrets

| Variable | Default | Notes |
|---|---|---|
| `SECRET_KEY` | *required* | Signs session cookies and OIDC login state. Changing it logs everyone out. |
| `CREDENTIAL_KEY` | derived from `SECRET_KEY` | Encrypts stored upstream credentials. Set it explicitly if you ever plan to rotate `SECRET_KEY` without re-entering every upstream credential. |
| `METRICS_TOKEN` | empty | Bearer token Prometheus presents to `GET /metrics`. Empty means `/metrics` answers only an admin session or admin-scoped token. |

Rotating `SECRET_KEY` while `CREDENTIAL_KEY` is unset makes existing upstream
credentials undecryptable — they must be re-entered. Set both from the start.

### Database and cache

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://…` | Must use the `asyncpg` driver. The compose file builds it from `POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB`. |
| `POSTGRES_PASSWORD` | none (compose) | **Required** by the compose file, which refuses to start without it. Goes into `DATABASE_URL` as is, so use a URL-safe value. |
| `REDIS_PASSWORD` | none (compose) | **Required** by the compose file: Valkey is started with `--requirepass`, and `REDIS_URL` is built as `redis://:<password>@redis:6379/0`. URL-safe value. |
| `DB_POOL_SIZE` | `20` | Per process. With N replicas, Postgres needs `N × (pool + overflow)` connections. |
| `DB_MAX_OVERFLOW` | `20` | Burst above the pool. |
| `DB_ECHO` | `false` | Logs every SQL statement. Debugging only. |
| `REDIS_URL` | `redis://redis:6379/0` | Optional. Valkey or Redis, same protocol. Put a password in it as `redis://:<password>@host:6379/0`; it is masked in the log. Without it the registry still works, just slower. When it is unreachable the app stops asking it for 2 s at a time, doubling up to 30 s, instead of paying a timeout on every call, and reconnects by itself. |
| `META_CACHE_TTL` | `60` | Seconds a rendered packument / index page stays fresh. After that, the refresh is a conditional request (`If-None-Match` / `If-Modified-Since`) to the upstream that served the document; a `304` just extends freshness, and only versions that changed are rewritten. |
| `META_NEGATIVE_CACHE_TTL` | `30` | How long a "not found" is remembered. |
| `SEARCH_CACHE_TTL` | `120` | Search result caching. |

### Storage

| Variable | Default | Notes |
|---|---|---|
| `STORAGE_PATH` | `/data/packages` | Content-addressed blob store. |
| `STORAGE_QUOTA_BYTES` | `0` | Cap on the package blob store; `0` disables it. Above it, cached upstream artifacts are evicted, least recently used first. See [Limits](#limits). |
| `CACHE_ARTIFACTS` | `true` | Turning this off makes every download a passthrough fetch. |
| `STREAM_CHUNK_SIZE` | `262144` | Read/write chunk size for artifact streaming. |
| `ARTIFACT_DOWNLOAD_TIMEOUT_SECONDS` | `900` | Wall-clock deadline for one upstream artifact download. The upstream read timeout is per chunk, so without this a trickling upstream could hold the download (and every client waiting on it) indefinitely. |

### Access

| Variable | Default | Notes |
|---|---|---|
| `ALLOW_ANONYMOUS_READ` | `true` | `true` = anyone who can reach it can install. The web UI always requires a login regardless. |
| `SESSION_COOKIE` | `minireg_session` | |
| `SESSION_TTL_SECONDS` | `43200` | 12 hours. |
| `TOKEN_PREFIX` | `mrg` | Leading segment of issued API tokens. Changing it invalidates every existing token, since lookup is by prefix. |
| `CLI_TOKEN_TTL_DAYS` | `90` | Lifetime of a token minted by `minireg login` (the device flow). `0` means no expiry. Tokens created on the **API tokens** page set their own expiry. |
| `BOOTSTRAP_ADMIN_USERNAME` | `admin` | Created only when the database has no users at all. |
| `BOOTSTRAP_ADMIN_PASSWORD` | *(generated)* | Blank means one is generated and printed to the log exactly once. |
| `BOOTSTRAP_ADMIN_EMAIL` | `admin@localhost` | Email address recorded on that bootstrap admin. |
| `TRUSTED_PROXY_HOPS` | `1` | Reverse proxies in front of the app. The client address is read this many hops from the right of `X-Forwarded-For`. |
| `TRUSTED_PROXY_IPS` | `127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16` | Peers whose forwarding headers are believed at all. A request from anywhere else is treated as coming straight from the client, header or no header. |

### Upstreams

| Variable | Default | Notes |
|---|---|---|
| `UPSTREAM_TIMEOUT_SECONDS` | `20` | Overridable per upstream in the UI. |
| `UPSTREAM_CONNECT_TIMEOUT_SECONDS` | `5` | |
| `UPSTREAM_MAX_CONNECTIONS` | `100` | Shared pool across all upstreams. |
| `UPSTREAM_MAX_KEEPALIVE` | `40` | Idle keep-alive connections kept open per upstream client pool (package and container upstreams). |
| `UPSTREAM_RETRIES` | `2` | Retries apply to 5xx/429 and transport errors, never to a 404. |
| `UPSTREAM_TIER_PARALLEL` | `true` | Race every upstream in a tier and take the first success. Off = try them one at a time by priority (fewer upstream requests, higher latency). |
| `PUBLISH_SHADOW_CHECK_TIMEOUT_SECONDS` | `10` | Budget for the "does an upstream already serve this name?" check on a publish. If upstreams do not answer in time the publish is **refused**, not allowed — a slow upstream must not be enough to publish a name that shadows a public package. |

### CVE scanning

| Variable | Default | Notes |
|---|---|---|
| `OSV_ENABLED` | `true` | Master switch. |
| `OSV_API_URL` | `https://api.osv.dev` | Point at a mirror if you have one. |
| `OSV_INLINE_SCAN` | `true` | Scan a version the first time it is served. |
| `OSV_INLINE_TIMEOUT_SECONDS` | `4` | Budget for that inline scan. Exceeding it does **not** block the request. |
| `OSV_BATCH_SIZE` | `200` | Versions per OSV batch query. |
| `OSV_TIMEOUT_SECONDS` | `30` | Per-request HTTP timeout for OSV API calls that have no tighter budget of their own (background scans, advisory fetches). The inline scan uses `OSV_INLINE_TIMEOUT_SECONDS`. |
| `OSV_REFRESH_INTERVAL_SECONDS` | `21600` | How often the background task re-scans. |
| `OSV_HOUSEKEEPING_BUDGET_SECONDS` | `600` | Wall-clock the hourly pass spends draining the scan backlog. |
| `OSV_HYDRATE_CONCURRENCY` | `8` | Concurrent advisory fetches per batch. |
| `OSV_CVE_ONLY` | `false` | Ignore advisories with no CVE alias. Malicious-package (`MAL-*`) records are **always** kept regardless. |

Fail-closed is a policy setting, not an environment variable: see
**Block versions that could not be scanned** in [CVE policy](policy.md#unscanned-versions).

### Upstream trust

Artifact URLs come out of upstream metadata, so they are chosen by whoever
controls the upstream. Fetches are restricted to the upstream's own host plus
this allowlist, and never to a private or link-local address.

Metadata requests (packuments, simple pages, index files, search) follow the
same rules. Redirects are followed by hand and every hop is checked again,
the upstream's credentials are dropped once a hop leaves its origin, and the
connection is pinned to the address that was checked, so a DNS answer that
changes in between cannot redirect it.

Package upstream traffic honours `HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY`
in the app's environment. A request sent through a proxy is not pinned,
because the proxy resolves the name; the URL rules above still apply.

| Variable | Default | Notes |
|---|---|---|
| `UPSTREAM_ARTIFACT_HOSTS` | the three public registries' CDNs | Comma-separated. Add a host when an upstream serves files from its own CDN. |
| `UPSTREAM_ALLOW_PRIVATE_ADDRESSES` | `false` | Set for an upstream on an internal address, such as a self-hosted GitLab. Applies to metadata and search as well as artifacts. |
| `UPSTREAM_ALLOW_PLAINTEXT_HTTP` | `false` | Allows `http://` upstreams, for metadata and artifacts alike. |

Per upstream, **Reserved names** claims glob patterns such as `@corp/*`. When
any upstream claims a pattern, matching names are only ever resolved from
upstreams that claim it — a public registry can then never answer for an
internal package, whatever the tier order and whatever the internal upstream
is doing at the time. **Require digest** refuses to cache an artifact the
upstream published no hash for, or only a hash minireg cannot check. A hex
digest (sha256, sha1, md5, blake2b) or an npm `integrity` string counts; for
`integrity` the strongest algorithm listed is checked (sha512, sha384, sha256,
or npm's legacy sha1), and a value that does not decode is a mismatch, not a
pass.

### Container images

Full guide: [Container images](containers.md).

| Variable | Default | Notes |
|---|---|---|
| `DOCKER_ENABLED` | `true` | Serves the OCI distribution API at `/v2/`. |
| `DOCKER_LOCAL_NAMESPACE` | `local` | First path segment for images pushed here. Never routed upstream. |
| `DOCKER_MIRROR_HOSTNAME` | unset | Second hostname on which every name is a Docker Hub name, for dockerd's `registry-mirrors`. |
| `DOCKER_INTERNAL_URL` | unset (`http://minireg:8000` in compose) | Extra origin accepted for token challenges, so the scanner sidecar stays on the internal network. |
| `DOCKER_TAG_TTL_SECONDS` | `600` | How long a cached tag is trusted before a HEAD revalidates it. HEADs don't count against Docker Hub's pull limit. |
| `DOCKER_NEGATIVE_CACHE_TTL_SECONDS` | `60` | How long an upstream "manifest unknown" is remembered. |
| `DOCKER_MAX_BLOB_BYTES` | `17179869184` | Largest layer fetched or pushed. |
| `DOCKER_STORAGE_BUDGET_BYTES` | `214748364800` | Starting disk budget for cached images; adjustable on the Image policy page. `0` is unlimited. |
| `DOCKER_MAX_INDEX_ENTRIES` | `256` | Most platform entries an image index may list; a larger index is refused as `MANIFEST_INVALID`. |
| `DOCKER_BLOB_DOWNLOAD_TIMEOUT_SECONDS` | `3600` | Wall-clock deadline for one upstream layer download. |
| `DOCKER_MAX_REDIRECTS` | `3` | Redirect hops followed on a layer fetch (registries hand layers off to a CDN). Each hop is checked against the upstream's allowed hosts. |
| `DOCKER_RATELIMIT_WARN_REMAINING` | `20` | When an upstream reports this many pulls or fewer left in its rate-limit window (Docker Hub's `ratelimit-remaining`), a warning is logged. |
| `DOCKER_TRIVY_DB_REPOSITORY` | empty | Where the scanner worker fetches the Trivy vulnerability database. Empty means through this registry's own `ghcr` upstream when one is configured, so the 1.4 GB database is not pulled from ghcr.io once per worker. |
| `KEV_FEED_URL` | CISA's `known_exploited_vulnerabilities.json` | The CISA Known Exploited Vulnerabilities catalogue, refreshed daily, behind the image policy's **Block known-exploited** rule. Point at a mirror for an offline install. |

### Limits

| Variable | Default | Notes |
|---|---|---|
| `MAX_PUBLISH_BYTES` | `167772160` | Request body limit for `/npm/` and `/pypi/`, checked against `Content-Length` and enforced as the app reads the body. |
| `MAX_METADATA_BYTES` | `100663296` | Largest upstream packument, simple page, index file or other metadata response, counted after decompression and enforced while it downloads: a response that passes it is abandoned there and the upstream treated as failed. `0` = no limit. |
| `MAX_ARTIFACT_BYTES` | `2147483648` | Largest artifact streamed from an upstream. |
| `STORAGE_QUOTA_BYTES` | `0` | When a download would take the blob store over this, the least recently accessed cached upstream artifacts are evicted down to 90% of it. The same runs in the hourly housekeeping. Never evicted: files published here and anything read in the last 10 minutes. An evicted artifact is fetched again on its next request. A download fails only when nothing evictable is left. Publishes are exempt. `0` disables. |
| `DB_POOL_TIMEOUT_SECONDS` | `10` | Wait for a pooled connection before failing. |
| `DB_STATEMENT_TIMEOUT_SECONDS` | `30` | Server-side cap per query. |
| `DB_IDLE_TRANSACTION_TIMEOUT_SECONDS` | `60` | Postgres `idle_in_transaction_session_timeout`: a transaction left open and idle this long is terminated, so an abandoned one cannot hold row locks forever. |

### Rate limits

Per minute. Requires Valkey; without it, limiting is disabled.

| Variable | Default |
|---|---|
| `RATE_LIMIT_ENABLED` | `true` |
| `RATE_LIMIT_ANONYMOUS_PER_MINUTE` | `600` |
| `RATE_LIMIT_AUTHENTICATED_PER_MINUTE` | `3000` |
| `RATE_LIMIT_PUBLISH_PER_MINUTE` | `60` |
| `RATE_LIMIT_LOGIN_PER_MINUTE` | `10` |

Counts reset on a fixed one-minute boundary; a rejected request gets a `429`
whose `Retry-After` says how many seconds are left in the window, and
`X-RateLimit-Limit` / `X-RateLimit-Remaining` say which budget it hit.

Anonymous requests are counted per client IP, authenticated ones per user. A
CI fleet behind one NAT address therefore shares the anonymous limit. Either
raise it in `.env`, or give CI a token so it draws on the authenticated limit.

The client address is read from the **right** of `X-Forwarded-For`, counting
back `TRUSTED_PROXY_HOPS` (default 1). Anything further left was written by
the caller. Your reverse proxy must append rather than overwrite for this to
be correct, which is what the nginx snippet in
[installation](installation.md) does.

`RATE_LIMIT_LOGIN_PER_MINUTE` counts **failed** password attempts (the login
form, HTTP Basic with a password, and the current-password check when
changing it); a correct password is not counted, so a client that sends its
password on every request never throttles itself. Failures are capped per
client address, per account from one address, and per account from all
addresses together at ten times the limit. Someone guessing at your username
therefore throttles only their own address until the guessing is spread over
many addresses, at which point the account itself is throttled for the rest
of the minute. Failed container-registry logins (`docker login`, `/v2`) are
counted per address against the same limit and answered `429` beyond it;
they are audited once per address and token per minute, so a loop of bad
logins cannot grow the audit log without bound.

Login and CLI device-flow limits fall back to an in-process counter when the
cache is unreachable, rather than failing open — a cache outage should not
open the door to password guessing.
A typical `npm ci` fetches one tarball per locked package, so size the limit
to the largest lockfile times the number of jobs that can start together.

### Retention

| Variable | Default | Notes |
|---|---|---|
| `DOWNLOAD_LOG_RETENTION_DAYS` | `365` | `0` disables pruning. |
| `AUDIT_LOG_RETENTION_DAYS` | `730` | Check this against your compliance requirements before lowering it. |

---

## Upstreams

**Upstreams → Add upstream.** This page is for npm, PyPI and cargo. Container
registries are configured on their own **Container registries** page; see
[Container images](containers.md#admin-pages) for why.

| Field | Meaning |
|---|---|
| **Name** | Label only; appears in logs and on package pages. |
| **Ecosystem** | npm, PyPI or cargo. Cannot be changed after creation. |
| **Type** | Plain registry, or GitLab package registry. Cargo has one type — GitLab hosts no cargo registry. |
| **URL** | Registry root. For GitLab, the instance root — `/api/v4` is appended automatically. For cargo, the sparse index root (e.g. `https://index.crates.io`) *without* the `sparse+` prefix — that is a scheme marker for the client, not part of the URL we fetch. |
| **Tier** | Lower is tried first. See [Tiering](#tiering). |
| **Priority** | Order *within* a tier. |
| **Timeout** | Per-request, overrides the global default. |
| **Authentication** | See below. |
| **Package page URL** | Optional. Where a human should click to read about a package. Placeholders `{name}`, `{normalized_name}`. Derived automatically for npmjs.com and pypi.org. |
| **Mirror local publishes** | Forward anything published here to this upstream too. |
| **Include in search** | Import this upstream's package list into the search index. |

### Tiering

```
request → tier 1 upstreams (raced) → tier 2 (raced) → … → 404
```

A tier is fully exhausted before the next is tried. A 404 from one upstream is
authoritative *for that upstream only*; the search continues.

The usual arrangement:

| Tier | Upstream | Why |
|---|---|---|
| 1 | Internal GitLab registry | Private packages resolve first and never leak a lookup to the public internet |
| 2 | Public npmjs / PyPI | Everything else |

An upstream that fails 5 times consecutively is quarantined and skipped, with a
probe every 2 minutes so recovery is automatic. The **Health** column shows the
current state and the last error.

Cached versions follow the current answer. When a tier answers for a name
with at least one version, versions cached earlier from a lower tier that are
not in that answer are removed, and the removal is logged. Once an internal
upstream is back from an outage, say, what a public tier answered in the
meantime does not linger, which closes a dependency-confusion window. A tier
that answers with no versions at all displaces nothing. Versions from an
upstream that is merely unreachable are kept and served, as before.

### Changing, disabling and deleting upstreams

> **To stop serving what an upstream supplied, delete it; disabling is a
> pause.** Disabling stops fetches from the upstream and marks the ecosystem
> stale, but versions and artifacts already cached from it keep being served.
> Deleting it removes at once every cached version and artifact that only that
> upstream supplied. They stop being served immediately, including to clients
> installing straight from a lockfile, and their files are deleted from disk
> at the next garbage collection.

On a delete, versions another upstream also supplied keep that upstream's
files, and locally published packages are never touched. The audit entry
records how many versions were removed (`retired_versions`).

Delete a compromised upstream. Disable one you want to stop asking for a
while, for maintenance or a rate limit; there is no need to for an outage,
since an unhealthy upstream is skipped automatically after five failures and
its cached versions keep being served either way.

Creating an upstream, or changing anything that affects routing (URL, tier,
priority, enabled, reserved names, authentication, GitLab project or group,
TLS verification), marks every cached package in that ecosystem stale and
clears its rendered documents and remembered "not found" answers. Each
package re-resolves against the new configuration on its next request, so
expect a burst of upstream traffic afterwards. Renaming, the timeout,
**Include in search**, **Mirror local publishes** and the package page URL
do not have this effect.

### Authentication

| Type | Credential format | Use for |
|---|---|---|
| None | — | Public registries |
| Bearer | `<token>` | Most private npm registries |
| Basic | `user:password` | Artifactory, Nexus |
| Custom header | `<token>` | GitLab `PRIVATE-TOKEN` (default header name) |
| GitLab job token | `<token>` | CI job tokens (`JOB-TOKEN`) |

Credentials are encrypted at rest and never returned by the API — the UI shows
only whether one is set. Leave the field blank when editing to keep the
existing value.

### Cargo

The URL is the sparse index root. The download URL is not configured: it comes
from the index's own `config.json`, which is fetched once and cached.

Cargo upstreams cannot be publish targets or search-index sources. The sparse
index has no endpoint that enumerates every crate — crates.io publishes a
database dump for that, which is not something to pull through a request path —
so **Include in search** does nothing for them. Crates still appear in search
once they have been resolved through the registry.

### GitLab

Set the **project ID** (numeric or URL-encoded path) for a project-scoped
registry, or the **group ID** for a group-scoped one. Publishing requires a
project ID.

Give the token the `api` scope, or use a deploy token with
`read_package_registry` / `write_package_registry`.

If you set the project as a *path* (`mygroup%2Fmyproject`) rather than a numeric
id, the package page link can be derived automatically. With a numeric id it
cannot — GitLab's API does not expose the path — so set **Package page URL**
manually if you want the link.

---

## Users and authentication

### Local accounts

**Users → Add user.** Passwords are hashed with Argon2id, minimum 12 characters.

| Permission | Grants |
|---|---|
| *(none)* | Read the registry and use the web UI |
| Publish | Publish package versions |
| Administrator | Everything, including implicit publish |

An account with no password is SSO-only.

Resetting someone's password here, or taking away their admin or publish
permission or disabling them, signs that account out of every browser
session. API tokens are separate: they keep working until revoked, except
that a disabled account's tokens are refused for as long as it is disabled.

### OIDC

Any compliant provider — tested with [Kanidm](https://kanidm.com/) and
[Authentik](https://goauthentik.io/). Past the issuer and the client
credentials nothing is provider-specific: the endpoints, the signing keys and
the client-authentication method are read from the discovery document.

```env
OIDC_ENABLED=true
OIDC_ISSUER=https://idm.example.com/oauth2/openid/minireg
OIDC_CLIENT_ID=...
OIDC_CLIENT_SECRET=...
OIDC_DISPLAY_NAME=Kanidm       # sign-in button: "Sign in with Kanidm"
OIDC_SCOPES=openid profile email groups
OIDC_ADMIN_GROUP=minireg-admins
OIDC_USER_GROUP=               # blank = anyone the IdP authenticates
OIDC_AUTO_CREATE_USERS=true
OIDC_GROUPS_CLAIM=groups
OIDC_USERNAME_CLAIM=preferred_username
```

The issuer is per-application at both providers, spelled differently — Kanidm's
has no trailing slash, Authentik's does. Copy it from the provider rather than
composing it by hand.

#### Getting group membership through

This is the step people miss, and it fails silently: without groups,
`OIDC_ADMIN_GROUP` matches nothing and nobody is promoted. What is needed
differs by provider:

| | |
|---|---|
| **Kanidm** | The `groups` scope must be requested — it is in the default `OIDC_SCOPES` — and the group must be in the client's scope map. |
| **Authentik** | A **groups scope mapping** on the provider, included in the application's scopes. The scope named `groups` plays no part; drop it from `OIDC_SCOPES` if your provider rejects scopes it does not recognise. |

minireg reads groups from both the ID token and the userinfo endpoint, since
Authentik's placement varies by configuration.

**Group names.** `OIDC_ADMIN_GROUP` and `OIDC_USER_GROUP` are matched against
each entry of the claim exactly — never as a substring, so `admins` does not
match `not-admins`. Kanidm names groups by SPN, so both forms work:

| Configured value | Matches |
|---|---|
| `minireg-admins` | `minireg-admins`, `minireg-admins@idm.example.com` |
| `minireg-admins@idm.example.com` | that SPN only — not the same name in another realm |

<details>
<summary>Kanidm client</summary>

```sh
kanidm system oauth2 create minireg "minireg" https://registry.example.com
kanidm system oauth2 add-redirect-url minireg \
    https://registry.example.com/api/auth/oidc/callback
kanidm system oauth2 update-scope-map minireg minireg-admins \
    openid profile email groups
# Hand out "alice" rather than "alice@idm.example.com" as the username.
kanidm system oauth2 prefer-short-username minireg
kanidm system oauth2 show-basic-secret minireg
```

Decide `prefer-short-username` **before** anyone signs in: accounts are keyed
on the subject, so changing it later makes a second account rather than
renaming the first.

</details>

<details>
<summary>Authentik provider</summary>

Create an **OAuth2/OpenID Provider**:

- **Redirect URI**: `https://registry.example.com/api/auth/oidc/callback`
- **Signing key**: any configured certificate
- **Scopes**: `openid`, `profile`, `email`, **plus a groups scope mapping**

The issuer ends in a slash. Copy it from the provider's *OpenID Configuration
Issuer* field.

</details>

Group membership is re-applied on **every** sign-in, so removing someone from
the admin group demotes them the next time they log in — you do not have to
touch the local account. Admins may publish, so promotion switches publishing
on for an account that did not have it; demotion switches it off again,
unless an admin has since set **Can publish** on the account by hand.
Accounts promoted by a release before this rule existed cannot be told
apart and keep publishing after demotion; untick it under **Users** if that
is not wanted.

An OIDC login whose email matches an existing local account links to it rather
than creating a duplicate — only when the provider says the email is
verified. From then on the account signs in through the provider only: its
local password is removed and the sessions it had are ended, so the
provider's group checks and disabling cannot be sidestepped with the old
password. Its API tokens keep working. Accounts linked by an earlier release
lose their password the same way on the first start after upgrading.

When a new SSO account's `preferred_username` is already taken, it gets a
numeric suffix (`alice-2`) rather than failing, and the existing account is
left alone. SSO errors shown in the browser are generic. The provider's
actual response is in the server log and in the `auth.login.failed` audit
entry.

### API tokens

**API tokens → New token.** Shown once at creation; only a SHA-256 of the
secret is stored.

| Scope | Grants |
|---|---|
| `read` | Install and search |
| `publish` | Publish versions |
| `admin` | Full administrative API |

A token can never exceed its owner's permissions — a non-admin requesting an
`admin` token is refused, and the CLI login flow silently drops scopes the
approver does not hold.

Listing, creating and revoking tokens needs a browser session or an
admin-scoped token. A leaked `read` or `publish` token can therefore neither
mint a wider one nor enumerate or revoke its owner's other tokens.

Tokens created by `minireg login` are named after the requesting machine, so
revoking a lost laptop is a matter of finding its hostname in the list.
