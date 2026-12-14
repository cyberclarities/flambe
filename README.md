# Flambe

Flambe reads the SBOMs for our applications and tells us which ones carry a vulnerable library, what version fixes it, and where it sits in the queue. An SBOM is an inventory, not an answer; Flambe is the part that turns the inventory into a list we can act on.

This is **Phase 1** of the design: SPDX ingest by API, CLI and web upload, per-app SBOM versioning, OSV and CISA KEV matching, automatic priority from KEV, EPSS and CVSS on every upload, the Queue, App and Package search screens, and local accounts with required MFA. Phases 2 through 4 (NVD scores for advisories with no CVSS vector, SolarWinds Service Desk email, the Skerry risks API, outdated-version checks, Entra ID SSO) are listed at the end with what's already in place for them.

**Guides:** [User Guide](docs/USER_GUIDE.md) for everyone who signs in · [Administrator Guide](docs/ADMIN_GUIDE.md) for whoever runs it · [UPDATING.md](docs/UPDATING.md) · [SBOM.md](docs/SBOM.md)

## How it fits together

```
 GitHub Actions ─┐                      ┌──────────── Docker host ────────────┐
 analysts (web) ─┼─► Stile (nginx, TLS) ─┼─► web  (FastAPI, UI + /api/v1)       │
 flambe CLI ─────┘                      │      │                              │
                                        │      ▼                              │
                                        │    Postgres ◄─ worker ─► OSV,KEV,EPSS│
                                        └─────────────────────────────────────┘
```

* **web** serves the UI and the REST API. Every SBOM, from every source, goes through one endpoint and one pipeline: receive, deduplicate, validate, store, normalize, match, diff.
* **worker** pulls OSV every hour, the KEV catalog every six hours and the EPSS scores once a day, re-ranks open findings after each KEV or EPSS load, re-matches only the apps that hold a changed package, and runs a full re-match nightly as a safety net. Its job queue is a Postgres table (`FOR UPDATE SKIP LOCKED`), so there is no Redis.
* **Postgres** sits on an internal Docker network with no route in or out except to web and worker. Migrations run as an owner role; web and worker each connect with their own role that can read and write rows but can't change the schema.

## Running it

You need Docker with Compose v2 on the host. Flambe is laid out like Cairn, Skerry and Fettle: one `docker-compose.yml` with its own Caddy, and a `docker-compose.nginx.yml` overlay that parks Caddy and joins Flambe to Stile instead. Stile is the default.

```sh
cp .env.example .env
# fill in the three database passwords, SERVER_NAME and FLAMBE_BASE_URL
openssl rand -hex 24   # each of FLAMBE_OWNER_DB_PASSWORD, FLAMBE_WEB_DB_PASSWORD, FLAMBE_WORKER_DB_PASSWORD
```

### Behind Stile (the default)

The `COMPOSE_FILE` line in `.env` loads `docker-compose.nginx.yml`, which joins the web container to Stile's network as `flambe-web`. Stile owns that network, so it has to be up first, or Flambe fails with *network stile_net … not found*. Add Flambe to Stile once:

```sh
cd ../stile
./add-service.sh flambe 4443 8000
# in stile/.env: FLAMBE_SERVER_NAME to match SERVER_NAME in flambe/.env,
#                FLAMBE_MAX_BODY=50m (at or above FLAMBE_MAX_SBOM_MB)
docker compose up -d --build
cd ../flambe
docker compose up -d --build
```

Flambe is then served on `https://<SERVER_NAME>:4443`, with Stile's certificate. Two settings matter more than the rest:

* `FLAMBE_MAX_BODY` in Stile has to be at or above `FLAMBE_MAX_SBOM_MB` (50 MB by default). Stile's default is 10m, and a lower limit makes large vendor SBOMs fail at the proxy with an error that points nobody in the right direction.
* The web container publishes no port; only Stile and Caddy can reach it. That is why uvicorn trusts `X-Forwarded-For` and `X-Forwarded-Proto` from any peer (`FLAMBE_FORWARDED_ALLOW_IPS=*`, the same trust the sibling apps give Stile). Stile overwrites `X-Forwarded-For` with the real client address, so the audit log and the sign-in lockout see the right IP. If you ever publish web's port, set that variable to Stile's address.

### On Flambe's own Caddy instead

Comment out `COMPOSE_FILE` in `.env` and run `docker compose up -d --build`. Caddy serves Flambe on the same `https://<SERVER_NAME>:4443` with a certificate from Caddy's internal CA, and Stile is not needed. The `Caddyfile` sets the same body limit from `FLAMBE_MAX_SBOM_MB`. Port 4443 can only have one owner, so stop the other proxy, or move Stile's `FLAMBE_HTTPS_PORT`, before switching.

### First account and first apps

```sh
docker compose exec web flambe-admin create-user ted --role admin --email ted@example.org
```

`create-user` prints a temporary password once. At first sign-in Flambe makes the user enrol an authenticator app (Microsoft Authenticator or any TOTP app) before anything else opens.

Then add apps. An admin can do it on the **Apps** screen with **Add an app**, and attach the first SBOM in the same step. From the command line, add the app and a token for its pipeline:

```sh
docker compose exec web flambe-admin create-app payroll --name "Payroll API" \
    --source github --owner-team Finance --owner-email finance-dev@example.org --internet-facing
docker compose exec web flambe-admin create-token --kind app_ingest --app payroll --name "payroll CI"
```

The worker loads advisories for an ecosystem the first time an SBOM brings one in, so the first SBOM for a new ecosystem shows its findings a few minutes after upload rather than right away. To skip the wait:

```sh
docker compose exec worker flambe-admin sync all
```

Keep `FLAMBE_COOKIE_SECURE=true` anywhere but a laptop. Session cookies are `Secure`, `HttpOnly` and `SameSite=Lax`.

### Updating

`./scripts/update.sh` backs up the database, pulls, rebuilds on a fresh base image and checks that Flambe came back. [UPDATING.md](docs/UPDATING.md) covers it, and the one-time move from 0.1.x, where the database service was called `db` and Stile's config lived in this repo.

### Outbound traffic

Only the worker needs the internet, and only these hosts:

| Host | Why |
|---|---|
| `osv-vulnerabilities.storage.googleapis.com` | OSV bulk data and change lists |
| `www.cisa.gov` | KEV catalog |
| `epss.empiricalsecurity.com`, plus the host it redirects to | EPSS daily scores ([FIRST's bulk file](https://www.first.org/epss/data)) |

The EPSS file is served through a redirect. Before you write the firewall rule, run `curl -sIL https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` from the Docker host and allow every host in the `location:` chain. CVSS scores need no outbound call: Flambe computes them from the vectors in OSV records.

Phase 2 adds `services.nvd.nist.gov` and the SMTP relay; Phase 3 adds `api.deps.dev`. Enforce this at the host firewall. For an air-gapped install, point `FLAMBE_OSV_BASE_URL`, `FLAMBE_KEV_URL` and `FLAMBE_EPSS_URL` at a local mirror; `file://` URLs work.

## Getting SBOMs in

**GitHub-built apps.** Copy `deploy/github-action-sbom.yml` into the app's repo as `.github/workflows/flambe-sbom.yml`, set `FLAMBE_URL` as a repository variable and the app's ingest token as the `FLAMBE_TOKEN` secret. It exports GitHub's dependency graph as SPDX on every merge to `main` and once a week, so quiet repos don't go stale. The runner has to reach Stile; on-prem, that usually means a self-hosted runner.

**Vendor SBOMs.** An analyst uploads the file on the app's page (an admin can add a new app and its first SBOM together on the Apps screen), or uses the CLI:

```sh
pip install ./  # or the wheel from a release
export FLAMBE_URL=https://flambe.example.org FLAMBE_TOKEN=flb_...
flambe ingest --app vendor-x vendor-x-4.2.spdx.json
```

**Anything else.** Same CLI or API, run by whoever owns the scan.

Uploading the same file twice is not an error. Flambe records that the app was confirmed unchanged, which keeps its SBOM from going stale, and stores nothing new.

### What Flambe accepts

SPDX 2.2 or 2.3 JSON, or SPDX 3.0 JSON-LD (the `@graph` form), up to 50 MB. CycloneDX is rejected with a plain message for now. From an SPDX 3.0 document Flambe reads the `software_Package` elements, their `software_packageUrl` or `packageUrl` identifier, the document's `rootElement`, and `dependsOn`/`contains` relationships; files and license elements are kept in the stored original but not matched. Each package's purl is read from its external references; when a package has none, Flambe tries to build one (GitHub's `SPDXRef-npm-…` style ids are enough), and if it can't, it keeps the package as inventory only and marks it unresolved. Unresolved packages are counted on every SBOM version so the gap is visible, not hidden.

The described root package (the app or image itself) is not treated as a dependency.

## Using it

| Screen | Answers |
|---|---|
| **Dashboard** (home) | What we track, what needs attention (KEV past due, expired or KEV-listed accepted risks, stale apps, failing feeds), how long open findings have waited by priority, the 12-week open trend, and feed health. Every number links to the list behind it. |
| **Queue** | Every open finding across all apps, sorted by priority, KEV due date, then age. Filter by app, owner, priority, status, KEV, text, or age. Export CSV. |
| **Apps** | Every app with open, KEV and worst-priority counts, and how old its SBOM is. Admins add apps here, with an optional first SBOM. |
| **App** | One app's open and accepted findings, every SBOM version it has sent with the change from the one before, upload, and the original file for download. |
| **Finding** | Why it ranks where it does, the fix version, KEV status, history, and analyst actions. |
| **Search** | Package name, purl, CVE or GHSA id: which apps carry it right now. This is the "new CVE just dropped" screen. |
| **Admin** (admins only) | A collapsible group in the left menu: Users, API tokens, Feeds & jobs (with Run now), Priority settings (audited), and the Audit log. Accounts and tokens are still created on the command line. |

Analysts can accept a risk (reason and expiry date required), mark a false positive (reason required), reopen, or add a note. Every action goes in the finding's history and the audit log. Findings are never deleted; Flambe closes them itself, with a reason, when a new SBOM shows the fix (`fixed_in_new_sbom`), the package disappears (`package_removed`), or the advisory is withdrawn (`advisory_withdrawn`). OSV often publishes one flaw under two ids, such as a GHSA and a PYSEC record that alias each other; Flambe folds those into one finding, preferring the GHSA id, so the queue counts flaws, not records. If a fix is rolled back in a later SBOM, the same finding reopens.

Browser tabs follow the pattern in the icon set's README: `(3 KEV) Flambe · Queue`, `(2 KEV) Flambe · payroll`, `Flambe · CVE-2021-44228`. The count leads, and it never reads `(0 KEV)`.

### Priority

Every finding is scored when the SBOM is ingested, and re-scored whenever KEV, EPSS or an advisory changes. The rule is in `src/flambe/ranking.py`, with thresholds in the `setting` table:

* **P1**: on CISA KEV, or an EPSS percentile of 95% or more on an internet-facing app.
* **P2**: CVSS 7.0 or more with a fixed version available, or an EPSS percentile of 90% or more.
* **P3**: any other known vulnerability.
* **P4**: the outdated-version check, arriving in Phase 3.

The finding page says which rule applied, in one line. CVSS is the base score computed from the advisory's CVSS vector (v3 when the advisory has one, otherwise v4), using the [`cvss`](https://pypi.org/project/cvss/) library. Advisories with no vector have no CVSS score until NVD arrives in Phase 2. EPSS is the highest percentile across the advisory's CVE ids, from the latest daily file. When FIRST changes the EPSS model, percentiles shift; the worker logs the change and records it in `feed_state`, so a wave of re-ranks has an explanation. Nothing in Phase 1 sends email.

After upgrading from a release that didn't compute scores, run `flambe-admin rescore` once to fill in CVSS for stored advisories, then `flambe-admin sync epss`.

### API and CLI

The API lives under `/api/v1`, with an OpenAPI description at `/api/v1/openapi.json` and interactive docs at `/api/docs`. Every endpoint except `/api/v1/health` needs a session or a bearer token.

```sh
flambe findings --app payroll --min-priority P2
flambe findings --kev --csv > kev.csv
flambe who-has pkg:maven/org.apache.logging.log4j/log4j-core
flambe who-has CVE-2021-44228
flambe ingest --app payroll sbom.spdx.json --fail-on P1   # exit 2 if payroll has open P1s
```

`--fail-on` reads the open counts by priority from the upload's own response, so the per-app ingest token is enough, and an unchanged SBOM is still checked. It fails closed: when Flambe can't give complete counts, for example while a new ecosystem's advisories are still loading, it exits 3.

## Access

| Role | Can |
|---|---|
| viewer | Read findings, apps and SBOMs; search; export CSV |
| developer | Viewer, plus upload SBOMs for apps they're attached to (`flambe-admin add-developer`) |
| analyst | Everything above for every app, plus change finding status and add notes |
| admin | Everything, plus apps, users and tokens |

Passwords are hashed with Argon2id and must be at least 14 characters. Five wrong passwords or codes lock the account for 15 minutes. TOTP codes can't be replayed. Sessions live server-side; the cookie holds a random token and the database holds only its hash. Every write, every sign-in and every call by a service token lands in `audit_log`.

API tokens come in three kinds, all stored as hashes, shown once, and expiring:

| Kind | For | Can |
|---|---|---|
| `personal` | People using the CLI | Act with the owner's role |
| `app_ingest` | One app's CI pipeline | Upload SBOMs for that one app; nothing else |
| `service` | Systems such as Skerry | Only the scopes given (Phase 2: `risks:read`) |

Admin commands, run with `docker compose exec web flambe-admin …`:

```
create-user, set-role, reset-password, reset-mfa, unlock, disable-user
create-app, add-developer
create-token, list-tokens, revoke-token
sync {kev|epss|osv|all} [--ecosystem PyPI], rematch [--app slug], rescore, migrate
```

Sign-in sits behind one interface (`src/flambe/auth/providers.py`). Turning on Entra ID in Phase 4 adds a provider and changes `FLAMBE_AUTH_MODE`; roles, findings and history don't move. `create-user --break-glass` marks the one local admin that stays enabled after SSO.

## Development

```sh
python3 -m venv .venv && .venv/bin/pip install -e '.[test]'
export FLAMBE_TEST_DATABASE_URL=postgresql+psycopg://user:pass@localhost:5432/flambe_test
.venv/bin/pytest
```

The tests need a real, empty Postgres database, because JSONB, arrays, partial unique indexes and `SKIP LOCKED` all matter. They never touch the network: feeds are served from fixtures. Or run everything in containers:

```sh
docker compose -f docker-compose.test.yml run --rm --build tests
```

Schema changes go through Alembic: change `models.py`, then
`alembic -c src/flambe/alembic.ini revision --autogenerate -m "what changed"`.

### Layout

```
src/flambe/
  spdx.py, purl.py        parse and normalise SBOMs
  versions.py             per-ecosystem version ordering, OSV range evaluation
  ingest.py               the one ingest pipeline
  matching.py, ranking.py findings: open, close, reopen, rank
  feeds/osv.py, kev.py    public data, pulled into local tables
  worker.py, jobs.py      schedule and Postgres job queue
  auth/                   passwords, TOTP, sessions, tokens, sign-in providers
  web/                    FastAPI app, API, UI, templates, icons
  cli.py, admin.py        flambe and flambe-admin
```

## What's next

| Phase | Adds | Already in place |
|---|---|---|
| 2 | NVD CVSS for advisories with no vector; P1/P2 email to `servicedesk@msnpath.com`; weekly digest; Skerry risks API (`GET /api/v1/risks?since=`) and service account | `epss_score` and `notification` tables; `finding.last_changed` indexed for the delta API; service tokens scoped to `risks:read`; EPSS and CVSS ranking already live (P1 to P3) |
| 3 | deps.dev latest versions and P4 findings; Staleness screen; SBOM diff view; the GitHub Action rolled out to app repos | `package_latest` table; per-app expected refresh and stale flag; diff stored on every SBOM version; Action template in `deploy/` |
| 4 | Entra ID sign-in; Skerry token swapped for client credentials; SIEM pull of the audit log | provider interface; `auth_source`, `external_id`, `is_break_glass` on users; `audit_log` |

Two Phase 1 choices worth knowing about:

* When an SBOM brings in an ecosystem Flambe hasn't loaded, the worker downloads that ecosystem's full OSV archive instead of calling the OSV `querybatch` API per package. It's one download instead of thousands of calls, and every later sync for that ecosystem is incremental.
* The web UI is plain server-rendered HTML with no JavaScript. The design called for HTMX; it can be added for live filtering without changing any routes.
