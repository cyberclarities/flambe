# Flambe Administrator Guide

**Version:** 0.2.0  
**Audience:** Whoever runs the Flambe server, and Flambe users with the Admin role

The [User Guide](USER_GUIDE.md) covers the screens, priority and triage. This guide covers installing, running and keeping Flambe honest. Updating and backups have their own document, [UPDATING.md](UPDATING.md).

---

## Table of Contents

1. [Architecture](#1-architecture)
2. [Installation](#2-installation)
3. [First Start and the First Admin](#3-first-start-and-the-first-admin) (including a lost admin password)
4. [Users and Roles](#4-users-and-roles)
5. [Apps](#5-apps)
6. [API Tokens](#6-api-tokens)
7. [Feeds and the Worker](#7-feeds-and-the-worker)
8. [Tuning Priority](#8-tuning-priority)
9. [The Database and Its Roles](#9-the-database-and-its-roles)
10. [Updates and Backups](#10-updates-and-backups)
11. [The Audit Log](#11-the-audit-log)
12. [Checking Health and Troubleshooting](#12-checking-health-and-troubleshooting)
13. [Known Limitations in 0.2.0](#13-known-limitations-in-020)
14. [Settings Reference](#14-settings-reference)

---

## 1. Architecture

```
 GitHub Actions ─┐                          ┌──────────────── Docker host ────────────────┐
 analysts (web) ─┼─► Stile (nginx, :4443) ──┼─► web  (FastAPI: UI + /api/v1, port 8000)   │
 flambe CLI ─────┘   or Flambe's own Caddy  │      │                                       │
                                            │      ▼                                       │
                                            │   postgres ◄── worker ──► OSV, KEV, EPSS      │
                                            └──────────────────────────────────────────────┘
```

| Service | Container | Does |
|---|---|---|
| `postgres` | `flambe_postgres` | PostgreSQL 16. Every SBOM ever received, findings, history, accounts, audit log |
| `migrate` | `flambe_migrate` | Applies schema migrations as the owner role, then exits. web and worker wait for it |
| `web` | `flambe_web` | The UI and the REST API. Every SBOM, from every source, goes through one pipeline |
| `worker` | `flambe_worker` | Pulls OSV hourly, KEV every six hours, EPSS daily; re-ranks; re-matches nightly |
| `caddy` | `flambe_caddy` | TLS in front of web, **only** when Flambe runs without Stile |

**Networks.** `postgres` sits on `flambe_backend`, an internal network with no route out. `web` publishes no port; only the proxy reaches it. `worker` is the only service that needs the internet, and it alone is on `flambe_egress`. But web is not walled off: the network it shares with the proxy (`flambe_net`, or Stile's `stile_net`) is an ordinary bridge with a route out. web has no reason to call out, and the host firewall is what makes sure it can't ([§7.4](#74-outbound-traffic)).

**Containers** run with a read-only root filesystem, no Linux capabilities, `no-new-privileges`, and as uid 10001.

---

## 2. Installation

### 2.1 Prerequisites

- A Linux host with Docker Engine and the Compose v2 plugin (`docker compose version`)
- Memory for Postgres (capped at 1 GB in the compose file) plus web and worker
- Outbound HTTPS from the host to the feed hosts in [§7.4](#74-outbound-traffic)
- Stile, the shared proxy, cloned beside Flambe (the default), or port 4443 free for Flambe's own Caddy

Flambe follows the same layout as Cairn, Skerry and Fettle. If you've installed one of those, this will feel familiar.

### 2.2 Get the code

```bash
git clone https://github.com/cyberclarities/flambe.git
cd flambe
cp .env.example .env
chmod 600 .env
```

### 2.3 Fill in `.env`

`.env.example` documents every setting inline. The ones you must set:

| Setting | What to put |
|---|---|
| `FLAMBE_OWNER_DB_PASSWORD` | `openssl rand -hex 24`. Owns the schema; only migrations use it |
| `FLAMBE_WEB_DB_PASSWORD` | `openssl rand -hex 24`. The web container's login |
| `FLAMBE_WORKER_DB_PASSWORD` | `openssl rand -hex 24`. The worker's login |
| `SERVER_NAME` | The name users type in the browser, such as `flambe.example.org` |
| `FLAMBE_BASE_URL` | The full address, `https://<SERVER_NAME>:4443` |

Three different database passwords is the point. Each container receives only its own; the compose file blanks the other two.

Leave `PORT=8000` unless Stile's `FLAMBE_UPSTREAM` says otherwise. Leave `FLAMBE_COOKIE_SECURE=true` anywhere but a laptop.

### 2.4 Choose the proxy: Stile (default)

The `COMPOSE_FILE` line in `.env` loads `docker-compose.nginx.yml`, which parks Flambe's Caddy and joins web to Stile's network under the name `flambe-web`. Stile owns that network, so it must be running first, or Flambe fails with *network stile_net … not found*.

Add Flambe to Stile once, from Stile's folder:

```bash
cd ../stile
./add-service.sh flambe 4443 8000
```

Then in Stile's `.env`:

| Setting | Value | Why |
|---|---|---|
| `FLAMBE_SERVER_NAME` | Same as `SERVER_NAME` in Flambe's `.env` | The certificate and the virtual host |
| `FLAMBE_MAX_BODY` | `50m` | Stile's default is `10m`. Large vendor SBOMs would fail at the proxy, with an error that points nobody in the right direction |

Restart Stile (`docker compose up -d --build`), then return to Flambe.

Stile replaces `X-Forwarded-For` with the real client address. Flambe trusts forwarded headers from any peer (`FLAMBE_FORWARDED_ALLOW_IPS=*`) because web's port is never published and only the proxy can reach it. If you ever publish that port, set this to Stile's address instead.

### 2.5 Or: Flambe's own Caddy

Comment out `COMPOSE_FILE` in `.env`. Caddy then serves Flambe on `https://<SERVER_NAME>:4443` with a certificate from Caddy's internal CA, and Stile is not needed. The `Caddyfile` takes its body limit from `FLAMBE_MAX_SBOM_MB`, so there is nothing to keep in step.

Port 4443 can have one owner. To switch an existing install between Stile and Caddy, stop the other one first.

### 2.6 Build and start

```bash
docker compose up -d --build
docker compose ps
```

`migrate` shows **Exited (0)**; that is correct. The other services show **healthy** within a minute.

---

## 3. First Start and the First Admin

Flambe has no default account and no default password. Every admin password is set from the command line, in the Flambe folder, with the stack running (`docker compose up -d`).

### 3.1 Create the first admin

```bash
docker compose exec web flambe-admin create-user ted --role admin --email ted@example.org
```

It asks for a password. Type one of at least 14 characters, or leave it blank and Flambe generates one and prints it once. From a script, pipe it in with `--password-stdin` instead.

Sign in at `FLAMBE_BASE_URL`. Flambe requires an authenticator app before anything else opens; scan the QR code, enter the code, and you're in. If Flambe generated the password, change it on **Your account**.

### 3.2 Lost the admin password

This includes a temporary password from a deleted note or file, such as `FIRST-SIGN-IN.txt`.

```bash
docker compose exec web flambe-admin reset-password ted
```

It prints a new temporary password, once, and clears any lockout. The old password stops working. Sign in and change it on **Your account**.

Resetting a password does not end sessions already signed in as that user ([§13](#13-known-limitations-in-020), M7). If the reset is because the password may be known to someone else, end them too:

```bash
docker compose exec postgres psql -U flambe_owner -d flambe \
  -c "DELETE FROM web_session WHERE user_id = (SELECT id FROM user_account WHERE username = 'ted')"
```

### 3.3 Lost the authenticator too

```bash
docker compose exec web flambe-admin reset-mfa ted
```

The next sign-in asks for a new authenticator, as on first sign-in.

### 3.4 Not sure of the username

```bash
docker compose exec postgres psql -U flambe_owner -d flambe \
  -c "SELECT username, role, is_active FROM user_account ORDER BY username"
```

An account with `is_active` false was disabled; a password reset alone won't let it in.

These commands need shell access to the Docker host, and that is the point: whoever can run them can become any user. Keep that access to the people who already hold the database passwords, and look for `password.reset` and `mfa.reset` in the audit log ([§11](#11-the-audit-log)).

Then load the feeds now, rather than waiting for the worker's first pass:

```bash
docker compose exec worker flambe-admin sync all
```

---

## 4. Users and Roles

### 4.1 Roles

| Role | Can |
|---|---|
| **viewer** | Read findings, apps and SBOMs; search; export CSV |
| **developer** | Viewer, plus upload SBOMs for the apps they're attached to |
| **analyst** | Viewer for every app, plus upload, change finding status and add notes |
| **admin** | Everything, plus apps. Users and tokens are managed from the command line |

Give the smallest role that does the job. Most app owners need **viewer**, or **developer** if they upload by hand.

### 4.2 Commands

All user management is `flambe-admin`, run in the web container: `docker compose exec web flambe-admin <command>`.

| Command | Does |
|---|---|
| `create-user NAME --role ROLE [--email E] [--display-name D]` | Creates the account and prints a temporary password once. `--password-stdin` takes one from a pipe instead |
| `set-role NAME ROLE` | Changes the role |
| `reset-password NAME` | New temporary password, printed once; also clears a lockout |
| `reset-mfa NAME` | Clears the authenticator; they enrol a new one at next sign-in |
| `unlock NAME` | Clears a lockout without touching the password |
| `disable-user NAME` | Turns the account off. Their sessions and tokens stop working |
| `add-developer SLUG NAME` | Lets a developer upload for that app |

There is no delete. Accounts are disabled, so their history in the audit log still points at a real name.

**Before a reset, confirm who is asking,** by a channel other than the one the request came on. A password or MFA reset is the front door for anyone impersonating a user.

### 4.3 Sign-in rules

- Passwords: Argon2id, 14 characters minimum.
- MFA: TOTP, required for everyone. A code can't be used twice.
- Lockout: five failures lock the account for 15 minutes.
- Sessions: 8 hours maximum, 60 minutes idle. Stored server-side; the cookie holds a random token and the database only its hash.

`create-user --break-glass` marks the one local admin that stays enabled when Entra ID sign-in arrives in a later phase. Mark one, keep its password in the vault, and test it twice a year.

### 4.4 The Admin menu

Admins see a collapsible **Admin** group in the left-hand menu. Each browser remembers whether it was left open or closed.

| Page | Shows | Can change |
|---|---|---|
| **Users** | Every account: role, MFA, active, locked, last sign-in, which apps a developer can upload for | Nothing. Shows the `flambe-admin` command for each common change |
| **API tokens** | Every token: prefix, kind, owner or app, scopes, expiry, last use. Flags tokens expiring within 30 days | Nothing. Shows the commands |
| **Feeds & jobs** | When each feed last finished, failures with their last error line, recent jobs, feed bookkeeping | **Run now** queues a feed for the worker |
| **Priority settings** | The three thresholds, their defaults, and when each last changed | The thresholds ([§8](#8-tuning-priority)) |
| **Audit log** | Every entry, newest first, filterable by action, person, target or address | Nothing |

Accounts and tokens stay on the command line on purpose. A stolen browser session should not be able to make itself an admin or mint a token. Run now and threshold changes are admin-only, need the page's form token, and are audited (`feed.run_requested`, `settings.thresholds`).

---

## 5. Apps

An app is anything we ship or run that has an SBOM. Add it on **Apps > Add an app**, with an optional first SBOM, or from the command line:

```bash
docker compose exec web flambe-admin create-app payroll --name "Payroll API" \
    --source github --owner-team Finance --owner-email finance-dev@example.org \
    --criticality 2 --internet-facing --refresh-days 7
```

| Field | Meaning |
|---|---|
| Short name (slug) | Lowercase letters, digits and hyphens. Used in links, the CLI and tokens. Can't be changed later |
| Source | `github`, `vendor` or `scanner`. Informational |
| Owner team / email | Who fixes it. Shown on every finding |
| Criticality | 1 (most) to 4. Recorded, not used in priority today |
| Internet-facing | **Changes priority.** A high EPSS score is P1 on an internet-facing app, P2 otherwise |
| Refresh days | How long before the app shows **stale**. Default 7 |

**Get internet-facing right.** It is the one app field that changes ranking. There's no edit screen yet; to change it later:

```bash
docker compose exec postgres psql -U flambe_owner -d flambe \
  -c "UPDATE app SET internet_facing = true WHERE slug = 'payroll'"
docker compose exec worker flambe-admin rescore
```

---

## 6. API Tokens

| Kind | For | Can | Default life |
|---|---|---|---|
| `personal` | A person using the CLI | Act with that person's role | 90 days |
| `app_ingest` | One app's CI pipeline | Upload SBOMs for that one app. Nothing else | 365 days |
| `service` | Another system, such as Skerry | Only the scopes given | 90 days |

```bash
docker compose exec web flambe-admin create-token --kind app_ingest --app payroll --name "payroll CI"
docker compose exec web flambe-admin create-token --kind personal --user ted --name "ted laptop" --days 30
docker compose exec web flambe-admin list-tokens
docker compose exec web flambe-admin revoke-token 3fa9c2e1
```

The token prints once; Flambe keeps only a hash. `list-tokens` shows each token's prefix (the eight characters after `flb_`), kind, state, owner, name and expiry. Revoke by that prefix.

Hand an ingest token to the app's owners through the vault, not chat or email. They store it as the `FLAMBE_TOKEN` repository secret ([User Guide §12](USER_GUIDE.md#12-from-a-github-pipeline)). Put the expiry on someone's calendar; a pipeline with an expired token fails loudly, but only when it runs.

---

## 7. Feeds and the Worker

### 7.1 What the worker pulls

| Feed | From | Every | Does |
|---|---|---|---|
| OSV | Google's OSV bulk data | 60 min | Advisories for every ecosystem an app has brought in. Changed packages are re-matched |
| KEV | CISA | 6 hours | Known exploited list. Open findings are re-ranked |
| EPSS | FIRST, via empiricalsecurity.com | Daily | Exploitation likelihood. Open findings are re-ranked |
| Full re-match | Flambe's own data | Daily | Re-matches every app, as a safety net |

The first SBOM from a new ecosystem makes the worker load that ecosystem's advisories. Its findings appear a few minutes after the upload.

CVSS needs no feed. Flambe computes it from the vector in each OSV advisory.

### 7.2 Running a feed now

**Admin > Feeds & jobs > Run now** queues a pull for the worker. From the command line, these run in the foreground and print the result:

```bash
docker compose exec worker flambe-admin sync all
docker compose exec worker flambe-admin sync kev
docker compose exec worker flambe-admin sync osv --ecosystem PyPI   # full reload of one ecosystem
docker compose exec worker flambe-admin rematch --app payroll
docker compose exec worker flambe-admin rescore
```

**`rescore`** recomputes CVSS for every stored advisory and re-ranks open and accepted findings. Run it once after upgrading from 0.1.x, after changing a threshold ([§8](#8-tuning-priority)), or after changing an app's internet-facing flag. It's safe to run any time.

### 7.3 When EPSS changes model

FIRST retrains EPSS a few times a year, and percentiles shift when it does. The worker notices the new model version, logs it, and records it in `feed_state` under `epss`. If a wave of findings changes priority overnight with no new SBOMs, check there first:

```bash
docker compose exec postgres psql -U flambe_owner -d flambe \
  -c "SELECT value, updated_at FROM feed_state WHERE key = 'epss'"
```

### 7.4 Outbound traffic

Only the worker needs the internet, and only these hosts. Enforce it at the host firewall, for every Flambe container, not just the worker.

| Host | Why |
|---|---|
| `osv-vulnerabilities.storage.googleapis.com` | OSV bulk data and change lists |
| `www.cisa.gov` | KEV catalog |
| `epss.empiricalsecurity.com`, plus every host it redirects to | EPSS daily file |

The EPSS file is served through a redirect. Run `curl -sIL https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` from the host and allow every host in the `location:` chain.

**Air-gapped:** point `FLAMBE_OSV_BASE_URL`, `FLAMBE_KEV_URL` and `FLAMBE_EPSS_URL` at a local mirror. `file://` URLs work.

---

## 8. Tuning Priority

The rules are in the [User Guide §6](USER_GUIDE.md#6-how-priority-is-set). The three thresholds live in the database, so they can change without a release:

| Key | Default | Rule |
|---|---|---|
| `p1_epss_percentile` | `0.95` | P1 when an internet-facing app's EPSS percentile reaches this |
| `p2_cvss` | `7.0` | P2 when CVSS reaches this and a fix exists |
| `p2_epss_percentile` | `0.90` | P2 when EPSS percentile reaches this, on any app |

Change them on **Admin > Priority settings**. Percentiles are entered as percentages. A reason is required. Saving re-ranks every open and accepted finding at once, reports how many changed priority, and writes the old values, new values and reason to the audit log as `settings.thresholds`.

A threshold change moves findings in and out of P1 and P2 across every app at once, and the owners will ask. The reason you give is the answer they'll get.

Without the web UI, the same change from the command line (not audited):

```bash
docker compose exec postgres psql -U flambe_owner -d flambe -c \
  "INSERT INTO setting (key, value, updated_at) VALUES ('p2_cvss', '8.0', now())
   ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()"
docker compose exec worker flambe-admin rescore
```

---

## 9. The Database and Its Roles

| Role | Used by | Can |
|---|---|---|
| `flambe_owner` | `migrate`, and you at `psql` | Owns the schema. Superuser inside the container |
| `flambe_web` | web | Read and write rows. Can't change the schema |
| `flambe_worker` | worker | Read and write rows. Can't change the schema |

`deploy/postgres-init/10-flambe-roles.sh` creates the two app roles on a fresh volume. It's idempotent, so run it by hand whenever you change `FLAMBE_WEB_DB_PASSWORD` or `FLAMBE_WORKER_DB_PASSWORD` in `.env`:

```bash
docker compose up -d postgres
docker compose exec postgres sh /docker-entrypoint-initdb.d/10-flambe-roles.sh
docker compose up -d
```

To change the owner password, `ALTER ROLE flambe_owner PASSWORD '...'` in `psql`, then update `.env`. Postgres reads `POSTGRES_PASSWORD` only when it first creates the volume.

The data lives in the `flambe_pgdata` volume. `docker compose down` keeps it. `docker compose down -v` destroys it.

---

## 10. Updates and Backups

```bash
./scripts/update.sh --check    # what would change
./scripts/update.sh            # back up, update, rebuild, verify
```

[UPDATING.md](UPDATING.md) covers every step, what to do when the script stops, restoring a backup, and the one-time move from 0.1.x. Run it monthly even with nothing new: it pulls fresh `postgres` and `caddy` images and rebuilds on the current Python base, which is how those layers get their security fixes.

Backups land in `backup/`: one before every update, one every night from the `backup` service, and one whenever an admin clicks **Back up now** on **Admin > Backups**. That button is admin-only, CSRF-checked and audited as `backup.requested`; it queues the job and the backup service does the work, so the web container never holds a dump. Each file holds password hashes, MFA secrets and the full audit log. Treat them like the database. Schedule, retention and restore are in [UPDATING.md §6](UPDATING.md#6-backups).

---

## 11. The Audit Log

**Admin > Audit log** shows it in the browser, filterable by action, person, target or address. From the command line:

Every sign-in, every write and every call by a service token lands in `audit_log`: when, who, what, which object, from which address, and the detail.

```bash
docker compose exec postgres psql -U flambe_owner -d flambe -c \
  "SELECT at, actor, action, target, source_ip FROM audit_log ORDER BY at DESC LIMIT 50"
```

Worth a look on a schedule:

| Look for | Query on `action` |
|---|---|
| Risk acceptances and false positives | `finding.status` |
| Password and MFA resets | `password.reset`, `mfa.reset` |
| Role changes | `user.role` |
| Failed sign-ins, by address | `signin.failed`, `signin.mfa_failed`, grouped by `source_ip` |
| SBOMs refused at upload | `sbom.rejected` |
| New and revoked tokens | `token.created`, `token.revoked` |

---

## 12. Checking Health and Troubleshooting

```bash
docker compose ps                         # all healthy; migrate Exited (0)
docker compose logs --tail 50 web
docker compose logs --tail 50 worker
cat VERSION
```

The health endpoint is `/api/v1/health`, open without sign-in.

| Symptom | Likely cause | Fix |
|---|---|---|
| *network stile_net … not found* | Stile isn't running, or the default proxy line is set without Stile | Start Stile, or comment out `COMPOSE_FILE` for Caddy |
| Large SBOM uploads fail with 413 | Stile's `FLAMBE_MAX_BODY` is below 50m | Raise it in Stile's `.env` and restart Stile |
| web never goes healthy; migrate exited non-zero | Migration failed | `docker compose logs migrate` |
| web can't connect to the database after a password change | The role password in Postgres is out of step with `.env` | Run the roles script ([§9](#9-the-database-and-its-roles)) |
| Findings never appear for a new app | Worker down, or the ecosystem's advisories still loading | `docker compose logs worker`; `flambe-admin sync all` |
| An app shows many **unresolved** packages | Its SBOM tool doesn't record purls | Fix the tool's settings; nothing in Flambe can match an unidentified package |
| Feed sync fails with connection errors | Firewall | Check §7.4, including the EPSS redirect chain |
| Audit log shows Stile's address for every user | Forwarded headers not trusted | Check `FLAMBE_FORWARDED_ALLOW_IPS`; see §2.4 |
| Stuck jobs | A worker died mid-job | `SELECT id, kind, status, attempts, last_error FROM job WHERE status IN ('running','failed') ORDER BY id DESC LIMIT 20` |

---

## 13. Known Limitations in 0.2.0

These came out of the code review and are not fixed yet. Each changes what you can promise about Flambe, so know them before you do.

| # | Limitation | What it means for you |
|---|---|---|
| H2 | A correct password resets the failed-sign-in count, including failed MFA codes | The five-try lockout limits password guessing, not code guessing by someone who has the password. Watch the audit log for repeated MFA failures |
| H3 | An accepted risk's expiry date is recorded but not enforced, and a KEV listing doesn't reopen it | The Dashboard lists accepted risks past their date or now on KEV under **Needs attention**. Review them weekly and reopen what no longer holds |
| H4 | An OSV sync past its record limit can skip advisories, and the sync watermark uses wall-clock time | Run `flambe-admin sync osv --ecosystem <name>` for each ecosystem monthly until fixed |
| M2 | The web and worker roles can update and delete `audit_log` rows | The audit log is trustworthy against the app's users, not against someone who owns the web container. Ship it off the host if it has to stand up in a dispute |
| M5 | CSV exports don't neutralize cells that begin with `=`, `+`, `-` or `@` | Tell users to open exports with care ([User Guide §8](USER_GUIDE.md#8-exporting)) |
| M6 | A worker killed mid-job leaves that job marked running | **Admin > Feeds & jobs** shows it; so does the `job` table ([§12](#12-checking-health-and-troubleshooting)) |
| M7 | Resetting a password does not end that user's existing sessions | After a suspected compromise, reset the password, then end their sessions in psql: `DELETE FROM web_session WHERE user_id = (SELECT id FROM user_account WHERE username = '<name>')`. Disabling alone is not enough: sessions only pause while disabled and resume if the account is re-enabled before they expire |

---

## 14. Settings Reference

All set in `.env`. Defaults are in `src/flambe/config.py`.

| Setting | Default | Meaning |
|---|---|---|
| `SERVER_NAME` | `localhost` | Name users type; must match Stile's `FLAMBE_SERVER_NAME` |
| `PORT` | `8000` | web's port inside the container; must match Stile's `FLAMBE_UPSTREAM` |
| `COMPOSE_FILE` | Stile mode | Comment out for Caddy |
| `STILE_NETWORK` | `stile_net` | Only if Stile's network was renamed |
| `FLAMBE_BASE_URL` | | The full public address, with `:4443` |
| `FLAMBE_FORWARDED_ALLOW_IPS` | `*` | Which peers may set forwarded headers |
| `FLAMBE_COOKIE_SECURE` | `true` | `false` only for a laptop without TLS |
| `FLAMBE_SESSION_HOURS` | `8` | Maximum session length |
| `FLAMBE_SESSION_IDLE_MINUTES` | `60` | Idle timeout |
| `FLAMBE_LOCKOUT_THRESHOLD` | `5` | Failures before lockout |
| `FLAMBE_LOCKOUT_MINUTES` | `15` | Lockout length |
| `FLAMBE_MAX_SBOM_MB` | `50` | Largest accepted SBOM. Stile's `FLAMBE_MAX_BODY` must be at least this |
| `FLAMBE_OSV_BASE_URL`, `FLAMBE_KEV_URL`, `FLAMBE_EPSS_URL` | Public sources | Point at a mirror for air-gapped installs |
| `FLAMBE_OSV_SYNC_MINUTES` | `60` | OSV pull interval |
| `FLAMBE_KEV_SYNC_MINUTES` | `360` | KEV pull interval |
| `FLAMBE_EPSS_SYNC_MINUTES` | `1440` | EPSS pull interval |
| `FLAMBE_FULL_REMATCH_MINUTES` | `1440` | Full re-match interval |
| `PYTHON_IMAGE` | `python:3.12-alpine3.24` | Base image for the build |
