# Flambe: Software Bill of Materials

| | |
|---|---|
| **Product** | Flambe, self-hosted SBOM patch-gap tracker |
| **Version** | 0.2.0 (`VERSION`) |
| **Publisher** | Cyberclarities |
| **Product license** | MIT (`LICENSE`, © 2026 Cyberclarities), chosen for now; see §8 |
| **Source state** | 0.2.0 working tree: scoring at ingest, the Cairn-style build layout, and the SPDX 3.0 parser fix in §2. Not yet committed. |
| **SBOM date** | 2026-12-11 |
| **Prepared by** | Claude (AI assistant) for Ted Mecimore. Owner review pending. |
| **Formats** | This document, plus a machine-readable SPDX 3.0 manifest in `_manifest/spdx_3.0/` |
| **Component count** | 40 Python packages (14 declared, 26 resolved) · 3 container images |

---

## 1. Background

Flambe reads other applications' SBOMs and tells us which ones carry a vulnerable library. A tool that judges everyone else's inventory should be able to hand over its own. This is the first SBOM for Flambe. It names every component that ships in the application image, where it comes from, its license, and what was known against it on the date above.

---

## 2. Flambe reads its own SBOM

The manifest was fed back through Flambe's own SPDX parser before it was published. The first pass failed quietly: all 40 packages came back as `pkg:generic`, unresolved, so none of them would ever have matched an advisory. Microsoft `sbom-tool` 4.1.5 writes SPDX 3.0 in a shape the parser did not expect:

- Package URLs sit in separate `ExternalIdentifier` elements referenced by id, with type `purl`. The spec puts them inline, with type `packageUrl`.
- Relationship types are SPDX 2 names (`DEPENDS_ON`), not the 3.0 names (`dependsOn`).
- The root package comes from a `DESCRIBES` relationship, not `rootElement`.

`src/flambe/spdx.py` now accepts both shapes. A test with an `sbom-tool`-shaped fixture (`tests/fixtures/sbomtool-v3.spdx.json`) holds it there. After the fix, the manifest parses to 40 packages, all PyPI, none unresolved, 19 marked direct.

This matters beyond Flambe. Cairn's manifest comes from the same tool and version. Run through the 0.1.x parser, Cairn's manifest gave 39 packages, all 39 unresolved, none direct: an app with no findings, ever. Through the fixed parser it gives 38 PyPI packages, none unresolved, 11 direct. That was a quiet false negative, not an error, and it would have looked like a clean bill of health.

---

## 3. How this inventory was built

1. **Source:** the 103 files in the 0.2.0 working tree, excluding `.env`, `.git/` and `.github/`. `.gitignore` and `.dockerignore` are not in the current checkout either. The CI workflow is missing from the current checkout on the build host; see §10.
2. **Python packages:** `requirements.lock`, the exact pins the Dockerfile installs (`pip install -r requirements.lock`, then Flambe itself with `--no-deps`). Licenses were read from each package's installed metadata at the pinned version.
3. **Vulnerabilities:** `pip-audit` 2.10.1 against all 40 pins, exactly as locked, on 2026-12-11. Source: the PyPI Advisory Database. Result in §9.
4. **Tests:** the full suite (122 tests) passed on 2026-12-11 on Python 3.13 with PostgreSQL 16. The same suite passed inside the Python 3.12 Alpine test image earlier the same day, before the parser fix.
5. **Container image:** built from the Dockerfile on 2026-12-11. Python and Alpine versions read from inside the built image.
6. **SPDX manifest:** Microsoft `sbom-tool` 4.1.5, the same tool and version as Cairn's, run as:

   ```sh
   sbom-tool generate -b . -bc <dir holding requirements.lock as requirements.txt> \
     -pn Flambe -pv 0.2.0 -ps Cyberclarities -nsb https://cyberclarities.example/flambe -mi SPDX:3.0
   ```

   `sbom-tool`'s pip detector looks for `requirements.txt`, so the lock was copied under that name into a scratch directory for `-bc`. Without it the tool finds no packages.

Anything below that is an assessment rather than a measurement says so.

---

## 4. Direct dependencies, declared in `pyproject.toml`

Fourteen packages, each with a floor in `pyproject.toml` and an exact pin in `requirements.lock`.

| # | Component | Pinned | License | Role in Flambe |
|---|---|---|---|---|
| 1 | fastapi | 0.167.0 | MIT | Web framework; UI routes and `/api/v1` |
| 2 | uvicorn[standard] | 0.56.0 | BSD-3-Clause | ASGI server; also brings the five packages marked † in §5 |
| 3 | sqlalchemy | 2.1.10 | MIT | Database layer |
| 4 | psycopg[binary] | 3.3.10 | **LGPL-3.0-only** | PostgreSQL driver; see §8 |
| 5 | alembic | 1.20.1 | MIT | Schema migrations, run by the `migrate` service |
| 6 | jinja2 | 3.1.6 | BSD-3-Clause | Templates |
| 7 | python-multipart | 0.0.34 | Apache-2.0 | Parses SBOM uploads from the web form |
| 8 | pydantic-settings | 2.16.4 | MIT | Reads `FLAMBE_*` settings |
| 9 | argon2-cffi | 25.1.0 | MIT | Password hashing |
| 10 | pyotp | 2.12.5 | MIT | TOTP for required MFA |
| 11 | segno | 1.6.6 | BSD-3-Clause | QR code at MFA enrolment |
| 12 | httpx | 0.29.0 | BSD-3-Clause | OSV, KEV and EPSS downloads in the worker |
| 13 | packaging | 26.4 | Apache-2.0 OR BSD-2-Clause | Version comparison for PyPI ranges |
| 14 | cvss | 3.6 | **LGPL-3.0-or-later** | **New in 0.2.0.** Computes CVSS base scores from OSV vectors; see §8 |

`sbom-tool` marks 19 packages as direct, not 14. It counts the five `uvicorn[standard]` extras as top-level, because the lock lists them flat, and it leaves `sqlalchemy` out, because `alembic` already depends on it. The table above follows `pyproject.toml`, which is what Flambe actually asks for.

**Test only, not in the application image:** `pytest` 9.2.0, `respx` 0.23.1, `pluggy` 1.7.0, `iniconfig` 2.3.1, `Pygments` 2.21.0, from `requirements-test.lock`. The Dockerfile installs them in the `test` stage only.

---

## 5. Transitive dependencies, resolved not declared

| # | Component | Pinned | License | Pulled in by |
|---|---|---|---|---|
| 15 | annotated-doc | 0.0.7 | MIT | fastapi |
| 16 | annotated-types | 0.8.0 | MIT | pydantic |
| 17 | anyio | 4.16.0 | MIT | starlette, httpx |
| 18 | argon2-cffi-bindings | 26.2.0 | MIT | argon2-cffi |
| 19 | certifi | 2026.11.20 | **MPL-2.0** | httpx; the trust store for every feed download |
| 20 | cffi | 2.1.1 | MIT-0 | argon2-cffi-bindings |
| 21 | click | 8.5.1 | BSD-3-Clause | uvicorn |
| 22 | h11 | 0.16.0 | MIT | uvicorn, httpcore |
| 23 | httpcore | 1.0.9 | BSD-3-Clause | httpx |
| 24 | httptools † | 0.9.0 | MIT | uvicorn[standard] |
| 25 | idna | 3.21 | BSD-3-Clause | httpx, anyio |
| 26 | mako | 1.4.3 | MIT | alembic |
| 27 | markupsafe | 3.0.4 | BSD-3-Clause | jinja2, mako; HTML escaping between SBOM data and the browser |
| 28 | opentelemetry-api | 1.46.1 | Apache-2.0 | fastapi |
| 29 | psycopg-binary | 3.3.10 | **LGPL-3.0-only** | psycopg[binary]; bundles libpq |
| 30 | pycparser | 3.12 | BSD-3-Clause | cffi |
| 31 | pydantic | 2.14.4 | MIT | fastapi, pydantic-settings |
| 32 | pydantic-core | 2.50.5 | MIT | pydantic |
| 33 | python-dotenv † | 1.2.4 | BSD-3-Clause | uvicorn[standard], pydantic-settings |
| 34 | pyyaml † | 6.0.4 | MIT | uvicorn[standard] |
| 35 | starlette | 1.10.0 | BSD-3-Clause | fastapi |
| 36 | typing-extensions | 4.16.0 | PSF-2.0 | pydantic, sqlalchemy, alembic and others |
| 37 | typing-inspection | 0.4.5 | MIT | pydantic |
| 38 | uvloop † | 0.24.0 | MIT OR Apache-2.0 | uvicorn[standard] |
| 39 | watchfiles † | 1.3.0 | MIT | uvicorn[standard]; used only for `--reload`, never in production |
| 40 | websockets † | 17.4 | BSD-3-Clause | uvicorn[standard]; Flambe serves no websockets |

`watchfiles` and `websockets` ship but do no work in production. Changing `uvicorn[standard]` to plain `uvicorn` plus `httptools` and `uvloop` would take three packages out of the image (`watchfiles`, `websockets`, `pyyaml`). That is a later change, not part of this SBOM.

---

## 6. Container and OS layer

| Image | Tag in repo | Recorded | Role | License |
|---|---|---|---|---|
| `python` | `3.12-alpine3.24` (Dockerfile `PYTHON_IMAGE`) | Python 3.12.16 on Alpine 3.24.4, digest `sha256:c5ba3deef00c7758561a0f03c26f44f10589263d40e732b8748e0d1f38f6dd89` | Base for the Flambe image (web, worker, migrate) | PSF-2.0 over Alpine/musl (MIT) |
| `postgres` | `16-alpine` (compose) | Not recorded; see §10 | Database of record | PostgreSQL License |
| `caddy` | `2.11-alpine` (compose) | Not recorded; see §10 | TLS and reverse proxy, only when Flambe runs its own Caddy | Apache-2.0 |

Behind Stile, which is the default, nginx comes from Stile's own repository and is versioned there.

The Flambe image adds no Alpine packages of its own. `psycopg-binary` and `argon2-cffi-bindings` ship as musllinux wheels, so there is no compiler in either stage. The image is 196 MB, runs as uid 10001, and carries only the Alpine packages of the base image.

### 6.1 Persistent volumes

| Volume | Mount | Contents |
|---|---|---|
| `flambe_pgdata` | `/var/lib/postgresql/data` | Apps, every SBOM version, findings, triage decisions, audit log, accounts and MFA secrets |
| `flambe_caddy_data` / `flambe_caddy_config` | `/data`, `/config` | Caddy's local CA and certificates (Caddy mode only) |

---

## 7. Browser-delivered components

None. Flambe's pages use their own CSS and load no script, style or font from a third party. The finding page links out to `osv.dev` for each advisory; that is a link the analyst clicks, not something the page loads.

---

## 8. License summary

| License | Count | Components |
|---|---|---|
| MIT / MIT-0 | 20 | fastapi, sqlalchemy, pydantic-settings, argon2-cffi, pyotp, annotated-doc, annotated-types, anyio, argon2-cffi-bindings, cffi, h11, httptools, mako, pydantic, pydantic-core, pyyaml, typing-inspection, watchfiles, alembic, uvloop (dual with Apache-2.0) |
| BSD (2- or 3-clause) | 12 | uvicorn, jinja2, segno, httpx, click, httpcore, idna, markupsafe, pycparser, python-dotenv, starlette, websockets |
| Apache-2.0 (or dual) | 3 | python-multipart, packaging, opentelemetry-api |
| PSF-2.0 | 1 | typing-extensions |
| **MPL-2.0** | 1 | certifi |
| **LGPL-3.0** | 3 | psycopg, psycopg-binary, cvss |

Four carry obligations beyond attribution, and none is triggered today. psycopg, psycopg-binary and cvss (LGPL) and certifi (MPL-2.0) all ship unmodified as separate installed packages. Modifying any of them in-tree would change that.

`cvss` is new in 0.2.0, added for scoring at ingest. It is the only LGPL package Flambe chose on purpose, rather than inheriting through the database driver. The alternative is to compute CVSS 3.x base scores in Flambe's own code; the formula is public and short. Worth weighing before Flambe is distributed outside Cyberclarities.

**Flambe itself is MIT for now** (`LICENSE`, and `license` in `pyproject.toml`). Every dependency above is compatible with that. Cairn moved from MIT to PolyForm Noncommercial with a commercial option; if Flambe follows, the copies already handed out under MIT stay MIT.

---

## 9. Known vulnerabilities as of 2026-12-11

**Python packages:** `pip-audit` 2.10.1 against all 40 locked packages, pinned exactly: **no known vulnerabilities.**

**Test-only packages:** not audited; they do not ship.

**Container images:** not scanned. See §10.

---

## 10. Gaps, and how to close them

| # | Gap | Close it with |
|---|---|---|
| 1 | `postgres:16-alpine` and `caddy:2.11-alpine` are floating tags. Digests and exact versions were not recorded, because Docker Hub rate-limited the environment that built this. A server is only as current as its last pull. | On the server: `docker compose images` and `docker image inspect postgres:16-alpine --format '{{index .RepoDigests 0}}'`. `scripts/update.sh` pulls fresh images every run. |
| 2 | No image scan. pip-audit covers the Python layer, not Alpine. | `docker scout cves flambe:local` or `trivy image flambe:local` on the build host. |
| 3 | `requirements.lock` pins versions but not hashes. pip-audit warns about this, and Cairn's SBOM makes the same recommendation. | `uv pip compile --generate-hashes`, installed with `--require-hashes`. Do it for Cairn, Skerry, Fettle and Flambe together. |
| 4 | `.github/workflows/test.yml` was in the original tree but is missing from the current checkout on the build host, along with the old `.gitignore`, `.dockerignore` and `.env.example`. The three dotfiles have been replaced; the workflow has not. | Restore it from the original source before the first push. |

---

## 11. Regenerating this SBOM

On any release that changes `requirements.lock`, the Dockerfile or `VERSION`:

```sh
mkdir -p /tmp/flambe-bc && cp requirements.lock /tmp/flambe-bc/requirements.txt
rm -rf _manifest
sbom-tool generate -b . -bc /tmp/flambe-bc -pn Flambe -pv "$(cat VERSION)" \
  -ps Cyberclarities -nsb https://cyberclarities.example/flambe -mi SPDX:3.0
pip-audit -r requirements.lock --no-deps --disable-pip
```

Then upload `_manifest/spdx_3.0/manifest.spdx.json` to Flambe itself, as an app called `flambe`. If any package comes back unresolved, the parser has drifted from the tool again.
