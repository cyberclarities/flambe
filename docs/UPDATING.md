# Updating Flambe

This is the operator's guide to keeping a Flambe server current. Updating is one command,
`./scripts/update.sh`, run on the server from the Flambe folder. The rest of this document covers the
first run, what the script does, what to do when it stops, and how to go back.

---

## 1. Before you start

- **Run it as the user that owns the Flambe folder,** not with `sudo`. That user needs to reach
  Docker, so add it to the `docker` group once (`sudo usermod -aG docker <user>`, then log out and
  back in).
- **The server stays on branch `main`.** Feature branches are tested elsewhere, not on the
  production server.
- **Do not edit tracked files on the server.** Settings live in `.env`, which git ignores. Any other
  local edit makes the script stop, because a pull could overwrite it.
- **Flambe must be running** (`docker compose up -d`), so the database can be backed up first.

---

## 2. Moving a 0.1.x server to 0.2

0.2 changed the deploy layout to match Cairn, Skerry and Fettle. Three things are different on an
existing server, and they are handled once, by hand:

1. **The database service is now `postgres`, not `db`.** The data volume keeps its name
   (`flambe_pgdata`), so nothing is lost, but the old `db` container has to go:
   `docker compose up -d --remove-orphans`.
2. **`.env` needs the new sections.** Compare it with `.env.example`. The ones that matter:
   `SERVER_NAME`, `PORT`, `COMPOSE_FILE`, and `FLAMBE_BASE_URL` with `:4443`. `FLAMBE_BIND`,
   `FLAMBE_PORT` and `STILE_ADDRESS` are gone; delete them.
3. **Stile serves Flambe now,** from its own `sites/` folder, instead of the old
   `deploy/stile/flambe.conf`. In the Stile folder run `./add-service.sh flambe 4443 8000`, set
   `FLAMBE_SERVER_NAME` and `FLAMBE_MAX_BODY=50m` in Stile's `.env`, and restart Stile.

Then, in this order:

```bash
cd /path/to/flambe
git pull
docker compose up -d --remove-orphans --build
```

From then on, `./scripts/update.sh` does the rest.

---

## 3. A routine update

```bash
./scripts/update.sh --check    # what would change; changes nothing
./scripts/update.sh            # back up, update, rebuild, verify
```

The script works in six steps and stops at the first problem, saying why:

1. **Preflight.** Branch is `main`, no local edits, Docker and the database are running.
2. **What is available.** The version you have, the version on GitHub, and the commits between.
3. **Migration check.** The database's schema revision must be one the incoming code knows.
4. **Backup.** A compressed copy of the whole database into `backup/`. No backup, no update.
5. **Update.** Pull the code, pull a fresh `postgres` image (and `caddy`, when Flambe runs its own
   Caddy), rebuild on the current Python base image, start it. The `migrate` service applies
   database migrations before web and worker start.
6. **Verify.** Wait for Flambe to answer, warn if the worker is not running, and report the
   versions in use and the backup taken.

### Run it monthly, even with nothing new

When there is no new code, the script still pulls a fresh `postgres` image (and `caddy`, on
Caddy) and rebuilds on the current Python base. That is how those layers pick up their security
fixes. Behind Stile, update Stile on the same schedule from its own folder. To schedule it, add a
line with `crontab -e` as the Flambe user:

```
PATH=/usr/local/bin:/usr/bin:/bin
0 3 1 * * cd /path/to/flambe && ./scripts/update.sh --yes >> backup/update.log 2>&1
```

`--yes` skips the confirmation prompt, which a scheduled run cannot answer. Read
`backup/update.log` after each run; a stop is recorded there with its reason.

---

## 4. When the script stops

Every stop happens before anything is changed, and the message says what it found.

| Message starts with | What it means | What to do |
|---|---|---|
| **This folder is on branch '...', not 'main'** | The server was switched to another branch. | Find out what that branch changed before leaving it, then `git checkout main`. If it added a migration, see §4.1. |
| **There are local edits to tracked files** | Someone edited code on the server. | Look at `git diff`. Make the edit on a workstation and push it, then `git checkout -- <file>` here. |
| **This folder has commits that are not on origin/main** | Someone committed on the server. | Push them, or move them to a workstation. Do not reset them away without reading `git log origin/main..HEAD`. |
| **The database is at revision ...** | Code no longer on `main` moved the database forward. | See §4.1. |
| **The postgres container is not running** | Flambe is down. | `docker compose up -d`, then run the script again. |
| **The database backup failed** | `pg_dump` did not complete. | `docker compose logs postgres`, and check free disk with `df -h .`. |
| **No .env file here** | Wrong folder, or a fresh checkout. | `cd` to the folder with `docker-compose.yml` and `.env`. |
| **Docker is not running** | Docker is stopped or this user cannot reach it. | Start Docker, or see §1. |
| **No terminal to confirm at** | Run from a scheduler without `--yes`. | Add `--yes`. |

### 4.1 The database is ahead of the code

A branch that added a migration ran on the server and was then removed. Flambe has no
downgrade command, on purpose: restore a backup taken before that branch first ran (§6). The
backup's file name carries the version it was taken from.

---

## 5. When an update fails part way

If Flambe does not answer within three minutes of the rebuild, the script prints the last log
lines and, when it pulled new code, the commands to return to the version you had:

```bash
git checkout <previous-commit>
docker compose up -d --build
```

That puts the previous code back. It does not touch the database. If the failed version had
already migrated the database, the previous code may refuse to start against it; restore the
backup the script took (§6).

---

## 6. Backups

Every file in `backup/` is a compressed `pg_dump` of the whole database, named for the version
it was taken from. Three things write them:

```
backup/flambe-v0.2.0-20261211T213558Z-4812.sql.gz          scripts/update.sh, before an update
backup/flambe-v0.2.0-20261214T020004Z-nightly-118.sql.gz   the backup service, every night
backup/flambe-v0.2.0-20261214T153310Z-manual-121.sql.gz    an admin's "Back up now"
```

The `backup` service in `docker-compose.yml` takes the nightly and manual ones. It runs on the
`postgres` image, sits on the backend network only, and connects as the owner, the same as
`scripts/update.sh`. The web container never runs `pg_dump`: **Admin > Backups** only queues a
job, which the backup service picks up within seconds and records with the file name and size.
The page never offers a file for download. Settings, all in `.env`:

| Setting | Default | What it does |
|---|---|---|
| `FLAMBE_BACKUP_HOUR` | `2` | Hour of the nightly backup, UTC |
| `FLAMBE_BACKUP_KEEP_DAYS` | `14` | Nightly backups older than this are deleted |
| `FLAMBE_BACKUP_UID` / `_GID` | `1000` | The host account that owns `backup/` (`id` shows it) |

If the service can't write to `backup/`, it marks waiting backups failed with that reason and
stops; `docker compose logs backup` says the same. The usual cause is a UID mismatch. Fix it
with `chown <uid>:<gid> backup` or set the two UID settings, then `docker compose up -d backup`.

- Readable by the Flambe user only. Each one is a complete copy of the findings, audit log and
  account data, including password hashes and MFA secrets. Treat it that way.
- Never committed to git (`.gitignore`) and never copied into the image (`.dockerignore`).
- **Only nightly backups are deleted automatically**, after `FLAMBE_BACKUP_KEEP_DAYS`. Manual
  and pre-update backups stay until you delete them. Check the space with `du -sh backup` and
  prune on the same schedule as any other copy of this data.
- **On the server, not off it.** A backup on the same disk as the database survives a bad
  update, not a dead disk. Copy `backup/` somewhere else on a schedule of your own.
- **Older servers:** runs before the repo reorganization wrote to `backups/`. That folder is
  still ignored by git and Docker, but the script no longer looks there. Move its files with
  `mv backups/* backup/` once, so every copy of this data sits in one place.

### Restoring one

This replaces the whole database. Run it with the code at the version in the backup's name, so
the schema matches.

```bash
# 1. Stop everything that connects to the database.
docker compose stop web worker backup

# 2. Recreate the database, owned by flambe_owner as on a fresh install.
docker compose exec -T postgres sh -c \
  'dropdb -U "$POSTGRES_USER" "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"'

# 3. Load the backup.
gzip -dc backup/<file>.sql.gz | docker compose exec -T postgres sh -c \
  'psql -v ON_ERROR_STOP=1 -q -U "$POSTGRES_USER" -d "$POSTGRES_DB"' > /dev/null

# 4. Put back the database-level grants that a new database does not carry.
docker compose exec postgres sh /docker-entrypoint-initdb.d/10-flambe-roles.sh

# 5. Start Flambe again.
docker compose up -d --build
```

Step 4 matters: `createdb` makes a database that anyone may connect to, and the web and worker
roles lose their table grants. The roles script puts both right and is safe to run any time.

---

## 7. Checking a server by hand

```bash
cat VERSION
docker compose ps
docker compose exec postgres psql -U flambe_owner -d flambe -tAc 'SELECT version_num FROM alembic_version'
ls -lt backup | head
```
