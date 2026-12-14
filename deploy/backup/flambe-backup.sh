#!/bin/sh
# Flambe database backups. Runs as the "backup" service in docker-compose.yml,
# on the postgres image, so pg_dump always matches the server's major version.
#
# Two ways a backup starts, and both go through the job table so they show up
# in Admin > Backups and Admin > Feeds & jobs:
#   nightly  queued here once a day, at FLAMBE_BACKUP_HOUR (UTC)
#   manual   queued by an admin with "Back up now" in the portal
#
# The web container never runs pg_dump and never sees these files. It only
# inserts a "db_backup" job; this service claims it, writes the dump to
# /backup (./backup on the host), and records the file name and size on the job.
#
# Retention: nightly backups older than FLAMBE_BACKUP_KEEP_DAYS are deleted.
# Manual backups and the ones scripts/update.sh takes are never deleted here.
#
# Same format as scripts/update.sh (plain pg_dump, gzip), so the restore steps
# in docs/UPDATING.md apply to every file in backup/.
set -eu

DIR="${FLAMBE_BACKUP_DIR:-/backup}"
HOUR="${FLAMBE_BACKUP_HOUR:-2}"
KEEP_DAYS="${FLAMBE_BACKUP_KEEP_DAYS:-14}"
POLL="${FLAMBE_BACKUP_POLL_SECONDS:-15}"
export HOME=/tmp
cd /

log() { printf '%s flambe-backup %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"; }
sql() { psql -X -v ON_ERROR_STOP=1 -qtA -c "$1"; }

# Wait for the database, then for the schema (the migrate service creates it).
until sql "SELECT 1 FROM job LIMIT 1" >/dev/null 2>&1; do
  log "waiting for the database"
  sleep 5
done

umask 077
if ! touch "$DIR/.write-test" 2>/dev/null; then
  log "ERROR: $DIR is not writable by uid $(id -u). On the host: mkdir -p backup && chown $(id -u):$(id -g) backup"
  sql "UPDATE job SET status='failed', finished_at=now(),
         last_error='backup/ is not writable by the backup service (uid $(id -u)). See docs/UPDATING.md, Backups.'
       WHERE kind='db_backup' AND status IN ('queued','running')" >/dev/null || true
  exit 1
fi
rm -f "$DIR/.write-test"

# A job left "running" means this service stopped mid-dump. Say so, and clear
# any half-written file.
sql "UPDATE job SET status='failed', finished_at=now(), last_error='Interrupted: the backup service stopped during the dump.'
     WHERE kind='db_backup' AND status='running'" >/dev/null
rm -f "$DIR"/*.partial

log "ready: nightly at ${HOUR}:00 UTC, keeping nightly backups ${KEEP_DAYS} days"

queue_nightly() {
  [ "$(date -u +%H | sed 's/^0//')" -ge "$HOUR" ] || return 0
  sql "INSERT INTO job (kind, payload, status, run_after, attempts)
       SELECT 'db_backup', '{\"trigger\": \"nightly\"}'::jsonb, 'queued', now(), 0
       WHERE NOT EXISTS (SELECT 1 FROM job WHERE kind='db_backup' AND payload->>'trigger'='nightly'
                         AND created_at >= date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')" >/dev/null
}

claim() {
  sql "UPDATE job SET status='running', started_at=now(), attempts=attempts+1
       WHERE id = (SELECT id FROM job WHERE kind='db_backup' AND status='queued' AND run_after <= now()
                   ORDER BY run_after, id FOR UPDATE SKIP LOCKED LIMIT 1)
       RETURNING id, coalesce(payload->>'trigger', 'manual')"
}

run_backup() {
  id="$1"; trigger="$2"
  case "$trigger" in nightly|manual) ;; *) trigger=manual ;; esac
  version=$(tr -cd 'A-Za-z0-9.' < /flambe/VERSION 2>/dev/null || true)
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  # The job id keeps two backups in the same second apart. Nothing is overwritten.
  name="flambe-v${version:-unknown}-${stamp}-${trigger}-${id}.sql.gz"
  log "job $id: $trigger backup to $name"
  # No pipefail in every sh, so pg_dump reports its own failure through a marker.
  rm -f /tmp/dump-failed
  { pg_dump --no-password || touch /tmp/dump-failed; } | gzip > "$DIR/$name.partial"
  if [ ! -e /tmp/dump-failed ] \
     && gzip -dc "$DIR/$name.partial" | head -c 200000 | grep -q 'PostgreSQL database dump'; then
    mv "$DIR/$name.partial" "$DIR/$name"
    bytes=$(wc -c < "$DIR/$name" | tr -d ' ')
    sql "UPDATE job SET status='done', finished_at=now(), last_error=NULL,
           payload = payload || jsonb_build_object('file', '$name', 'bytes', $bytes)
         WHERE id = $id" >/dev/null
    log "job $id: done, $bytes bytes"
  else
    rm -f "$DIR/$name.partial"
    sql "UPDATE job SET status='failed', finished_at=now(), last_error='pg_dump failed. Check: docker compose logs backup'
         WHERE id = $id" >/dev/null
    log "job $id: FAILED"
  fi
}

prune() {
  find "$DIR" -maxdepth 1 -type f -name 'flambe-v*-nightly-*.sql.gz' -mtime +"$KEEP_DAYS" -print \
    | while read -r f; do log "pruning $f"; rm -f "$f"; done
}

trap 'log "stopping"; exit 0' TERM INT
while :; do
  if queue_nightly && row=$(claim) && [ -n "$row" ]; then
    run_backup "${row%%|*}" "${row#*|}"
    prune
    continue
  fi
  sleep "$POLL" & wait $!
done
