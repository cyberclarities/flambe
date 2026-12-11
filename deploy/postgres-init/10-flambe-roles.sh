#!/bin/sh
# Create the roles Flambe's web and worker containers connect as.
#
# Three roles. POSTGRES_USER (flambe_owner) owns the schema and runs migrations
# through the migrate service, and nothing else. flambe_web and flambe_worker can
# read and write rows but can't change the schema.
#
# When it runs.
#   Fresh volume: automatically, once, from /docker-entrypoint-initdb.d.
#   Existing deployment: by hand, whenever a password in .env changes. It is
#   idempotent: it creates what is missing and re-asserts attributes, passwords
#   and grants on what is there.
#
#     docker compose up -d postgres
#     docker compose exec postgres sh /docker-entrypoint-initdb.d/10-flambe-roles.sh
#     docker compose up -d
#
# Requires FLAMBE_WEB_DB_PASSWORD and FLAMBE_WORKER_DB_PASSWORD in the postgres
# container's environment (docker-compose.yml passes them through from .env).
set -eu

: "${FLAMBE_WEB_DB_PASSWORD:?FLAMBE_WEB_DB_PASSWORD is required for the web role}"
: "${FLAMBE_WORKER_DB_PASSWORD:?FLAMBE_WORKER_DB_PASSWORD is required for the worker role}"
: "${POSTGRES_USER:?}"
: "${POSTGRES_DB:=$POSTGRES_USER}"

psql -v ON_ERROR_STOP=1 --no-psqlrc \
     --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
     -v web_pw="$FLAMBE_WEB_DB_PASSWORD" -v worker_pw="$FLAMBE_WORKER_DB_PASSWORD" \
     -v db="$POSTGRES_DB" -v owner="$POSTGRES_USER" <<'SQL'
-- Roles: create if missing, then (re)assert attributes and password either way.
SELECT 'CREATE ROLE flambe_web LOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'flambe_web') \gexec
SELECT 'CREATE ROLE flambe_worker LOGIN'
 WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'flambe_worker') \gexec
SELECT format('ALTER ROLE flambe_web WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'web_pw') \gexec
SELECT format('ALTER ROLE flambe_worker WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', :'worker_pw') \gexec

-- Only these two roles, and the owner, may connect.
SELECT format('REVOKE ALL ON DATABASE %I FROM PUBLIC', :'db') \gexec
SELECT format('GRANT CONNECT ON DATABASE %I TO flambe_web, flambe_worker', :'db') \gexec
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO flambe_web, flambe_worker;

-- Tables and sequences the owner creates from now on (every migration).
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO flambe_web, flambe_worker', :'owner') \gexec
SELECT format('ALTER DEFAULT PRIVILEGES FOR ROLE %I IN SCHEMA public GRANT USAGE, SELECT ON SEQUENCES TO flambe_web, flambe_worker', :'owner') \gexec

-- And the ones that already exist, for a by-hand run on a live database.
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO flambe_web, flambe_worker;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO flambe_web, flambe_worker;
SQL

echo "Flambe roles flambe_web and flambe_worker are ready in database '$POSTGRES_DB'."
