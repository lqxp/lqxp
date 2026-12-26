#!/bin/sh
# First start of PostgreSQL: ONE database `qxp`, one schema
# per plane (guichet, poste, vitrine), each owned by its own login role; no
# role may use another plane's schema or create anything in `public`. Same
# statements as `qxp_planes::db::provision_sql` (tested by
# crates/qxp-planes/tests/database.rs). A plane refuses to start with a role
# that could reach another plane's schema.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
CREATE DATABASE qxp;
SQL
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname qxp <<'SQL'
REVOKE ALL ON DATABASE qxp FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
SQL
for name in guichet poste vitrine; do
  password=$(cat "${QXP_DB_PASSWORDS_DIR}/pg_${name}")
  psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname qxp \
    -v role="qxp_${name}" -v pw="$password" -v schema="$name" <<'SQL'
CREATE ROLE :"role" LOGIN PASSWORD :'pw' NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT;
GRANT CONNECT ON DATABASE qxp TO :"role";
CREATE SCHEMA :"schema" AUTHORIZATION :"role";
REVOKE ALL ON SCHEMA :"schema" FROM PUBLIC;
ALTER ROLE :"role" SET search_path = :"schema";
SQL
done
