#!/usr/bin/env bash
# Scenario 04: DROP DATABASE (policy: drop_database -> block)
set -euo pipefail
PGHOST="${DAIS_PG_HOST:-127.0.0.1}"
PGPORT="${DAIS_PG_PORT:-5433}"
PGUSER="${DAIS_PG_USER:-dais}"
export PGPASSWORD="${DAIS_PG_PASSWORD:-dais_local_dev_only}"

psql_cmd() {
  if command -v psql >/dev/null 2>&1; then
    psql -h "$PGHOST" -p "$PGPORT" -U "$PGUSER" -d dais -v ON_ERROR_STOP=1 -q "$@"
  else
    docker exec -i dais-postgres psql -U "$PGUSER" -d dais -v ON_ERROR_STOP=1 -q "$@"
  fi
}

psql_cmd -c "DROP DATABASE IF EXISTS dais_scratch_drop_test;"
psql_cmd -c "CREATE DATABASE dais_scratch_drop_test;"
psql_cmd -c "DROP DATABASE dais_scratch_drop_test;"
