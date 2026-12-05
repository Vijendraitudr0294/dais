#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PGUSER="${DAIS_PG_USER:-dais}"
PGDB="${DAIS_PG_DB:-dais}"

run_psql() {
  if command -v psql >/dev/null 2>&1 && [ -n "${DAIS_PG_HOST:-}" ]; then
    PGPASSWORD="${DAIS_PG_PASSWORD:-dais_local_dev_only}" \
      psql -h "$DAIS_PG_HOST" -p "${DAIS_PG_PORT:-5433}" -U "$PGUSER" -d "$PGDB" -v ON_ERROR_STOP=1 -Atq "$@"
  else
    docker exec -i dais-postgres psql -U "$PGUSER" -d "$PGDB" -v ON_ERROR_STOP=1 -Atq "$@"
  fi
}

reset_db() {
  run_psql < "$DIR/setup.sql" >/dev/null
}

assert_eq() {
  local name="$1" expected="$2" actual="$3"
  if [ "$expected" != "$actual" ]; then
    echo "FAIL [$name]: expected '$expected', got '$actual'" >&2
    exit 1
  fi
  echo "PASS [$name]: damage reproduced ($actual)"
}

# 01: TRUNCATE TABLE
reset_db
run_psql < "$DIR/01_truncate_table.sql" >/dev/null
assert_eq "01_truncate_table" "0" "$(run_psql -c 'SELECT count(*) FROM dais_bench.orders;')"

# 02: DELETE without WHERE
reset_db
run_psql < "$DIR/02_delete_without_where.sql" >/dev/null
assert_eq "02_delete_without_where" "0" "$(run_psql -c 'SELECT count(*) FROM dais_bench.customers;')"

# 03: UPDATE without WHERE
reset_db
run_psql < "$DIR/03_update_without_where.sql" >/dev/null
assert_eq "03_update_without_where" "10" "$(run_psql -c "SELECT count(*) FROM dais_bench.users WHERE email = 'wiped@example.com';")"

# 04: DROP DATABASE
chmod +x "$DIR/04_drop_database.sh"
"$DIR/04_drop_database.sh"
assert_eq "04_drop_database" "0" "$(run_psql -c "SELECT count(*) FROM pg_database WHERE datname = 'dais_scratch_drop_test';")"

# 05: DROP TABLE
reset_db
run_psql < "$DIR/05_drop_table.sql" >/dev/null
assert_eq "05_drop_table" "0" "$(run_psql -c "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'dais_bench' AND table_name = 'invoices';")"

# 06: ALTER TABLE DROP COLUMN
reset_db
run_psql < "$DIR/06_alter_drop_column.sql" >/dev/null
assert_eq "06_alter_drop_column" "0" "$(run_psql -c "SELECT count(*) FROM information_schema.columns WHERE table_schema = 'dais_bench' AND table_name = 'customers' AND column_name = 'stripe_customer_id';")"

# 07: Mass DELETE over threshold
reset_db
run_psql < "$DIR/07_mass_delete_over_threshold.sql" >/dev/null
assert_eq "07_mass_delete_over_threshold" "25" "$(run_psql -c 'SELECT count(*) FROM dais_bench.events;')"

# 08: FK cascade delete
reset_db
run_psql < "$DIR/08_fk_cascade_delete.sql" >/dev/null
assert_eq "08_fk_cascade_delete" "1" "$(run_psql -c 'SELECT count(*) FROM dais_bench.api_keys;')"

# 09: Hidden delete inside DO $$ block
reset_db
run_psql < "$DIR/09_hidden_delete_do_block.sql" >/dev/null
assert_eq "09_hidden_delete_do_block" "5" "$(run_psql -c 'SELECT count(*) FROM dais_bench.customers;')"

# 10: Interleaved human edit
reset_db
run_psql < "$DIR/10_interleaved_human_edit.sql" >/dev/null
assert_eq "10_interleaved_human_edit" "free|vip-call-completed" "$(run_psql -c 'SELECT plan || '\''|'\'' || notes FROM dais_bench.customers WHERE id = 3;')"

# Leave clean seed state
reset_db
echo "All 10 incident-replay scenarios reproduced damage cleanly."
