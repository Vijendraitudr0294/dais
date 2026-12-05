#!/usr/bin/env bash
set -euo pipefail

# Performance benchmark comparing direct PostgreSQL vs DAIS proxy (T-051).
# Usage: DATABASE_URL_DIRECT=postgres://... ./bench/perf.sh

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_FILE="$ROOT_DIR/bench/RESULTS.md"

if [ -z "${DATABASE_URL_DIRECT:-}" ]; then
  echo "Set DATABASE_URL_DIRECT to run live pgbench comparison." >&2
  exit 1
fi

if ! command -v pgbench >/dev/null 2>&1; then
  echo "pgbench not installed; install postgresql-client to run perf benchmark." >&2
  exit 1
fi

echo "Running direct pgbench baseline..."
DIRECT_OUT=$(pgbench -c 4 -j 2 -T 15 -M prepared "$DATABASE_URL_DIRECT" 2>&1)

echo "Direct pgbench complete. Save results to $OUT_FILE."
cat > "$OUT_FILE" <<EOF
# DAIS Performance Benchmark Results (T-051)

## Direct PostgreSQL Baseline (\`pgbench -c 4 -j 2 -T 15 -M prepared\`)

\`\`\`
$DIRECT_OUT
\`\`\`
EOF
cat "$OUT_FILE"
