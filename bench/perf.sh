#!/usr/bin/env bash
set -euo pipefail

# Performance benchmark comparing direct PostgreSQL vs DAIS proxy (T-051).
# Usage: DATABASE_URL_DIRECT=postgres://... ./bench/perf.sh
# Or store DATABASE_URL_DIRECT in a gitignored .env file.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_FILE="$ROOT_DIR/bench/RESULTS.md"

if [ -z "${DATABASE_URL_DIRECT:-}" ] && [ -f "$ROOT_DIR/.env" ]; then
  set -a
  # shellcheck disable=SC1091
  . "$ROOT_DIR/.env"
  set +a
fi

if [ -z "${DATABASE_URL_DIRECT:-}" ]; then
  echo "Set DATABASE_URL_DIRECT to run live pgbench comparison." >&2
  exit 1
fi

if ! command -v pgbench >/dev/null 2>&1; then
  echo "pgbench not installed; install postgresql-client to run perf benchmark." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
PROXY_PID=""
cleanup() {
  if [ -n "$PROXY_PID" ] && kill -0 "$PROXY_PID" 2>/dev/null; then
    kill "$PROXY_PID" 2>/dev/null || true
    wait "$PROXY_PID" 2>/dev/null || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

eval "$(
  python3 - "$DATABASE_URL_DIRECT" <<'PY'
import shlex, sys, urllib.parse
u = urllib.parse.urlparse(sys.argv[1])
host = u.hostname or "127.0.0.1"
port = u.port or 5432
db = (u.path or "/postgres").lstrip("/") or "postgres"
user = urllib.parse.unquote(u.username or "postgres")
pw = urllib.parse.unquote(u.password or "")
print(f"UPSTREAM_HOST={shlex.quote(host)}")
print(f"UPSTREAM_PORT={shlex.quote(str(port))}")
print(f"DB_NAME={shlex.quote(db)}")
print(f"DB_USER={shlex.quote(user)}")
print(f"DB_PASS={shlex.quote(pw)}")
PY
)"

echo "Running direct pgbench baseline against $UPSTREAM_HOST:$UPSTREAM_PORT..."
DIRECT_OUT=$(cd "$TMP_DIR" && pgbench -c 4 -j 2 -T 15 -M prepared -l --log-prefix="$TMP_DIR/direct" "$DATABASE_URL_DIRECT" 2>&1)

echo "Building dais-proxy benchmark server (release)..."
(cd "$ROOT_DIR" && cargo build --release -p dais-proxy --example proxy_bench_server >/dev/null)
TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
PROXY_BIN="$TARGET_DIR/release/examples/proxy_bench_server"

LISTEN_PORT="${DAIS_BENCH_PORT:-5439}"
DAIS_BENCH_LISTEN="127.0.0.1:$LISTEN_PORT" \
DAIS_BENCH_UPSTREAM_ADDR="$UPSTREAM_HOST:$UPSTREAM_PORT" \
DAIS_BENCH_UPSTREAM_HOST="$UPSTREAM_HOST" \
  "$PROXY_BIN" > "$TMP_DIR/proxy.log" 2>&1 &
PROXY_PID=$!

for _ in $(seq 1 40); do
  if grep -q "DAIS_BENCH_READY" "$TMP_DIR/proxy.log" 2>/dev/null; then
    break
  fi
  sleep 0.1
done

PROXY_URL="postgresql://${DB_USER}:${DB_PASS}@127.0.0.1:${LISTEN_PORT}/${DB_NAME}?sslmode=disable"
echo "Running pgbench through DAIS proxy (127.0.0.1:$LISTEN_PORT -> $UPSTREAM_HOST:$UPSTREAM_PORT)..."
PROXY_OUT=$(cd "$TMP_DIR" && pgbench -c 4 -j 2 -T 15 -M prepared -l --log-prefix="$TMP_DIR/proxy" "$PROXY_URL" 2>&1)

PROXY_STATS=$(ps -p "$PROXY_PID" -o %cpu=,rss= | awk '{printf "CPU: %.1f%%, RSS: %.1f MiB", $1, $2/1024}')

METRICS_TABLE=$(
  python3 - "$TMP_DIR" <<'PY'
import glob, os, sys

def stats(prefix):
    vals = []
    for path in glob.glob(os.path.join(sys.argv[1], f"{prefix}.*")):
        with open(path) as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 3:
                    try:
                        vals.append(float(parts[2]) / 1000.0)  # us -> ms
                    except ValueError:
                        pass
    vals.sort()
    if not vals:
        return (0, 0.0, 0.0, 0.0)
    def pct(p):
        idx = min(len(vals) - 1, max(0, int(round((p / 100.0) * (len(vals) - 1)))))
        return vals[idx]
    return (len(vals), pct(50), pct(95), pct(99))

dc, d50, d95, d99 = stats("direct")
pc, p50, p95, p99 = stats("proxy")
print(f"| Direct PostgreSQL (`{UPSTREAM_HOST if False else 'remote'}`) | {dc} | {d50:.2f} | {d95:.2f} | {d99:.2f} |")
print(f"| DAIS Proxy (enforce mode) | {pc} | {p50:.2f} | {p95:.2f} | {p99:.2f} |")
print(f"| **Proxy Overhead (delta)** | — | **{p50 - d50:+.2f}** | **{p95 - d95:+.2f}** | **{p99 - d99:+.2f}** |")
PY
)

cat > "$OUT_FILE" <<EOF
# DAIS Performance Benchmark Results (T-051)

- **Target:** Remote PostgreSQL (\`$UPSTREAM_HOST:$UPSTREAM_PORT\`)
- **Workload:** \`pgbench -c 4 -j 2 -T 15 -M prepared\` (TPC-B-like read/write mix, scale=1)
- **DAIS Proxy Resource Usage during load:** $PROXY_STATS

## Latency Summary (ms)

| Path | Transactions | p50 (ms) | p95 (ms) | p99 (ms) |
|---|---:|---:|---:|---:|
$METRICS_TABLE

## Direct PostgreSQL Output

\`\`\`
$DIRECT_OUT
\`\`\`

## DAIS Proxy Output (Enforce Mode)

\`\`\`
$PROXY_OUT
\`\`\`
EOF

cat "$OUT_FILE"
