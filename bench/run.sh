#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_FILE="$ROOT_DIR/bench/INCIDENT_REPLAY_RESULTS.md"

cd "$ROOT_DIR"
cargo run --quiet -p dais-undo --example incident_replay_bench > "$OUT_FILE"
cat "$OUT_FILE"
