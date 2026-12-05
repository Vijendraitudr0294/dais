# DAIS — Digital Asset Immune System

**Status:** pre-alpha (v0.1)

DAIS is an open-source **delete firewall and selective undo layer** for AI coding agents on PostgreSQL. It sits between agents and your database as a Rust proxy that classifies every statement (`pg_query`), blocks or holds destructive operations for human approval (`cedar-policy`), captures row before-images into an encrypted write-once S3/MinIO vault (`AES-256-GCM` + Object Lock), performs conflict-aware column-level undo without wiping later human work, and signs hash-chained Ed25519 receipts for every decision.

## Quick Start (< 10 minutes)

### 1. Install or build `dais`

```bash
cargo install --path crates/dais-cli
# or via npm wrapper (macOS arm64/x64, Linux x64):
npx dais-cli init
```

### 2. Initialize your project (starts in safe Shadow Mode)

```bash
export DATABASE_URL_DIRECT="postgres://user:pass@db.example.supabase.co:5432/postgres"
dais init --project my-app --env production --install-triggers
```

`dais init` detects your PostgreSQL provider (Supabase, Neon, RDS, or local Postgres), installs `dais_capture` triggers, writes `.dais.yaml` in `mode: shadow`, and configures:
- `.mcp.json` (`dais mcp` — strictly `request_approval`, `check_status`, `why_blocked`, `list_recent_actions`)
- `.claude/settings.json` (`dais hook check --claude`)
- `.cursor/hooks.json` (`dais hook check --cursor`)
- `.agents/hooks.json` (`dais hook check --antigravity`)

### 3. Scan for leaked direct DB credentials & check backups

```bash
dais scan --backups neon   # or supabase / rds / local
```

### 4. Operate & recover

```bash
dais history --limit 20
dais report --weekly
dais approve <approval_id>
dais reject <approval_id> --reason "outside maintenance window"
dais verify receipts.jsonl --pubkey <hex_or_b64_or_file>
dais restore-table <quarantined_name>
dais kill --all
dais lockdown on
```

## Development

```bash
docker compose up -d          # Local Postgres 16 + MinIO
cargo build --workspace
cargo test --workspace
cargo clippy --workspace -- -D warnings
cargo fmt --all
./bench/run.sh                # Incident-replay benchmark
```

## Documentation

- [Product Requirements (PRD.md)](PRD.md)
- [Architecture (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Task List (TASKS.md)](TASKS.md)
- [Contributing (CONTRIBUTING.md)](CONTRIBUTING.md)
- [Security Policy (SECURITY.md)](SECURITY.md)
- [License (Apache-2.0)](LICENSE)
