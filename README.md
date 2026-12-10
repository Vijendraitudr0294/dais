# DAIS — Digital Asset Immune System

![DAIS Architecture](docs/assets/dais-linkedin-banner.jpg)

**Status:** `v0.3.0-alpha` (`MIT OR Apache-2.0`) — [Download Signed Releases](https://github.com/Vijendraitudr0294/dais/releases/tag/v0.3.0-alpha)

DAIS is an open-source **delete firewall, selective undo layer, and post-quantum security scanner** for AI coding agents on PostgreSQL. It sits between agents and your database as a Rust proxy (`pg_query` + `cedar-policy` + `rustls`/`aws-lc-rs` `X25519MLKEM768`), captures row before-images into an encrypted write-once vault (`AES-256-GCM`), performs conflict-aware selective undo, signs hybrid `Ed25519 + ML-DSA-65` receipts, and scans repositories for quantum-vulnerable cryptography (`dais scan --pqc`, CycloneDX CBOM, HNDL risk scoring).

## Quick Start (< 10 minutes)

### 0. Instant PQC & Secret Scan (Zero DB Setup)

```bash
dais scan --pqc .
dais scan --pqc . --format sarif > dais-pqc.sarif
dais cbom generate --format cyclonedx
```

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

### 4. Operate, proxy & recover

```bash
dais proxy start --listen 127.0.0.1:5433 --upstream 127.0.0.1:5432 --policy .dais.yaml
dais dashboard                     # Interactive Security Center (RBAC + CSRF)
dais history --limit 20
dais report --weekly
dais approve <approval_id>
dais reject <approval_id> --reason "outside maintenance window"
dais verify receipts.jsonl --pubkey <hex_or_b64_or_file>
dais verify receipts.jsonl --require-hybrid --pubkey <ed25519_pub> --mldsa-pubkey <mldsa65_pub>
dais restore-table <quarantined_name>
dais kill --all
dais lockdown on
```

## Capabilities (`v0.2` + `v0.3` P0 Core Controls)

- **Delete Firewall & Recovery:** `pg_query` AST classification, `cedar-policy` evaluation, `dais proxy start` with inbound/outbound TLS (`X25519MLKEM768`), Prometheus `/metrics`, alerting hooks, encrypted `AES-256-GCM` write-once vault with live `AwsKmsBackend` (`aws-sdk-kms`), and conflict-aware selective undo.
- **Post-Quantum Security & CI:** `dais scan --pqc` (Rust, Python, JS/TS, Go, Java, C/C++, Docker, Kubernetes), SARIF 2.1.0 export + reusable GitHub Action (`.github/actions/dais-scan/action.yml`), CycloneDX CBOM, HNDL risk scoring, and `dais verify --require-hybrid` (`Ed25519 + ML-DSA-65`).
- **v0.3 P0 Core Controls:** Workload identity & bounded sessions + `ActionEnvelope` state machine (`dais-core`), pinned MCP enforcement gateway (`dais-mcp`), atomic cumulative blast-radius budgets (`dais-policy`), and DB DLP / sensitive-field masking (`dais-classify`).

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

- [Master Roadmap v1.0 (docs/DAIS_MASTER_ROADMAP_V1_0.md)](docs/DAIS_MASTER_ROADMAP_V1_0.md)
- [Phase 0 Baseline Audit (docs/audit/baseline.md)](docs/audit/baseline.md)
- [Product Requirements (PRD.md)](PRD.md)
- [Architecture (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Task List (TASKS.md)](TASKS.md)
- [Contributing (CONTRIBUTING.md)](CONTRIBUTING.md)
- [Security Policy (SECURITY.md)](SECURITY.md)
- [License (Apache-2.0)](LICENSE)
