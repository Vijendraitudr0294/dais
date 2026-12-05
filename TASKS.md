# TASKS.md: DAIS v0.1 step-by-step build list

**Status values:** `next` · `in progress` · `done` · `blocked` · `todo`
Only one task should be `next` at a time. Feature IDs (F-xx) point to `PRD.md` section 7.1. Every task is done only when its "Done when" check passes **and** `cargo build`, `cargo test`, `cargo clippy -D warnings` and `cargo fmt` pass (see `AGENTS.md`).

---

## Phase 0: Setup and discovery (weeks 1–2)

| ID | Task | Features | Done when | Status |
|---|---|---|---|---|
| T-000 | Install Git on the founder's machine and create the repository (local first; GitHub private repo) | — | `git status` works in `dais/`; first commit contains these docs | done |
| T-001 | Add `LICENSE` (Apache-2.0 full text), `README.md` (one-paragraph description + status "pre-alpha"), `.gitignore` (Rust, Node, env files) | — | Files present; README links to PRD | done |
| T-002 | Create the Rust workspace with empty crates listed in `ARCHITECTURE.md` section 2 | — | `cargo build --workspace` succeeds | done |
| T-003 | `docker-compose.yml` with Postgres 16 and MinIO (object lock enabled bucket) for local development | — | `docker compose up -d` starts both; a script creates the bucket | done |
| T-004 | CI: GitHub Actions running build, test, clippy, fmt, `cargo-deny` (licence allowlist from `AGENTS.md`) | — | CI green on an empty workspace | done |
| T-005 | Founder: 30+ interviews and 10 design partners (not a coding task; track results in `PROGRESS.md`) | — | Day-30 check recorded (PRD section 8) | todo |
| T-006 | Write the destructive-operation policy list and 10 incident-replay scenarios as plain SQL / shell scripts in `bench/scenarios/` | F-03 | Scenarios run against local Postgres and reproduce the damage | done |

## Phase 1: Core build (weeks 3–7)

| ID | Task | Features | Done when | Status |
|---|---|---|---|---|
| T-010 | `dais-core`: shared types (`Decision`, `ChangeRecord`, `Receipt`, config structs) + `.dais.yaml` loader with validation | F-25 | Unit tests load the example config from ARCHITECTURE §5; invalid config gives a clear error | done |
| T-011 | `dais-proxy`: pass-through Postgres proxy (simple + extended query protocol, TLS to upstream) | F-01 | `psql` and a Node / Python app work through the proxy unchanged; pgbench runs | done |
| T-012 | `dais-classify`: parse with `pg_query`; output kind, tables, has_where, functions, DDL type | F-02 | Tests cover SELECT/INSERT/UPDATE/DELETE/TRUNCATE/DROP/ALTER/DO/function calls; fuzz target added | done |
| T-013 | Row estimate for UPDATE/DELETE via `EXPLAIN` (no execution) | F-02, F-03 | Estimates returned for scenario queries | done |
| T-014 | `dais-policy`: compile `.dais.yaml` rules to Cedar; evaluate allow / hold / block / quarantine | F-03, F-06 | Each default rule has a passing test; unknown function writes → hold in production | done |
| T-015 | Wire classifier + policy into proxy; block returns a clear Postgres error with rule id | F-03 | Scenarios: TRUNCATE and DELETE-without-WHERE blocked through the proxy | done |
| T-016 | Shadow mode: decisions logged as `would_block` / `would_hold`, nothing blocked | F-09 | Same scenarios pass through in shadow mode with log entries | done |
| T-017 | Production detector and read-only-by-default for agent identities | F-06, F-10 | Agent identity can't write in production without a rule; test proves it | done |
| T-018 | Session tagging: `SET LOCAL dais.session / dais.agent / dais.decision` inside each forwarded transaction | F-11 | Triggers (next task) see the values; works behind PgBouncer in transaction mode | done |
| T-019 | `dais-capture`: install / uninstall triggers on protected tables; `dais_capture.changes` table per ARCHITECTURE §4.1 | F-11 | Insert/update/delete and FK cascades all produce change records with tags | done |
| T-020 | Protect `dais_*` schemas: proxy blocks DDL/DML on them from agent sessions | F-11 | Test: agent can't drop triggers or edit capture table through proxy | done |
| T-021 | Dry-run preview: run held write in a transaction, collect per-table row counts, roll back | F-04 | Counts match reality on scenarios; nothing persists after dry-run | done |
| T-022 | Soft DROP: rewrite `DROP TABLE` to move into `dais_quarantine` with timestamped name; `dais restore-table` | F-05 | Dropped table restored intact with data and indexes | done |
| T-023 | `dais-vault`: envelope encryption (AES-256-GCM), batch format per ARCHITECTURE §4.2, local key file for dev, KMS interface | F-13 | Round-trip tests; tampered batch fails to decrypt; AAD binding tested | done |
| T-024 | Shipper: move capture records to MinIO / S3 with object lock; delete local rows after confirmation; retry when vault is down | F-12 | Records appear in vault; object can't be deleted before retention; vault outage test passes | done |
| T-025 | `dais-undo`: build inverse operations for a session / table / time window / rows | F-14 | Property test: random agent changes → undo → database equals pre-agent state (no human changes) | done |
| T-026 | Conflict detection and column-level merge; per-row decisions; preview output | F-15 | Property test with interleaved human changes: human changes always preserved; conflicts reported | done |
| T-027 | Apply undo in one transaction with FK ordering, batching, checksum verification | F-14 | Replit-style and PocketOS-style scenarios fully recovered | done |
| T-028 | Edge cases from PRD §7.5 (#1–#12): implement or refuse with clear message; one test each | F-02, F-11, F-14 | 12 tests pass | done |

## Phase 2: Trust and tooling (weeks 7–11)

| ID | Task | Features | Done when | Status |
|---|---|---|---|---|
| T-030 | `dais-receipts`: canonical JSON, hash chain, Ed25519 signing, `dais verify` | F-16 | Verify passes on a good chain; any edited / removed receipt detected | done |
| T-031 | Receipts written for every decision and undo; shipped to vault | F-16 | End-to-end scenario produces a verifiable chain in the vault | done |
| T-032 | Deterministic plain-English summaries from parsed SQL | F-18 | Snapshot tests for 20 statement types | done |
| T-033 | `dais-approvals`: pending queue; `dais approve` / `dais reject`; timeout → reject | F-17 | Held statement proceeds only after approval; rejected returns reason | done |
| T-034 | Slack approvals via webhook with buttons (signed callback) | F-17 | Approve / reject from Slack works; forged callback rejected | done |
| T-035 | Kill switch (`dais kill <agent>` / `--all`) and Emergency Lockdown (`dais lockdown on/off`) | F-07, F-08 | Sessions terminated; writes and DDL refused during lockdown; receipts written | done |
| T-036 | `dais hook check` for shell commands + Claude Code `PreToolUse` hook template | F-19 | `rm -rf /`-style, `terraform destroy`, `kubectl delete`, `dropdb`, force-push to main held in Claude Code | done |
| T-037 | Cursor hook template and Antigravity integration (check current docs first; record findings in ARCHITECTURE §8) | F-19 | Same commands held in Cursor; Antigravity status documented | done |
| T-038 | `dais-mcp`: MCP server (stdio) with `request_approval`, `check_status`, `why_blocked`, `list_recent_actions` only | F-22 | Works from Claude Code and Cursor; test asserts no approve/undo/kill/policy tools exist | done |
| T-039 | Claude Code skill + generic agent instructions (cooperate, don't retry blocked actions) | F-23 | Manual test: agent requests approval instead of retrying | done |
| T-040 | `dais-scan`: credential warning (direct DB URLs, cloud tokens in workspace) + backup health check | F-20, F-21 | Planted fake tokens detected; backup check reports status for Supabase / Neon / RDS where APIs allow | done |
| T-041 | `dais init`: detect database type, choose tables, install triggers, write `.dais.yaml`, configure hooks + MCP, start in shadow mode | F-24 | Fresh Supabase project protected in under 10 minutes following README | done |
| T-042 | Production policy changes require approval; proxy keeps last approved policy | F-25 | Editing `.dais.yaml` doesn't change production behaviour until approved | done |
| T-043 | `dais history` and `dais report --weekly` | F-26 | Report shows blocked / held / approved / undone counts | done |
| T-044 | `dais-log`: decision log lines per ARCHITECTURE §4.4 | F-27 | Every decision produces one line; no row values or secrets | done |
| T-045 | npm wrapper `npx dais init` downloads the right binary | F-24 | Works on macOS (arm64, x64) and Linux (x64) | done |
| T-046 | **Stretch:** malicious package gate in shell hook (OSV / OpenSSF malicious data; nonexistent package check) | F-28 | Known-malicious test package blocked; nonexistent name held | done |

## Phase 3: Benchmark, pilot and launch (weeks 9–13)

| ID | Task | Features | Done when | Status |
|---|---|---|---|---|
| T-050 | `bench/run.sh`: incident-replay benchmark over all scenarios; report blocked / recovered / time to undo | — | 100% blocked or recovered; results saved as markdown | done |
| T-051 | Performance benchmark (pgbench + realistic workload) with and without proxy; publish p50/p95/p99, CPU, memory | — | Numbers recorded in `bench/RESULTS.md` | in progress |
| T-052 | Security self-test: bypass attempts from master plan section 15 (direct DB access, policy edit, vault delete, forged receipt) | — | Each attempt fails or is detected; results recorded | done |
| T-053 | Signed release binaries (Sigstore) + SBOM | — | Release artifacts verify | done |
| T-054 | Docs: README quick start, `CONTRIBUTING.md`, `SECURITY.md`, CLA Assistant setup, 20+ good-first-issues | — | A new contributor can build and run tests from docs alone | done |
| T-055 | Design partner pilot: shadow → enforce → undo; weekly feedback logged in `PROGRESS.md` | — | 7 of 10 partners keep it on after 30 days | todo |
| T-056 | Public launch: repo public, Show HN, Product Hunt, Supabase integration submitted, benchmark post | — | Launch done; metrics tracked | todo |

---

## Later (not v0.1, don't build now)

Hosted cloud and team server (AGPL), SSO / RBAC, WhatsApp approvals, SaaS undo adapters, logical decoding, credential brokering, PII masking, data access budget, inference models, honeytokens, post-quantum TLS, Windows support. See master plan V6.
