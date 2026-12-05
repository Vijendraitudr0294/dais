# DAIS v0.1.0 Launch & Design Partner Playbook (`T-055`, `T-056`)

This document holds the ready-to-paste launch copy and operational checklist for the DAIS v0.1.0 public launch (`T-056`) and 30-day design partner pilot (`T-055`).

---

## 1. Pre-Launch Status

- **Repository:** `https://github.com/Vijendraitudr0294/dais` (Apache-2.0)
- **Incident-Replay Benchmark (`T-050`):** `10/10` scenarios passed ([`bench/INCIDENT_REPLAY_RESULTS.md`](../bench/INCIDENT_REPLAY_RESULTS.md))
- **Live Postgres Benchmark (`T-051`):** `0` failed transactions against Neon PostgreSQL 17.12, `0.5%` CPU, `13.0 MiB` RSS ([`bench/RESULTS.md`](../bench/RESULTS.md))
- **Security Self-Test (`T-052`):** `6/6` tests passing (`cargo test -p dais-undo --test security_self_test`)
- **Release Pipeline (`T-053`):** Tagging `v*` triggers [`.github/workflows/release.yml`](../.github/workflows/release.yml) (Linux/macOS tarballs, Sigstore `cosign` keyless OIDC signatures, CycloneDX SBOM)
- **Contributor & Security Docs (`T-054`):** [`README.md`](../README.md), [`CONTRIBUTING.md`](../CONTRIBUTING.md), [`SECURITY.md`](../SECURITY.md)

---

## 2. Launch Checklist (`T-056`)

1. **Tag & Publish Release Binaries:**
   ```bash
   git tag -a v0.1.0 -m "DAIS v0.1.0"
   git push origin v0.1.0
   ```
   Wait for `.github/workflows/release.yml` to finish publishing the signed tarballs and SBOM on GitHub Releases.
2. **Publish npm Wrapper (optional for `npx dais init`):**
   ```bash
   cd packages/dais-cli
   npm login
   npm run build
   npm test
   npm publish --access public
   ```
3. **Make Repository Public:** GitHub → Repository Settings → Danger Zone → Change visibility to Public.
4. **Submit Announcements:** Paste the copy below to Show HN, Product Hunt, and Supabase Integrations.

---

## 3. Show HN Copy

**Title:**
```text
Show HN: DAIS – Open-source delete firewall and selective undo for AI agents on Postgres
```

**Body:**
```text
Hi HN,

I built DAIS (Apache-2.0, Rust), a delete firewall, encrypted row-capture vault, and selective undo layer for AI coding agents working against PostgreSQL.

Why: Giving Claude Code, Cursor, or custom MCP agents direct access to Postgres makes one bad `TRUNCATE`, `DELETE` without `WHERE`, or `DROP TABLE` irreversible—and backups usually restore the entire database rather than undoing just the agent's mistake.

How DAIS works:
- Wire-protocol proxy in Rust (`pg_query` AST parser + Cedar policies) that classifies every statement before it hits Postgres.
- Destructive rules: blocks `TRUNCATE` and unguarded `DELETE`s, holds mass writes for human approval, soft-quarantines `DROP TABLE` into `dais_quarantine` (`dais restore-table`), and keeps agents read-only in production unless explicitly allowed.
- Row before-image capture + selective undo: database triggers capture before-images into an encrypted (AES-256-GCM) S3-compatible vault, and `dais undo` replays conflict-aware selective rollbacks.
- Tamper-evident audit trail: every decision gets an Ed25519-signed, SHA-256 hash-chained receipt (`dais verify`).
- Human-only control plane: plain-English approval summaries generated strictly from the parsed SQL AST (never from agent-supplied text), Slack/CLI approvals, kill switch (`dais kill`), and emergency lockdown (`dais lockdown`).
- Agent integrations: shell-command hooks for Claude Code, Cursor, and Antigravity (including an OSV-backed package install gate), plus a stdio MCP server that only exposes `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions`—agents can never approve, undo, or alter policy.

Getting started safely:
`dais init` detects Neon, Supabase, RDS, or local Postgres and defaults to `shadow` mode (logs what would be blocked/held without breaking workflows) before you switch to `enforce`.

Benchmark highlights:
- 10/10 incident-replay scenarios blocked or recovered (`./bench/run.sh`).
- Tested against live Neon PostgreSQL 17.12 with `pgbench`: 0 failed transactions, 0.5% CPU, 13.0 MiB RSS (`./bench/perf.sh`).

Repo: https://github.com/Vijendraitudr0294/dais

I'd love feedback on the threat model, Cedar policy defaults, and Postgres wire-protocol edge cases.
```

---

## 4. Product Hunt Copy

**Name:**
```text
DAIS
```

**Tagline:**
```text
Delete firewall and selective undo for AI agents on Postgres
```

**Description:**
```text
DAIS sits between your AI coding agents (Claude Code, Cursor, Antigravity, MCP clients) and PostgreSQL. It parses every SQL statement at the wire protocol level, blocks or holds destructive queries for human approval, captures row before-images into an encrypted vault, lets you selectively undo bad agent writes, and signs an Ed25519 receipt for every decision. Starts in non-blocking shadow mode with `dais init`.
```

**Maker First Comment:**
```text
Hey Product Hunt!

AI agents are great at shipping migrations and queries fast—until one `DROP TABLE`, `TRUNCATE`, or unguarded `DELETE` wipes real data.

We built DAIS (open-source, Apache-2.0, written in Rust) as an immune system between AI agents and PostgreSQL:

1. Delete Firewall & Soft Quarantine: Blocks `TRUNCATE` and `DELETE` without `WHERE`, holds mass writes for approval, and quarantines `DROP TABLE` so tables can be restored with `dais restore-table`.
2. Encrypted Capture & Selective Undo: Captures row before-images into an AES-256-GCM vault and lets you selectively undo only what broke—without a full DB restore.
3. Human-Only Approvals & Signed Receipts: Approvals show plain-English summaries generated strictly from the SQL AST (plus Slack/CLI workflows and a `dais kill` / `dais lockdown` switch), and every decision is signed with Ed25519.
4. Built for Agent Workflows: Shell hooks for Claude Code, Cursor, and Antigravity + a strictly read/request-only MCP server (`request_approval`, `check_status`, `why_blocked`, `list_recent_actions`).

Try it safely in shadow mode with `dais init` (supports Supabase, Neon, RDS, and local Postgres):
https://github.com/Vijendraitudr0294/dais

Looking for 10 design partners for our 30-day pilot—happy to answer any questions!
```

---

## 5. Supabase Integration Submission Copy

**Integration Name:**
```text
DAIS (Delete Firewall & Selective Undo for AI Agents)
```

**Short Description:**
```text
Open-source PostgreSQL delete firewall, encrypted before-image capture, and selective undo layer for AI coding agents.
```

**Detailed Description:**
```text
DAIS protects Supabase PostgreSQL databases when teams use AI coding agents (Claude Code, Cursor, Antigravity, or custom MCP clients).

- Wire-Protocol Firewall: Parses SQL via `pg_query` and enforces Cedar policies before queries reach Supabase—blocking `TRUNCATE` and unguarded `DELETE`s, holding mass writes for human approval, and soft-quarantining `DROP TABLE`.
- Row-Level Selective Undo: Captures before-images via PostgreSQL triggers into an AES-256-GCM encrypted S3-compatible vault so teams can selectively undo an agent's bad write without restoring the entire Supabase database.
- Signed Audit Receipts: Every firewall decision is logged with an Ed25519-signed, hash-chained receipt (`dais verify`).
- Zero-Risk Rollout: `dais init` auto-detects Supabase connection strings, checks backup/PITR readiness (`dais scan`), and starts in `shadow` mode before moving to `enforce`.
- Agent Hooks & Read-Only MCP: Includes shell-command hooks and a stdio MCP server exposing only `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions`.
```

**Setup Snippet:**
```bash
cargo install --git https://github.com/Vijendraitudr0294/dais dais-cli
export DATABASE_URL="postgresql://postgres:<password>@db.<project-ref>.supabase.co:5432/postgres?sslmode=require"
dais init
dais scan
```

---

## 6. 30-Day Design Partner Pilot (`T-055`)

- **Goal:** Onboard 10 teams; keep at least 7 active after 30 days (`shadow` → `enforce` → `undo`).
- **Onboarding steps per partner:**
  1. Run `dais init` (starts in `shadow` mode).
  2. Run `dais scan` to audit workspace secrets and DB backup readiness.
  3. Enable Claude Code / Cursor / Antigravity hooks and `.mcp.json`.
  4. Review weekly `dais report --weekly` output and switch to `enforce` mode.
  5. Log weekly partner feedback under `PROGRESS.md`.
