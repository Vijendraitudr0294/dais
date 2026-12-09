# Why We Built DAIS: Protecting PostgreSQL from Destructive AI Agents and Preparing for Post-Quantum Security

AI coding agents like Claude Code and Cursor have transformed how fast engineering teams ship software. They write migrations, inspect schemas, debug queries, and refactor backends in minutes.

But giving an autonomous agent direct credentials to PostgreSQL introduces a serious operational risk: **one hallucinated `TRUNCATE`, unguarded `DELETE`, or `DROP TABLE` can wipe production data in milliseconds.**

Traditional database backups don't solve this cleanly. Restoring a full database snapshot takes downtime and **overwrites all valid human work** that happened after the agent's mistake.

At the same time, security teams face a second urgent challenge highlighted across the industry—including Cloudflare's accelerated 2027 post-quantum transition target and NIST's finalized FIPS 203/204/205 standards: **classical TLS key exchanges and classical digital signatures (RSA, ECDSA, Ed25519) are vulnerable to "harvest now, decrypt later" (HNDL) interception and future signature forgery.**

To solve both problems in a single, open-source developer tool, we built **DAIS (Digital Asset Immune System)** in Rust (`MIT OR Apache-2.0`).

---

## 1. DAIS Immune: Stopping Destructive AI Operations Before They Hit Postgres

DAIS sits as an async PostgreSQL wire-protocol proxy between your AI agents and your database (Neon, Supabase, AWS RDS/Aurora, or self-hosted PostgreSQL):

- **Deterministic SQL Firewall (`pg_query` + Cedar Policies):** Every query is parsed into a PostgreSQL AST before reaching the database. `TRUNCATE` and `DELETE` without `WHERE` are blocked; mass writes are held for human approval; `DROP TABLE` is soft-quarantined into `dais_quarantine` so tables can be restored cleanly with `dais restore-table`.
- **Hardened Against Protocol Bypasses:** Blocks `COPY ... FROM/TO PROGRAM`, arbitrary server-side `COPY` paths, Foreign Data Wrapper DDL, role/privilege escalation (`SUPERUSER`, `REPLICATION`, `BYPASSRLS`), and agent replication commands.
- **Human-Only Approvals (Never Agent-Controlled):** Approval summaries are generated strictly from the parsed SQL AST—never from agent-supplied descriptions—and bound cryptographically to the exact operation, parameters, policy digest, schema fingerprint, and expiration.
- **Encrypted Row Capture & Conflict-Aware Selective Undo:** Database triggers capture row before-images into an **AES-256-GCM** encrypted S3-compatible vault. If an agent corrupts 50 rows, `dais undo` previews and selectively restores only those rows—preserving newer human edits and flagging conflicts instead of blindly clobbering data.
- **Read/Request-Only MCP & Shell Hooks:** Includes shell-command hooks for Claude Code, Cursor, and Antigravity (with an OSV-backed package-install gate), plus a stdio MCP server exposing only `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions`. Agents can never approve, undo, kill, or alter policy.

---

## 2. DAIS Quantum (`v0.2.0-beta`): Post-Quantum Protection & Discovery

Rather than waiting years for full infrastructure rewrites, DAIS `v0.2.0-beta` adds post-quantum protection and migration tooling directly into the same binary:

- **Hybrid Post-Quantum TLS (`X25519MLKEM768`):** Powered by `rustls` + `aws-lc-rs`, with `observe`, `compatible`, and `strict` enforcement modes that verify `negotiated_key_exchange_group()`, disable 0-RTT, and reject classical fallback in strict mode before credentials or SQL are transmitted.
- **Hybrid Audit Receipts (`Ed25519 + ML-DSA-65`):** Every firewall and recovery decision produces a tamper-evident, hash-chained receipt dual-signed with classical `Ed25519` and NIST FIPS 204 `ML-DSA-65`, while anchoring historical v0.1 chains into v2 checkpoints without modifying old records.
- **Offline PQC Scanner & CycloneDX CBOM:** Run `dais scan --pqc` locally across Rust, Python, JS/TS, PEM certificates, TLS/JWT configs, and lockfiles to detect RSA/ECC/Ed25519 exposure, export a standard **CycloneDX 1.6 CBOM** (`dais cbom generate`), and score HNDL urgency (`dais risk assess`).
- **Controlled Migration Engine:** `dais migrate plan | dry-run | apply | verify` previews PQC config upgrades, enforces human approval before applying, and blocks silent rollbacks to vulnerable classical cryptography.

---

## 3. Verified & Safe to Try in 60 Seconds

- **Shadow Mode by Default:** `dais init` auto-detects Neon, Supabase, RDS, or local Postgres and starts in non-blocking `shadow` mode so you can observe what would be blocked or held before turning on `enforce`.
- **Tested End-to-End:**
  - `168` workspace unit & adversarial security tests passing (`0` failed, `cargo clippy -- -D warnings` clean).
  - `10/10` incident-replay scenarios blocked or recovered (`./bench/run.sh`).
  - Benchmarked live against **Neon PostgreSQL 17.12** (`0` failed transactions, `0.5%` CPU, `13.0 MiB` RSS).

*(Note: Implementing FIPS 203/204 algorithms provides algorithmic alignment and does not constitute FIPS 140-3 module certification; third-party cryptographic review and live cloud endpoint PQC negotiation tests are tracked openly in `docs/V0_2_COMPATIBILITY.md`.)*

---

## Try It, Star It, or Join the 30-Day Pilot

DAIS is free and open source under **`MIT OR Apache-2.0`**, with prebuilt signed Linux & macOS binaries + CycloneDX SBOMs live now:

- **GitHub Repository:** https://github.com/Vijendraitudr0294/dais
- **Signed Release (`v0.2.0-beta`):** https://github.com/Vijendraitudr0294/dais/releases/tag/v0.2.0-beta

We're looking for **10 engineering teams** for our 30-day design partner pilot and open-source contributors interested in Rust, PostgreSQL, and post-quantum security. Comment below or reach out if you'd like to try DAIS on your stack!
