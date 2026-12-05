# PRD: DAIS v0.1 — Delete Firewall and Undo for AI Agents on PostgreSQL

| | |
|---|---|
| **Product** | Digital Asset Immune System (DAIS), first product |
| **Scope** | v0.1 only: Recovery DNA + AI DNA + Trust DNA for PostgreSQL |
| **PRD type** | Full PRD (security product, built by several AI coding tools, needs exact requirements) |
| **Version** | 1.0 |
| **Last updated** | 5 December 2026 |
| **Status** | Draft. Not validated with customers yet |
| **Source plans** | `../reports/Digital Asset Immune System master plan V6.md` (sections 11, 13, 14, 15, 16, 69, 71–76) |

> **For AI coding tools:** read `AGENTS.md` first, then this file, then `ARCHITECTURE.md`, `TASKS.md` and `PROGRESS.md`. Build only what this PRD lists as in scope. If something isn't here, it's out of scope for v0.1.

---

## 1. Summary

DAIS v0.1 is an open-source safety layer that sits between AI coding agents (Claude Code, Cursor, Codex, Antigravity) and a production PostgreSQL database. It stops destructive actions before they run, keeps an encrypted copy of every row an agent changes in a vault the agent can't reach, and lets a human undo exactly what the agent did without wiping later human work. Every decision gets a signed receipt that anyone can verify.

Why it matters: AI agents have already deleted production databases (Replit, July 2025; PocketOS, April 2026). Big vendors sell this kind of control and recovery only to large enterprises. Small teams have nothing simple, cheap and trustworthy.

---

## 2. Contacts

| Role | Who | Involvement |
|---|---|---|
| Product owner / founder | *(fill in)* | Final decisions on scope, pricing, licence |
| Lead systems engineer (Rust / Postgres) | *(to hire or fill in)* | Proxy, capture, undo engine |
| Engineer (full-stack) | *(to hire or fill in)* | CLI, MCP server, hooks, Slack, packaging |
| Design partners | 10 teams (to recruit, see section 8) | Weekly feedback during pilot |
| AI coding tools | Claude Code, Codex, Antigravity | Write code from this PRD and `TASKS.md`; must follow `AGENTS.md` |

---

## 3. Background

**What changed:** AI coding agents now run commands against real databases and cloud accounts. When they're wrong, they're wrong fast.

| Date | Incident | Lesson |
|---|---|---|
| Jul 2025 | Replit's agent deleted SaaStr's production database during a code freeze | A freeze must be enforced outside the model |
| Feb 2026 | Claude Code reportedly ran `terraform destroy` on production (DataTalks.Club) | Shell commands need guarding, not just SQL |
| Apr 2026 | A coding agent at PocketOS used an over-permissioned token and deleted the production volume and its backups | A backup the agent can reach is not a backup |

**How others handle it today:**

| Who | What they do | Gap for small teams |
|---|---|---|
| Rubrik Agent Rewind | Enterprise rollback through big integrators | Enterprise price and sales process |
| Akeyless, Permit.io | Block or approve agent actions | No undo; approvals often enterprise-only |
| eterdb (open source) | Dependency-aware undo of single transactions | Patched Postgres engine; won't run on Supabase / Neon / RDS |
| pg_brakes, pgbrake (open source) | Proxy / MCP with approvals and per-write undo | One write at a time; no session undo, no encrypted vault, tiny projects |
| Neon, Supabase | Snapshots / point-in-time restore | Restores the whole database, losing human work since |

**Why now:** agent adoption is high, incidents are public, and no funded company owns this for developers and small teams. The window is probably 12–24 months.

---

## 4. Objective

**Primary objective (one metric):**

> Enable small software teams running AI agents against production PostgreSQL to **stop and undo destructive agent actions**, resulting in **100% of replayed incidents blocked or fully recovered** in our public benchmark and **20 paying teams within 3 months of public launch**.

| Metric | Target | How measured |
|---|---|---|
| Replayed incidents blocked or fully recovered | 100% of the test suite | Incident-replay benchmark in CI |
| Time to undo one agent session | Under 1 minute (typical session) | Benchmark |
| Extra latency on normal queries | Small enough that design partners keep it on; publish p50 / p95 / p99 | pgbench + realistic workload |
| Design partners still using it after 30 days | 7 of 10 | Pilot tracking |
| Paying teams 3 months after launch | 20 | Billing |
| False blocks per team per week | Falling week on week | Decision log |

**Strategic fit:** this is the core of the three proprietary engines (Recovery first). Everything else in the master plan builds on it.

---

## 5. Market segments

| Segment | Problem they have | Job they hire DAIS for | Priority |
|---|---|---|---|
| **Small SaaS teams (2–30 engineers) using AI agents on production Postgres** (Supabase, Neon, RDS, self-hosted) | One bad agent command can destroy customer data; backups restore everything, losing other work | "Let my agents work fast without fear of losing data" | **Primary** |
| **Software agencies building client apps with AI tools** | They're blamed when an agent damages a client's data; need proof of what changed | "Protect client databases and show clients exactly what our agents did" | Secondary |
| **Indian startups handling personal data** | DPDP obligations from 13 May 2027; need evidence of security safeguards | "Show auditors that automated changes are controlled and recorded" | Secondary |

Size: no reliable count of teams running agents on production Postgres exists. Validating this is part of the day-30 check (section 8).

---

## 6. Value propositions

| Segment | Jobs | Pains removed | Gains |
|---|---|---|---|
| Small SaaS teams | Ship faster with agents | Data loss, full restores, late-night recovery | One-click undo of just the agent's changes; shadow mode shows risk before blocking |
| Agencies | Deliver client work safely | Blame and disputes after incidents | Signed receipts per action; client reports (later) |
| Indian startups | Meet DPDP | Manual evidence gathering | Tamper-evident record of every automated change |

**Value curve (where we differ):**

| Factor | Enterprise vendors | Open-source tools (pg_brakes, eterdb) | DAIS v0.1 |
|---|---|---|---|
| Price for small teams | High | Free | Free core; $19 / $99 hosted |
| Works on managed Postgres | Varies | pg_brakes yes, eterdb no | **Yes** |
| Undo scope | Snapshot / SaaS | One write / one transaction | **Whole agent session, table, time window or row** |
| Keeps later human changes | Rubrik claims for SaaS | Refuses on conflict | **Column-level conflict check and merge** |
| Vault outside agent reach, encrypted | Backup platforms | No | **Yes** |
| Verifiable receipts | Varies | Partial | **Signed, hash-chained, offline verify** |
| Shell-command guard | Some | No | **Yes** |
| Setup time | Weeks | Hours | **Minutes (one command)** |

---

## 7. Solution

### 7.1 Feature list (v0.1)

Every feature has an ID used in `TASKS.md` and in commit messages.

| ID | Feature | Requirement | Priority |
|---|---|---|---|
| **F-01** | Postgres proxy | Speaks the Postgres wire protocol; apps and agents connect to it instead of the database; forwards reads with minimal delay | P0 |
| **F-02** | Statement classifier | Parses every statement (libpg_query); classifies as safe / approve / block / quarantine | P0 |
| **F-03** | Delete Firewall policies | Default rules: block `TRUNCATE`, `DELETE`/`UPDATE` without `WHERE`, `DROP DATABASE`; hold `DROP TABLE`, `ALTER TABLE … DROP COLUMN`, and writes above a row threshold (default 100 rows) | P0 |
| **F-04** | Dry-run preview | For held writes: run inside a transaction, count affected rows per table, roll back, show the result | P0 |
| **F-05** | Soft DROP | `DROP TABLE x` becomes `ALTER TABLE x SET SCHEMA dais_quarantine` with a timestamped name; kept 7 days locally | P0 |
| **F-06** | Read-only by default for agents | Agent identities get read-only unless a policy allows writes | P0 |
| **F-07** | Agent Kill Switch | `dais kill <agent>` / `dais kill --all`: terminate sessions, refuse new ones | P0 |
| **F-08** | Emergency Lockdown | `dais lockdown on/off`: block all writes and DDL through the proxy; hooks block destroy commands | P0 |
| **F-09** | Shadow Mode | Per environment: log what *would* be blocked or held; block nothing | P0 |
| **F-10** | Production detector | Marks a connection as production by config, host pattern or size; production gets strict defaults | P0 |
| **F-11** | Row capture | Triggers on protected tables record before/after row images (including cascades), tagged with session, agent and decision ID | P0 |
| **F-12** | Immutable Recovery Vault | Capture records shipped in batches to S3-compatible storage with object lock (write-once); separate credentials the agent never has | P0 |
| **F-13** | Checkpoint encryption | AES-256-GCM per batch; data key wrapped by cloud KMS or a local key file (dev only) | P0 |
| **F-14** | Selective Undo | Undo by agent session, table, time window or row; builds inverse SQL; runs in one transaction | P0 |
| **F-15** | Undo preview and conflict check | Before undo: show rows to restore; detect rows changed later; column-level merge where possible; user picks per conflict | P0 |
| **F-16** | Signed receipts | One JSON receipt per decision and undo; Ed25519 signature; hash chain; `dais verify` works offline | P0 |
| **F-17** | Approvals | Terminal (`dais approve <id>` / `dais reject <id>`) and Slack (webhook with buttons); approval card shows our deterministic summary, never the agent's own description | P0 |
| **F-18** | Plain-English summary | Deterministic text: "Deletes 12,403 rows from `customers` where `city = 'Pune'`" | P0 |
| **F-19** | Shell-command guard | Claude Code `PreToolUse` hook and Cursor hook call `dais hook check`; hold `rm -rf`, `terraform destroy`, `kubectl delete`, `dropdb`, `git push --force` to main | P0 |
| **F-20** | Credential warning | Scan the workspace for production database URLs and cloud tokens the agent could use directly; warn | P0 (basic) |
| **F-21** | Backup health check | Check that backups exist, are recent, and are not on the same volume or account as the database (where detectable) | P0 |
| **F-22** | MCP server | Tools for agents: `request_approval`, `check_status`, `why_blocked`, `list_recent_actions`. **No tool can approve, undo, kill or change policy** | P0 |
| **F-23** | Cooperative skill | Claude Code skill (and AGENTS-style instructions for other tools) telling agents to request approval and stop retrying blocked actions | P0 |
| **F-24** | One-command install | `dais init` detects Supabase / Neon / RDS / local Postgres, writes `.dais.yaml`, installs triggers, configures hooks and MCP | P0 |
| **F-25** | Policy file | `.dais.yaml` in the repo; production policy changes require approval | P0 |
| **F-26** | Weekly report | CLI / email summary: blocked, held, approved, undone, near-misses | P0 |
| **F-27** | Decision log for future inference | Every decision logs features and outcome (approve / reject / undo) as JSON lines | P0 |
| **F-28** | Malicious package gate (basic) | In the shell hook: block installs of known-malicious (OSV / OpenSSF data) or nonexistent packages | **Stretch** |

### 7.2 Main user flows

**Flow A: install (target: under 10 minutes)**
1. `npx dais init` (or `cargo install` / binary download).
2. DAIS detects the database, asks which tables to protect (default: all), installs capture triggers.
3. DAIS creates a proxy connection string; user points the agent's database URL to it.
4. DAIS configures Claude Code / Cursor hooks and the MCP server.
5. Starts in **Shadow Mode** for 3 days by default.

**Flow B: agent tries a mass delete**
1. Agent sends `DELETE FROM customers WHERE created_at < '2024-01-01'`.
2. Proxy classifies: over threshold → hold. Dry-run counts 12,403 rows.
3. Approval request goes to terminal / Slack with the deterministic summary.
4. Agent (via MCP) sees "held, waiting for approval" and stops retrying.
5. Approved → triggers capture before-images → statement runs → receipt signed. Rejected → agent gets an error with the reason.

**Flow C: undo an agent session**
1. `dais history` lists recent agent sessions with change counts.
2. `dais undo --session S123 --preview` shows rows to restore and any conflicts.
3. User resolves conflicts (keep current / restore / merge columns).
4. `dais undo --session S123 --apply` runs one transaction; verifies checksums; writes an undo receipt.

**Flow D: emergency**
1. `dais lockdown on` → all writes and DDL blocked, destroy commands blocked in hooks.
2. `dais kill --all` → agent sessions terminated.
3. Investigate with `dais history`; undo as needed; `dais lockdown off`.

### 7.3 Technical approach (summary; details in `ARCHITECTURE.md`)

- **Language:** Rust for proxy, classifier, capture shipping, vault, undo, receipts, CLI. TypeScript only where a tool needs it (npm wrapper).
- **Key libraries (verify licences before use, see `AGENTS.md`):** `pg_query` (Postgres parser), a Postgres wire-protocol crate (for example `pgwire`), `cedar-policy` (policies), `tokio`, `aws-lc-rs` or RustCrypto (AES-GCM), `ed25519-dalek`, an S3 client, `serde`.
- **Capture method v0.1:** triggers on protected tables writing to `dais_capture`; a shipper moves records to the vault and deletes local copies after confirmation. Logical decoding is v0.2.
- **Postgres versions:** 14, 15, 16, 17 (managed providers' current versions).
- **Platforms:** Linux and macOS for v0.1; Windows CLI in v0.2.

### 7.4 Non-functional requirements

| Area | Requirement |
|---|---|
| Security | No custom crypto; keys never logged; vault credentials never in the agent's environment; release binaries signed |
| Failure mode | Production: if the proxy is down, writes fail and reads fail too unless the user configures a direct read replica (documented). Development: configurable fail-open. Break-glass token for emergencies |
| Performance | Reads pass through with minimal overhead; publish benchmark numbers every release |
| Privacy | Row data stays in customer infrastructure (database + their bucket) by default |
| Reliability | Undo correctness verified by property tests on every commit |
| Observability | OpenTelemetry traces and metrics; structured logs without row values |

### 7.5 Edge cases (must be handled or explicitly refused)

| # | Edge case | Required behaviour |
|---|---|---|
| 1 | Delete hidden inside a function, `DO $$` block or trigger | Classified as "write, unknown size" → held in production; triggers still capture changed rows |
| 2 | Table without a primary key | Warn at install; agent writes to it are held; undo uses full-row matching or is refused with a clear message |
| 3 | Foreign-key cascade deletes child rows | Captured by triggers on child tables; undo restores parents before children |
| 4 | Human edited a row after the agent did | Conflict shown; column-level merge if the changed columns differ; never silently overwrite |
| 5 | Very large change (millions of rows) | Dry-run shows count and estimated vault size; undo runs in batches with progress |
| 6 | Agent connects directly to the database, skipping the proxy | Credential warning (F-20); docs explain rotating the password so only the proxy has it (full fix in v0.2) |
| 7 | Agent edits `.dais.yaml` or hook config | Production policy changes need approval; proxy uses the last approved policy |
| 8 | Vault unreachable | Capture records stay in `dais_capture` locally and retry; alert; writes continue (configurable to hold) |
| 9 | Sequences / auto-increment | Not rolled back; restored rows keep original IDs; documented |
| 10 | External side effects (emails, payments, webhooks) | Marked "irreversible" in receipts; dry-run can't simulate them; held for approval if detected |
| 11 | Poolers (PgBouncer, Supavisor) in front of the database | Proxy sits in front of the pooler; session tagging uses `SET LOCAL` inside transactions |
| 12 | Schema change between capture and undo | Undo refuses affected rows and explains; soft-DROP restore handled separately |

### 7.6 Out of scope for v0.1

Hosted cloud dashboard, team server, SSO / RBAC, WhatsApp approvals, SaaS undo (Stripe, GitHub, Drive), MySQL / MongoDB, logical decoding, credential brokering, PII masking, data access budget, inference models (only label logging), honeytokens, deception, DNA-Bound Encryption beyond checkpoint keys, post-quantum TLS, anti-cloning, compliance exports, Windows support, self-host enterprise packaging. See the master plan for when each comes.

### 7.7 Licensing (decided for v0.1)

| Item | Decision |
|---|---|
| This repository (all v0.1 components) | **Apache-2.0** |
| Future self-hosted team server | **AGPL-3.0** (recommended; confirm before that work starts) |
| Future Pro / Enterprise features | Commercial licence |
| Contributions | Contributor licence agreement (CLA Assistant) from the first outside pull request |
| Name and logo | Register trademark |
| Dependencies | Only licences allowed in `AGENTS.md` |

### 7.8 Top 3 assumptions

| Assumption | Evidence today | What would prove it wrong |
|---|---|---|
| Teams running agents on production Postgres have real near-misses and fear data loss | Public incidents (Replit, PocketOS, `terraform destroy`) | Fewer than a third of 30 interviewees report a near-miss or loss |
| They'll install a proxy and accept small latency for safety | Similar tools exist (pg_brakes, Permit gateways) | Design partners turn it off within 2 weeks |
| They'll pay $19–$99 a month for a hosted vault and team approvals | Dev-tool pricing benchmarks (Snyk, Arcjet, Infisical) | Fewer than 10% of active design partners convert when asked |

---

## 8. Release

| Phase | When (relative) | What | Exit check |
|---|---|---|---|
| 0. Discovery | Weeks 1–2 | 30+ interviews; recruit 10 design partners; finalise policy list | ≥ ⅓ report near-miss or loss; 10 partners signed → else rethink |
| 1. Core build | Weeks 3–7 | F-01 to F-15 (proxy, policies, capture, vault, undo) | Replit-style and PocketOS-style replays fully recovered |
| 2. Trust and tooling | Weeks 7–11 | F-16 to F-27 (receipts, approvals, hooks, MCP, install, reports) | Receipts verify offline; plugin passes Cursor review; 3 partners on real projects |
| 3. Private pilot | Weeks 9–12 | Design partners: shadow mode → blocking → undo | 7 of 10 keep it on; false blocks falling |
| 4. Public launch | Week 13 | Repo public, Show HN, Product Hunt, Supabase listing submitted, benchmark published | First paying customers on hosted Builder (hosted part tracked separately) |

**Feature flags:** shadow mode (per environment), each policy rule, row threshold, undo apply (can be disabled to preview-only), Slack approvals, malicious package gate.

**Rollback criteria during pilot:** any data loss caused by DAIS, any undo that overwrote valid data, or a partner reporting broken production → stop rollout, fix, re-run the full benchmark before resuming.

**Review checkpoints:** day 30, day 60, day 90 go / no-go (master plan section 35).

---

*Changelog: v1.0 (5 Dec 2026): first PRD, from master plan V6.*
