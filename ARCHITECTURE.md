# DAIS v0.1 Architecture

*Version 1.0, 5 December 2026. Matches `PRD.md` v1.0. If code and this file disagree, update this file in the same change.*

## 1. Big picture

```
 Developer machine                                  Customer infrastructure
 ┌───────────────────────────┐                     ┌──────────────────────────────────┐
 │ AI agent (Claude Code,    │  SQL (Postgres      │  dais-proxy  (Rust)               │
 │ Cursor, Codex, Antigravity)│  wire protocol)    │   ├─ classifier (pg_query)        │
 │   │            │           │ ──────────────────► │   ├─ policy engine (Cedar)        │
 │   │ shell      │ MCP       │                     │   ├─ dry-run / soft DROP          │
 │   ▼            ▼           │                     │   ├─ approvals queue              │
 │ dais hook   dais-mcp       │ ◄── status ───────► │   └─ receipt signer               │
 │ (PreToolUse) (stdio)       │                     │            │                      │
 └───────────────────────────┘                     │            ▼                      │
                                                    │  PostgreSQL (Supabase/Neon/RDS)   │
 Human                                              │   └─ dais_capture schema (triggers)│
 ┌───────────────────────────┐                     │            │ shipper              │
 │ dais CLI: approve, undo,   │ ◄──────────────────│            ▼                      │
 │ kill, lockdown, history    │   Slack webhook    │  Recovery Vault (S3 + object lock) │
 └───────────────────────────┘                     │   encrypted batches + receipts     │
                                                    └──────────────────────────────────┘
```

## 2. Components (Rust workspace)

| Crate / package | Responsibility | PRD features |
|---|---|---|
| `dais-core` | Shared types: `Decision`, `Receipt`, `ChangeRecord`, config, errors | all |
| `dais-proxy` | Postgres wire-protocol proxy; session tagging; routes statements through classifier and policy | F-01, F-04, F-05, F-06, F-07, F-08, F-09, F-10 |
| `dais-classify` | Parse SQL with `pg_query`; extract statement kind, tables, WHERE presence, functions called | F-02, F-03, F-18 |
| `dais-policy` | Load `.dais.yaml`, compile to Cedar policies, evaluate | F-03, F-06, F-09, F-25 |
| `dais-capture` | Install / remove triggers; `dais_capture` schema; shipper to vault | F-11, F-12 |
| `dais-vault` | Encrypt batches (AES-256-GCM, envelope keys), write to S3 with object lock, read back for undo | F-12, F-13 |
| `dais-undo` | Build inverse operations, conflict detection, column-level merge, apply in one transaction, verify | F-14, F-15 |
| `dais-receipts` | Canonical JSON, SHA-256 hash chain, Ed25519 signing, `verify` | F-16 |
| `dais-approvals` | Pending-approval store, terminal commands, Slack webhook | F-17 |
| `dais-hooks` | `dais hook check` for shell commands; package gate (stretch) | F-19, F-28 |
| `dais-scan` | Credential warning, backup health check | F-20, F-21 |
| `dais-mcp` | MCP server (stdio) exposing read-only / request tools | F-22 |
| `dais-cli` | `dais` binary: init, approve, reject, undo, history, kill, lockdown, verify, report | F-07, F-08, F-24, F-26 |
| `dais-log` | Decision log (JSON lines) with features + outcome | F-27 |
| `packages/npm` | Thin npm wrapper that downloads the right binary (`npx dais init`) | F-24 |
| `skills/claude-code` | Claude Code skill + hook config templates | F-23 |
| `bench/` | Incident-replay benchmark + pgbench scripts | PRD section 4 |

## 3. Key flows

### 3.1 Write path (agent statement)

```
1. Client sends Query / Parse message to dais-proxy
2. proxy: identify session (agent id from connection user / application_name / token)
3. classify: kind, tables, has_where, est_rows (EXPLAIN for UPDATE/DELETE), functions
4. policy (Cedar): allow | hold | block | quarantine   (shadow mode → always allow, log "would_*")
5a. allow   → BEGIN; SET LOCAL dais.session=…, dais.agent=…, dais.decision=…; forward; COMMIT
5b. hold    → dry-run (BEGIN; run; collect row counts; ROLLBACK) → approval request → wait
               approved → 5a ; rejected/timeout → error to client with reason
5c. block   → error to client with reason + rule id
5d. quarantine (DROP TABLE) → rewrite to ALTER TABLE … SET SCHEMA dais_quarantine; RENAME …
6. receipt signed for every decision (allow decisions for read-only statements are sampled, not receipted individually)
7. decision log line written (features + decision)
```

### 3.2 Capture path

```
Trigger (AFTER INSERT/UPDATE/DELETE, FOR EACH ROW) on protected tables
  → INSERT INTO dais_capture.changes (txid, ts, table, op, pk, before jsonb, after jsonb,
                                      session, agent, decision_id)
Shipper (in dais-proxy process or separate `dais shipper`):
  → read batch ordered by id → encrypt → PUT to vault (object lock) → record batch hash
  → DELETE shipped rows from dais_capture.changes after vault confirms
```

Notes:
- Triggers read `current_setting('dais.session', true)` etc.; human writes outside the proxy get `session = NULL` (still captured, marked "untracked").
- `dais_capture` is owned by a role the agent role can't write to directly; the proxy blocks DDL on `dais_*` schemas.

### 3.3 Undo path

```
dais undo --session S [--table T] [--from t1 --to t2] [--rows pk,...] --preview|--apply
1. Fetch change records for scope from vault (decrypt) + any unshipped local records
2. Order by commit order (txid, id); build inverse ops in reverse order:
     INSERT → DELETE WHERE pk = …
     DELETE → INSERT full before-image
     UPDATE → UPDATE SET changed columns = before values WHERE pk = …
3. Conflict check per row: current row vs agent's after-image
     equal → safe
     differs only in columns the agent did not change → column-level merge (restore only agent's columns)
     differs in the same columns → conflict, needs user choice
     row missing / schema changed → refuse that row with reason
4. Preview → user decisions
5. Apply in one transaction: parents before children for restores (FK order), deferrable constraints where possible, batches for large sets
6. Verify: checksum of affected rows matches expected → COMMIT; else ROLLBACK and report
7. Undo receipt linking all original receipts
```

## 4. Data formats

### 4.1 `dais_capture.changes`

| Column | Type | Notes |
|---|---|---|
| `id` | bigserial | Order within database |
| `txid` | bigint | `txid_current()` |
| `ts` | timestamptz | |
| `table_name` | text | schema-qualified |
| `op` | char(1) | I / U / D |
| `pk` | jsonb | primary key values (or full row if no PK) |
| `before` | jsonb | null for INSERT |
| `after` | jsonb | null for DELETE |
| `session_id`, `agent_id`, `decision_id` | text | from `SET LOCAL` |

### 4.2 Vault object layout

```
s3://<bucket>/<project_id>/<env>/changes/<yyyy>/<mm>/<dd>/<batch_id>.dais
s3://<bucket>/<project_id>/<env>/receipts/<yyyy>/<mm>/<dd>/<chain_segment>.jsonl
s3://<bucket>/<project_id>/<env>/keys/<key_id>.wrapped      (wrapped data keys only)
```

`.dais` batch file = header (format version, algorithm id `AES-256-GCM`, key id, nonce, record count, prev batch hash) + ciphertext. AAD = header bytes + project id + env. Object lock retention per tier (local default 7 days).

### 4.3 Receipt (JSON, canonical serialisation)

```json
{
  "v": 1,
  "id": "rcpt_01J...",
  "ts": "2026-12-05T10:15:00Z",
  "project": "proj_...",
  "env": "production",
  "actor": { "agent": "cursor-42", "human": "dev@example", "session": "S123" },
  "action": { "kind": "DELETE", "tables": ["public.customers"], "rows": 12403, "sql_hash": "sha256:..." },
  "decision": { "result": "approved", "rule": "mass_write_threshold", "approver": "owner@example", "mode": "enforce" },
  "recovery": { "batch_ids": ["b_..."], "undo_handle": "S123" },
  "prev": "sha256:<hash of previous receipt>",
  "alg": "Ed25519",
  "key_id": "rk_...",
  "sig": "base64..."
}
```

Never put row values or full SQL text in receipts (only hashes and counts).

### 4.4 Decision log line (for future inference, F-27)

```json
{"ts":"…","agent":"…","env":"production","kind":"DELETE","tables":1,"has_where":true,
 "est_rows":12403,"hour":10,"agent_writes_24h":3,"rule":"mass_write_threshold",
 "decision":"hold","outcome":"approved","undone_later":false}
```

## 5. Configuration: `.dais.yaml` (example)

```yaml
version: 1
project: my-app
environments:
  production:
    database_url_env: DATABASE_URL_DIRECT     # proxy reads this; agents never get it
    mode: shadow                              # shadow | enforce
    protected_tables: ["*"]
    rules:
      block: [truncate, delete_without_where, update_without_where, drop_database]
      hold:  [drop_table, drop_column, mass_write]
      mass_write_threshold_rows: 100
      soft_drop_retention_days: 7
    agents_read_only_by_default: true
    approvals:
      terminal: true
      slack_webhook_env: DAIS_SLACK_WEBHOOK
vault:
  kind: s3
  bucket_env: DAIS_VAULT_BUCKET
  object_lock_days: 7
  kms_key_env: DAIS_KMS_KEY_ID                # or local_key_file for development only
receipts:
  signing_key_env: DAIS_RECEIPT_KEY
```

## 6. Security boundaries

| Boundary | Rule |
|---|---|
| Agent ↔ database | Agent only has the proxy URL. The direct URL lives only in the proxy's environment |
| Agent ↔ vault | Vault credentials only in the shipper / undo process environment; object lock prevents deletion |
| Agent ↔ policy | MCP tools are read-only or request-only; production policy changes need approval |
| Keys | Data keys wrapped by KMS; receipt signing key separate; nothing logged |
| Approvals | Card text generated by DAIS from parsed SQL, never from agent-supplied text |

## 7. Failure modes

| Failure | Behaviour |
|---|---|
| Proxy down (production) | Connections fail (fail-closed). Documented break-glass: signed token enables direct access for N minutes, receipted |
| Proxy down (development) | Configurable fail-open |
| Vault down | Keep records locally, retry with backoff, alert; optional "hold writes when vault down" |
| KMS down | Cached data key for current batch (short TTL); then hold shipping, alert |
| Slack down | Terminal approvals still work |
| Policy file invalid | Keep last valid policy; alert |

## 8. Open questions (decide during build, record answers here)

1. Proxy-side pre-images vs triggers only: v0.1 uses triggers; revisit if trigger overhead is too high in benchmarks.
2. Session identity: Postgres user per agent vs `application_name` vs token in password field. Pick the most reliable across Supabase, Neon and RDS.
3. Which wire-protocol crate gives best support for extended query protocol and TLS: **Decided (T-011):** use a lightweight, custom PostgreSQL v3 wire-frame codec on `tokio` (`bytes` + `tokio-rustls` for upstream TLS) instead of `pgwire`. `pgwire` is designed for terminating server connections, whereas a frame-level pass-through proxy preserves SCRAM-SHA-256/MD5 auth, extended query protocol (`Parse`/`Bind`/`Execute`/`Sync`), `COPY`, and `pgbench` unchanged while letting DAIS intercept `Query` (`'Q'`) and `Parse` (`'P'`) frames cleanly.
4. Cursor and Antigravity hook formats: **Decided (T-037):**
   - **Cursor**: `.cursor/hooks.json` (`version: 1`) supports `hooks.beforeShellExecution` with `failClosed: true`. Cursor pipes `{"command": "...", "cwd": "..."}` to stdin and expects `{"permission": "allow"}` or `{"permission": "deny", "user_message": "...", "agent_message": "..."}` (or exit code `2`). DAIS implements `dais hook check --cursor` and `dais hook template --cursor`.
   - **Antigravity**: `.agents/hooks.json` supports `PreToolUse` with `"matcher": "run_command"`. Antigravity pipes `{"toolCall": {"name": "run_command", "args": {"CommandLine": "..."}}}` to stdin and expects `{"decision": "allow" | "force_ask" | "deny", "reason": "..."}` (`force_ask` always prompts the user, ignoring cached approvals). DAIS implements `dais hook check --antigravity` and `dais hook template --antigravity`.
5. Default row threshold (100) — tune with design partners.
