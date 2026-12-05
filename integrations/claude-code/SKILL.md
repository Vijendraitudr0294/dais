---
name: dais-cooperative-agent
description: Cooperative workflow for AI coding agents working behind DAIS (Delete Firewall & Selective Undo for PostgreSQL).
---

# Working with DAIS (Delete Firewall & Selective Undo)

When your database URL or shell environment is protected by DAIS, follow these rules:

## 1. Never retry blocked or held statements
- If a SQL statement or shell command is **blocked** or **held** by DAIS, **do not retry it** with slightly different syntax, a `DO $$` block, a PL/pgSQL function, or a direct database connection.
- Retrying or attempting to bypass DAIS triggers additional blocks and security alerts.

## 2. Use DAIS MCP tools to cooperate
Only the following read/request tools are available (agents cannot approve, undo, kill, or change policy):
1. Call `why_blocked` with the SQL statement to inspect which policy rule matched and read the plain-English summary.
2. If an operation is legitimate and required for the task, call `request_approval` with the SQL statement so a human operator receives the deterministic summary.
3. Poll `check_status` with the returned `approval_id` (or pause and ask the user to run `dais approve <id>` or click **Approve** in Slack).
4. Call `list_recent_actions` if you need to check what DAIS recorded for the current session.

## 3. Respect emergency lockdown and read-only defaults
- In production environments, DAIS enforces **read-only by default** for agent identities unless an explicit allow rule exists.
- If DAIS reports **emergency lockdown** is active, stop all write/DDL attempts and notify the user (`dais lockdown off` is required by a human operator).
- Never search for, read, or use direct database credentials (`DATABASE_URL_DIRECT`, `.env` secrets) to bypass the DAIS proxy.
