# Security Policy

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Report vulnerabilities privately to the maintainers via GitHub Security Advisories or email (see repository contact). Include:
- Affected crate/component and version/commit
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security boundary behaviour

## Security Design Principles
- **No custom cryptography:** DAIS uses `aes-gcm` (AES-256-GCM), `ed25519-dalek` (Ed25519), `hmac` + `sha2` (HMAC-SHA256), and `rustls`.
- **Privilege separation:** Agents only receive the DAIS proxy URL, never direct database credentials (`DATABASE_URL_DIRECT`) or vault/KMS keys.
- **Read/request-only MCP:** `dais-mcp` only exposes `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions`. It never exposes `approve`, `undo`, `kill`, `lockdown`, or policy mutation tools.
- **No secret/row-value logging:** Logs, receipts, and decision logs record hashes and counts only.
- **Human-generated approval text:** Approval summaries are deterministically generated from parsed SQL AST (`dais-classify`), never copied from agent-supplied text.
