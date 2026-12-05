# DAIS Cooperative Agent Instructions (`F-23`)

Add this section to your project's `AGENTS.md`, `CLAUDE.md`, or `.cursorrules` when AI agents operate behind DAIS:

```markdown
## Database & Destructive Command Safety (DAIS)

This workspace uses **DAIS** as a delete firewall and undo layer in front of PostgreSQL and destructive shell commands.

- **Do not retry blocked or held actions.** If DAIS blocks or holds a SQL statement or shell command, stop and report the reason. Never attempt to rewrite a blocked `DELETE`/`TRUNCATE`/`DROP` into a `DO $$` block, trigger edit, or direct DB connection.
- **Request approval via DAIS MCP.** Use `why_blocked` to inspect the rule, `request_approval` to queue a human approval request, and `check_status` to wait for the human decision (`dais approve <id>` or Slack).
- **Never bypass the proxy.** Always use the DAIS proxy connection string (`DATABASE_URL`), never a direct production connection string or admin token.
- **Respect lockdown.** If DAIS reports emergency lockdown, halt all mutating database and infrastructure commands until a human operator runs `dais lockdown off`.
```
