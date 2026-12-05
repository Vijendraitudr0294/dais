# DAIS — Digital Asset Immune System

**Status:** pre-alpha

DAIS is an open-source delete firewall and selective undo layer for AI coding agents on PostgreSQL. It sits between agents and your database as a Rust proxy that classifies every statement, blocks or holds destructive operations for human approval with dry-run previews, captures row before-images into an encrypted write-once vault outside the agent's reach, performs conflict-aware undo without wiping later human work, and signs verifiable receipts for every decision.

- [Product Requirements (PRD.md)](PRD.md)
- [Architecture (ARCHITECTURE.md)](ARCHITECTURE.md)
- [Task List (TASKS.md)](TASKS.md)
- [License (Apache-2.0)](LICENSE)
