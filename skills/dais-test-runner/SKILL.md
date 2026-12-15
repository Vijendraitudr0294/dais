---
name: dais-test-runner
description: Rules and commands for running DAIS workspace tests, lints, and offline receipt/recovery verification checks without weakening safety defaults.
---

# DAIS Test Runner Skill

Use this skill when running tests, linters, and verification checks across the DAIS workspace.

## Test Execution Rules

1. **Never weaken safety defaults.** Do not disable shadow/enforce defaults, block rules, or read-only agent restrictions to make a test pass.
2. **Never skip tests or lints.** Every task is complete only when build, tests, clippy, and formatting all pass cleanly.
3. **No real secrets in tests or fixtures.** Use obviously fake synthetic values or environment variables. Never commit credentials, tokens, or real database URLs.
4. **Verify deterministic behavior.** Undo logic requires property-based verification (`proptest`) and conflict-preservation checks; receipt chains require cryptographic verification.

## Standard Verification Commands

Run the full Rust workspace checks before marking any task done:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## DAIS CLI Verification & Recovery Checks

When validating end-to-end auditability, approvals, and recovery in test or staging environments:

- `dais history` — Inspect recorded session decisions and receipts (`dais history [--receipts <path>] [--limit <n>]`).
- `dais verify <receipts file>` — Offline-verify signed receipt chains (`dais verify <receipts file> --pubkey <hex_or_b64_or_file> [--require-hybrid]`).
- `dais approve <id>` — Resolve a held test approval request positively (`dais approve <id> [--actor <name>] [--reason <text>]`).
- `dais reject <id>` — Reject a held test approval request (`dais reject <id> [--actor <name>] [--reason <text>]`).
- `dais undo` — Preview or apply selective conflict-aware undo in test/staging recovery drills.
