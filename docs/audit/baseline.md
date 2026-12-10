# DAIS Phase 0 Baseline Audit

- **Audit Date:** 2026-12-10
- **Repository:** `https://github.com/Vijendraitudr0294/dais`
- **Branch / Commit:** `main` @ `4a1775ec3bff1c79368db69d2709931418b098a3` (`4a1775e`)
- **License:** `MIT OR Apache-2.0`
- **Roadmap Reference:** [DAIS_MASTER_ROADMAP_V1_0.md](../DAIS_MASTER_ROADMAP_V1_0.md)

## 1. Workspace Inventory (21 Crates — Verified)

Verified via `cargo metadata --no-deps --locked --format-version 1`:

1. `dais-approvals` (`0.1.0`)
2. `dais-capture` (`0.1.0`)
3. `dais-cbom` (`0.1.0`)
4. `dais-classify` (`0.1.0`)
5. `dais-cli` (`0.1.0`)
6. `dais-core` (`0.1.0`)
7. `dais-crypto` (`0.1.0`)
8. `dais-dashboard` (`0.1.0`)
9. `dais-gateway` (`0.1.0`)
10. `dais-hooks` (`0.1.0`)
11. `dais-keys` (`0.1.0`)
12. `dais-log` (`0.1.0`)
13. `dais-mcp` (`0.1.0`)
14. `dais-migrate` (`0.1.0`)
15. `dais-policy` (`0.1.0`)
16. `dais-proxy` (`0.1.0`)
17. `dais-receipts` (`0.1.0`)
18. `dais-risk` (`0.1.0`)
19. `dais-scan` (`0.1.0`)
20. `dais-undo` (`0.1.0`)
21. `dais-vault` (`0.1.0`)

## 2. Build, Test, Lint, and Formatting Baseline

All checks run on `main` @ `4a1775e`:

- `cargo fmt --all -- --check`: **PASS** (exit 0)
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo test --workspace --locked -q`: **PASS** — **170 passed** across 24 test suites, 0 failed, 0 ignored:
  - `dais-approvals`: 13 passed
  - `dais-capture`: 6 passed
  - `dais-cbom`: 4 passed
  - `dais-classify`: 20 passed
  - `dais-cli`: 12 passed
  - `dais-core`: 5 passed
  - `dais-crypto`: 5 passed
  - `dais-dashboard`: 1 passed
  - `dais-gateway`: 1 passed
  - `dais-hooks`: 5 passed
  - `dais-keys`: 1 passed
  - `dais-log`: 2 passed
  - `dais-mcp`: 2 passed
  - `dais-migrate`: 5 passed
  - `dais-policy`: 7 passed
  - `dais-proxy`: 22 passed
  - `dais-receipts`: 8 passed
  - `dais-risk`: 5 passed
  - `dais-scan`: 8 passed
  - `dais-undo` (lib): 6 passed
  - `edge_cases_prd_7_5`: 12 passed
  - `security_self_test`: 6 passed
  - `v02_adversarial_security`: 8 passed
  - `dais-vault`: 8 passed

## 3. Verified Completion Gaps (`G01`–`G06`)

Inspected against `crates/dais-cli/src/main.rs`, `crates/dais-vault/src/kms.rs`, `crates/dais-proxy/src/proxy.rs`, and `crates/dais-dashboard`:

| Gap ID | Capability | Status | Findings |
|---|---|---|---|
| `G01` | `dais proxy start` CLI command | **Missing** | `dais-proxy::ProxyServer` exists as a library, but `dais-cli/src/main.rs` has no `proxy` subcommand in `print_help()` or command dispatch. |
| `G02` | SARIF 2.1.0 export + GitHub Action | **Missing** | `pqc_cli.rs` supports CycloneDX/JSON/text; SARIF 2.1.0 output and reusable GitHub Action workflow are not yet implemented. |
| `G03` | `dais verify --require-hybrid` | **Partial** | `dais_receipts::hybrid::verify_hybrid_receipt` exists in library, but `dais verify` in `dais-cli` only verifies v1 Ed25519 JSONL chains. |
| `G04` | Live AWS KMS adapter | **Partial** | `CloudKmsBackend`, `CloudKmsConfig`, and `EnvelopeKmsKeyProvider` exist in `dais-vault/src/kms.rs` with trait + mock tests; live `aws-sdk-kms` client adapter is not yet implemented. |
| `G05` | Inbound TLS, metrics & alerts | **Partial** | Outbound PQC TLS exists, but `dais-proxy/src/proxy.rs` declines client-side `SslRequest` (`b"N"`). Inbound TLS termination, Prometheus metrics, and alerting remain unimplemented. |
| `G06` | Interactive dashboard | **Partial** | `dais-dashboard` serves read-only HTML (`/`) and JSON (`/api/snapshot`); interactive approve/reject/undo actions, RBAC, auth, and CSRF protection remain unimplemented. |

## 4. Next Recommended Implementation Batch

1. **`G01`**: Wire `dais proxy start` (and related proxy CLI flags) in `dais-cli` to `dais-proxy::ProxyServer`.
2. **`G02`**: Add SARIF 2.1.0 formatter to `dais-scan` / `dais-cli` and add a reusable GitHub Action.
3. **`G03`**: Upgrade `dais verify` in `dais-cli` to support `--require-hybrid` using `dais_receipts::hybrid::verify_hybrid_receipt`.
