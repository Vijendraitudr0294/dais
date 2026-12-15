# DAIS Phase 0 Baseline Audit

- **Audit Date:** 2026-12-15
- **Repository:** `https://github.com/Vijendraitudr0294/dais`
- **Branch / Commit:** `main` @ `361a0132ec886e270394d961975e1c007c7b254e` (`361a013`)
- **License:** `MIT OR Apache-2.0`
- **Roadmap Reference:** [DAIS_MASTER_ROADMAP_V1_0.md](../DAIS_MASTER_ROADMAP_V1_0.md)
- **Test Matrix:** [TEST_MATRIX.md](../TEST_MATRIX.md)

## 1. Workspace Inventory (21 Crates at `361a013`)

Verified in `Cargo.toml` at `361a013`:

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

*(Note: `dais-crypt` for M4 / Encryption-as-a-Service is being added in the concurrent PRD v2 batch.)*

## 2. Build, Test, Lint, and Formatting Baseline (`361a013`)

Verified on `main` @ `361a013` (per `PROGRESS.md` and `verifier-11` full workspace verification):

- `cargo fmt --all -- --check`: **PASS** (exit 0)
- `cargo clippy --workspace --all-targets --locked -- -D warnings`: **PASS** (0 warnings)
- `cargo test --workspace --locked`: **PASS** — **360 passed**, 0 failed, 0 ignored (including 15 synthetic security matrix tests in `crates/dais-cli/tests/v03_security_matrix.rs`, 20 in `dais-approvals`, 13 in `dais-cbom`, plus all unit/integration suites across the 21 crates).

## 3. Verified Completion Gaps (`G01`–`G06`)

Inspected against `HEAD` (`361a013`):

| Gap ID | Capability | Status | Verified Implementation |
|---|---|---|---|
| `G01` | `dais proxy start` CLI command | **Verified** | Wired in `crates/dais-cli/src/main.rs` and `crates/dais-cli/src/proxy_cli.rs` to `dais_proxy::ProxyServer` with safe `127.0.0.1:5435` bind default, `--ssl-mode`, `--pqc-mode`, and policy/approval flags. |
| `G02` | SARIF 2.1.0 export + GitHub Action | **Verified** | `crates/dais-scan/src/sarif.rs` emits OASIS SARIF 2.1.0 JSON; `crates/dais-cli/src/pqc_cli.rs` exposes `dais scan --pqc --format sarif`; `.github/actions/dais-scan/action.yml` provides the composite GitHub Action. |
| `G03` | `dais verify --require-hybrid` | **Verified** | `crates/dais-cli/src/verify_cli.rs` verifies v1 Ed25519 chains by default and routes `--require-hybrid` through `dais_receipts::hybrid::verify_hybrid_receipt` with ML-DSA-65 + Ed25519 keys. |
| `G04` | Live AWS KMS adapter | **Verified** | `crates/dais-vault/src/kms.rs` implements `AwsKmsBackend` using `aws_sdk_kms::Client` alongside `CloudKmsBackend` and `EnvelopeKmsKeyProvider` (with mock tests; live AWS account call remains offline-untested). |
| `G05` | Inbound TLS, metrics & alerts | **Verified** | `crates/dais-proxy/src/proxy.rs` (`with_inbound_tls`, `ProxyMetrics`) and `crates/dais-proxy/tests/inbound_tls_and_obs.rs` implement and test inbound PostgreSQL `SslRequest` TLS termination and proxy metrics/observability. |
| `G06` | Interactive dashboard | **Verified** | `crates/dais-dashboard/src/{auth,html,http,lib}.rs` implement authenticated sessions, server-side RBAC, CSRF protection, and interactive approval/history endpoints. |

## 4. Verified Roadmap Work Packages (`WP01`–`WP20`)

All 20 roadmap work packages (`WP01`–`WP20`) are implemented and verified by offline unit and synthetic security tests at `361a013`:

| Package | Area | Status | Verified Location(s) |
|---|---|---|---|
| `WP01` | Agent identity | **Verified** | `crates/dais-core`, `crates/dais-keys`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP02` | Universal MCP enforcement gateway | **Verified** | `crates/dais-mcp`, `crates/dais-gateway`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP03` | Just-in-time credential broker | **Verified** | `crates/dais-keys/src/broker.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP04` | Prompt injection & tool misuse defence | **Verified** | `crates/dais-classify/src/injection.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP05` | Cumulative blast-radius budgets | **Verified** | `crates/dais-policy`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP06` | Runtime isolation | **Verified** | `crates/dais-hooks/src/isolation.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP07` | AWS cloud infrastructure action firewall | **Verified (offline)** | `crates/dais-vault/src/cloud_immunity.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP08` | Filesystem immunity | **Verified** | `crates/dais-undo/src/fs_immunity.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP09` | Git immunity | **Verified** | `crates/dais-hooks/src/git_iac.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP10` | Backup immunity | **Verified (offline)** | `crates/dais-vault/src/cloud_immunity.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP11` | Infrastructure-as-code firewall | **Verified** | `crates/dais-hooks/src/git_iac.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP12` | Universal selective recovery | **Verified** | `crates/dais-undo/src/universal.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP13` | Runtime cryptographic discovery | **Verified** | `crates/dais-crypto/src/pki.rs`, `crates/dais-scan`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP14` | Post-quantum PKI & certificates | **Verified** | `crates/dais-crypto/src/pki.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP15` | Continuous crypto agility & migration | **Verified** | `crates/dais-migrate/src/agility.rs`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP16` | Software supply-chain security & PQC readiness | **Verified** | `crates/dais-migrate/src/agility.rs`, `crates/dais-hooks`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP17` | Data exfiltration prevention | **Verified** | `crates/dais-proxy`, `crates/dais-classify`, `crates/dais-cli/tests/v03_security_matrix.rs` |
| `WP18` | Continuous security testing | **Verified** | `crates/dais-cli/tests/v03_security_matrix.rs` (15 synthetic tests) |
| `WP19` | Automated incident containment | **Verified** | `crates/dais-approvals/src/containment.rs` (7 containment tests; 20 total in crate) |
| `WP20` | Digital asset security graph | **Verified** | `crates/dais-cbom/src/graph.rs` (9 graph tests; 13 total in crate) |

## 5. Test Matrix Summary (`T01`–`T48`)

See [TEST_MATRIX.md](../TEST_MATRIX.md) for the full 48-row mapping:

- **Covered (offline / unit / synthetic):** 38 (`T01`–`T03`, `T05`–`T18`, `T22`–`T34`, `T37`–`T39`, `T41`–`T43`, `T46`, `T48`)
- **Partial (offline/mocked only; live AWS target not tested):** 3 (`T19`–`T21`)
- **Not tested:** 7 (`T04` live proxy bypass, `T35` upgrade/rollback rehearsal, `T36` independent third-party review, `T40` live `Dockerfile.dais-crypt` build/healthcheck, `T44` clean-machine timed install, `T45` CI execution of doc examples, `T47` runtime network-egress/no-telemetry test)
