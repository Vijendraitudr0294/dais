# PROGRESS.md: session log

Newest entry at the top. Every AI tool (Claude Code, Codex, Antigravity, Cursor) and every human adds an entry at the end of each session. See `AGENTS.md` section 8.

---

## Template (copy this for each new entry)

```
### YYYY-MM-DD — <tool used: Claude Code / Codex / Antigravity / Cursor / human>
**Tasks touched:** T-xxx (done), T-yyy (in progress: what's left)
**What changed:** short list of files / behaviour
**Next step:** the exact next task and first action
**Problems / broken things:** anything failing, with error text
**New dependencies:** crate / package + licence
**Decisions made:** and where recorded (ARCHITECTURE §8 etc.)
**Open questions:** for the founder
**Proposals (not built):** ideas outside v0.1 scope
```

---

### 2026-12-15 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** PRD v2 Batch — `CODE_OF_CONDUCT.md`, `docs/TEST_MATRIX.md` (`T01`–`T48`), `docs/audit/baseline.md`, `skills/dais-agent-safety` & `skills/dais-test-runner` (`T46`), `crates/dais-crypt` EaaS Beta (`T37`–`T39`), `deploy/docker/Dockerfile.dais-crypt` (`T41`), `sdk/python` & `sdk/typescript` (`T40`), and `.github/workflows/release.yml` upload fix (done)
**What changed:**
- `CODE_OF_CONDUCT.md`, `docs/TEST_MATRIX.md`, `docs/audit/baseline.md`: added Contributor Covenant v2.1, full `T01`–`T48` matrix, and refreshed baseline at `361a013`.
- `skills/dais-agent-safety/SKILL.md`, `skills/dais-test-runner/SKILL.md`, `crates/dais-cli/tests/skills_t46.rs`: added both agent skills and `T46` CLI-help verification test.
- `crates/dais-crypt/src/{lib.rs,provider.rs,http.rs,main.rs}` & `docs/DAIS_CRYPT_BETA.md`: added Encryption-as-a-Service (Beta) HTTP API (`/v1/keys/{name}/encrypt|decrypt|rotate`, `GET /v1/keys/{name}`, `/healthz`, `/readyz`, optional `X-Dais-Receipt`), `LocalKeyProvider` + `KmsKeyProvider` (no silent fallback), unique 96-bit nonces, usage limits, and NIST KATs (`T37`–`T39`).
- `deploy/docker/Dockerfile.dais-crypt`, `deploy/docker/dais-crypt.sample.yaml`, `sdk/python/*`, `sdk/typescript/*`: added non-root container (`T41`) and Python/Node SDKs with offline mock-HTTP tests (`T40`).
- `.github/workflows/release.yml`: switched `Upload release assets` to `gh release create ... || true` + `gh release upload ... --clobber`.
- Verified: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean, `cargo test --workspace --locked` (`369 passed`), `python3 -m unittest -v` (`3 passed`), `node --test` (`3 passed`).
**Next step:** Move Docker Desktop disk image to `D:\DockerData` locally on Windows when ready, and book external cryptography/penetration review (`T36`) before removing the Beta label.
**Problems / broken things:** None.
**New dependencies:** None (internal crate `dais-crypt` using existing workspace dependencies).
**Decisions made:** Implemented `dais-crypt` HTTP daemon using existing `tokio` + `serde_json` to keep dependency surface minimal and `deny.toml`-compliant.
**Open questions:** Founder decisions from PRD §16 (gateway-first vs EaaS-first launch order, audit budget/reviewer, solo vs contributors).
**Proposals (not built):** Go/Java SDKs (P1), live cloud pilot drills in disposable AWS account.

---

### 2026-12-10 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** `WP18` (continuous security testing), `WP19` (automated incident containment), `WP20` (digital asset security graph) (done — completes `WP01`–`WP20` foundation)
**What changed:**
- `WP18` (`crates/dais-cli/tests/v03_security_matrix.rs`): added 15-test offline synthetic security regression matrix covering `WP01`–`WP17`.
- `WP19` (`crates/dais-approvals/src/{containment,lib}.rs`): added `ContainmentController`, `IncidentSeverity`, `ContainmentAction`, `InFlightOutcome`, `ContainmentAuditRecord` (hash-chained, tenant/session isolation, `UncertainReconcileRequired` without claiming cancellation, authorized unlock).
- `WP20` (`crates/dais-cbom/src/{graph,lib}.rs`): added `SecurityGraph`, `AssetNodeKind`, `EdgeConfidence`, `AssetEdge` (`agents_reaching_resource`, `services_using_classical_crypto`, `flag_stale_and_unknown_edges`, strict tenant isolation, secret rejection).
- Verified full workspace: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean (0 warnings), `cargo test --workspace --locked` (`360 passed`, `0` failed, `0` ignored).
**Next step:** Tag `v0.3.0` / `v1.0.0-rc1` or run external cryptographic/penetration review & live cloud pilot drills as needed.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Kept `SecurityGraph` in-memory/metadata-backed with strict tenant isolation and secret-value rejection.
**Open questions:** None.
**Proposals (not built):** Live production cloud pilot drills and external third-party security audit before claiming `v1.0.0` GA.

---

### 2026-12-10 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** `WP06` (runtime isolation), `WP12` (universal selective recovery), `WP15` & `WP16` (continuous crypto agility & software supply-chain attestation) (done)
**What changed:**
- `WP06` (`crates/dais-hooks/src/{isolation,lib}.rs`): added `SandboxProfile`, `validate_sandbox_profile`, and `render_docker_sandbox_args` (non-root UID/GID, read-only rootfs, deny-by-default egress, `cap-drop=ALL`, blocked host sockets/vault/secret paths & env keys).
- `WP12` (`crates/dais-undo/src/{universal,lib}.rs`): added `RecoveryResourceKind`, `ReversibilityClass`, `CapabilityMatrix`, `UniversalRecoveryCoordinator`, and `InMemoryRecoveryBackend` (conflict-preserving `expected_after_version`, idempotent `AlreadyRestored`, topological dependency ordering, irreversible/missing-backup rejection).
- `WP15` & `WP16` (`crates/dais-migrate/src/{agility,lib}.rs`): added `SuitePolicyVersion`, `DeprecationRule`, `MigrationPlanVerifier` (stale-plan/downgrade rejection, explicit legacy verification), and `ArtifactProvenance` / `verify_artifact_provenance` (commit/SBOM/digest/PQC-coverage/advisory enforcement).
- Verified full workspace: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean (0 warnings), `cargo test --workspace --locked` (`329 passed`, `0` failed, `0` ignored across 45 test suites).
**Next step:** Remaining v1.0 hardening/governance packages (`WP18` continuous security testing harness, `WP19` enterprise control plane/telemetry, `WP20` compliance evidence & audit readiness).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Kept `SignatureCoverage` explicit (`ClassicalOnly` vs `HybridPqc` / `PurePqc`) so classical ecosystem signatures are never mislabeled quantum-safe.
**Open questions:** None.
**Proposals (not built):** `WP18`–`WP20` in `docs/DAIS_MASTER_ROADMAP_V1_0.md`.

---

### 2026-12-10 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** `WP08` (filesystem immunity), `WP09` & `WP11` (Git immunity & IaC firewall), `WP13` & `WP14` (runtime crypto observation & PQC PKI) (done)
**What changed:**
- `WP08` (`crates/dais-undo/src/{fs_immunity,lib}.rs`): added `WorkspaceScope`, `validate_workspace_path` (canonicalization, traversal/null-byte/symlink-escape denial), `FileBeforeImage`, `capture_before_image`, and conflict-aware atomic `restore_file_safe`.
- `WP09` & `WP11` (`crates/dais-hooks/src/{git_iac,lib}.rs`): added `GitOperation` / `evaluate_git_operation` / `GitRecoveryPlan` (force-push/branch-delete/repo-delete protection + non-destructive recovery branch), plus `evaluate_terraform_plan_json` and `evaluate_k8s_manifest_change` bound to `(plan_digest, state_version, environment)`.
- `WP13` & `WP14` (`crates/dais-crypto/src/{pki,lib}.rs`): added `CertSignatureAlgorithm`, `CertInventoryEntry`, `verify_cert_chain` (expiry/trust-anchor/purpose/no-downgrade), `EvidenceConfidence`, and `ObservedNegotiation` (classical fallback detection without secret logging).
- Verified full workspace: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean (0 warnings), `cargo test --workspace --locked` (`303 passed`, `0` failed, `0` ignored across 45 test suites).
**Next step:** Remaining roadmap packages (`WP06` runtime isolation, `WP12` universal selective recovery, `WP15` migration automation, `WP16` supply-chain attestation, `WP18`–`WP20`).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Enforced `restore_file_safe` conflict detection against `expected_after_digest` so newer human edits are never silently overwritten.
**Open questions:** None.
**Proposals (not built):** Remaining v0.3–v1.0 work packages in `docs/DAIS_MASTER_ROADMAP_V1_0.md`.

---

### 2026-12-10 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** `WP03` (JIT credential broker), `WP04` (prompt injection defense), `WP07` & `WP10` (AWS RDS & Backup immunity) (done)
**What changed:**
- `WP03` (`crates/dais-keys/src/{broker,lib}.rs`): added `CredentialScope`, `IssuedCredential` (`ZeroizeOnDrop` + redacted `Debug`), `CredentialBroker` trait, `InMemoryCredentialBroker` (bounded TTL, renewal, expiry, immediate/env revocation, staging-vs-prod isolation), and `redact_secret`/`redact_credentials`.
- `WP04` (`crates/dais-classify/src/{injection,lib}.rs`): added `ContentProvenance`, `TaggedContent`, `InjectionSignal`, `InjectionFinding`, `inspect_untrusted_content`, and deterministic `assert_policy_provenance`/`assert_trusted_provenance` boundary enforcement.
- `WP07` & `WP10` (`crates/dais-vault/src/{cloud_immunity,lib}.rs`): added `AwsResourceInventory`, `CloudActionKind`, `evaluate_cloud_action` (Vault Lock immutability, agent default-deny for irreversible deletes), `ReconciledOutcome` + `DeletionReconciler`, and `BackupDrillReport` (RPO/RTO + checksum verification).
- Verified full workspace: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean (0 warnings), `cargo test --workspace --locked` (`282 passed`, `0` failed, `0` ignored).
**Next step:** Continue v0.3–v1.0 roadmap packages (`WP06` runtime isolation, `WP08` filesystem immunity, `WP09` Git immunity, `WP11` IaC firewall, `WP12` universal selective recovery, `WP13`–`WP16`, `WP18`–`WP20`).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Enforced `SystemPolicy` provenance checks deterministically so untrusted tool outputs cannot authorize or override policy.
**Open questions:** None.
**Proposals (not built):** Remaining v0.3–v1.0 work packages (`WP06`, `WP08`, `WP09`, `WP11`–`WP16`, `WP18`–`WP20`) in `docs/DAIS_MASTER_ROADMAP_V1_0.md`.

---

### 2026-12-10 — Antigravity (`main` branch, `/swarm`)
**Tasks touched:** Phase 0 Baseline Audit, `G01`–`G06` completion gaps, and v0.3 P0 Core Controls (`WP01`, `WP02`, `WP05`, `WP17`) (done)
**What changed:**
- `docs/DAIS_MASTER_ROADMAP_V1_0.md` & `docs/audit/baseline.md`: saved master roadmap and recorded Phase 0 audit baseline (`main` @ `4a1775e`, 21 workspace crates, `170` baseline tests).
- `G01` (`crates/dais-cli/src/proxy_cli.rs`, `main.rs`): wired `dais proxy start` to `dais_proxy::ProxyServer`.
- `G02` (`crates/dais-scan/src/sarif.rs`, `crates/dais-cli/src/pqc_cli.rs`, `.github/actions/dais-scan/action.yml`): added SARIF 2.1.0 export (`dais scan --pqc --format sarif`) and reusable GitHub Action.
- `G03` (`crates/dais-cli/src/verify_cli.rs`, `main.rs`): added `dais verify --require-hybrid` verifying `Ed25519 + ML-DSA-65` hybrid receipt chains.
- `G04` (`crates/dais-vault/src/kms.rs`): implemented live `AwsKmsBackend` (`aws-sdk-kms` + `aws-config`) with `EnvelopeKmsKeyProvider` and `EncryptionContext` AAD binding.
- `G05` (`crates/dais-proxy/src/{tls,metrics,alerts,proxy}.rs`): added inbound PostgreSQL `SslRequest` TLS termination, Prometheus `/metrics` & `/healthz`, and structured alerting hooks.
- `G06` (`crates/dais-dashboard/src/{auth,html,http,lib}.rs`): upgraded local dashboard with bearer/session authentication, RBAC (`Admin`/`Approver`/`Auditor`), CSRF validation, and interactive approve/reject actions.
- `WP01` + §5.1/5.3 (`crates/dais-core/src/{identity,action}.rs`): added workload identity, bounded sessions with revocation/tenant/environment enforcement, `ActionEnvelope`, and `ActionExecution` state machine.
- `WP02` (`crates/dais-mcp/src/gateway.rs`): added `McpEnforcementGateway` with server/schema pinning, audience checks, payload bounds, and untrusted output tainting while preserving the 4 read/request-only stdio tools.
- `WP05` (`crates/dais-policy/src/budget.rs`): added `AtomicBudgetTracker` with idempotent atomic `reserve`/`commit`/`release` across 5 dimensions.
- `WP17` (`crates/dais-classify/src/dlp.rs`): added DB DLP evaluation (`SELECT *`, restricted columns/tables, `COPY TO STDOUT`, export limits) and field/row masking helpers.
- `README.md`: updated CLI quick start, capabilities summary, and documentation links.
- Verified full workspace: `cargo fmt --all -- --check` clean, `cargo clippy --workspace --all-targets --locked -- -D warnings` clean (0 warnings), `cargo test --workspace --locked` (`252 passed`, `0` failed, `0` ignored).
**Next step:** Continue v0.3–v1.0 roadmap packages starting with `WP03` (JIT credential broker), `WP04` (prompt injection defense), and `WP07`/`WP10` (AWS RDS/Backup firewall).
**Problems / broken things:** None.
**New dependencies:** `aws-sdk-kms` `v1.134.0` (`Apache-2.0`, allowed in `deny.toml`).
**Decisions made:** Kept `dais-mcp` stdio mode strictly read/request-only per `AGENTS.md` §6.4 while adding `McpEnforcementGateway` as an enforcement layer.
**Open questions:** None.
**Proposals (not built):** Remaining v0.3–v1.0 work packages (`WP03`, `WP04`, `WP06`–`WP16`, `WP18`–`WP20`) in `docs/DAIS_MASTER_ROADMAP_V1_0.md`.

---

### 2026-12-10 — Antigravity (`main` branch)
**Tasks touched:** DAIS v0.2.1 / v0.2.3 / v0.2.4 upgrades (done)
**What changed:**
- `crates/dais-scan/src/pqc.rs` & `dais-cli/src/pqc_cli.rs`: expanded PQC scanner to Go, Java/Kotlin, C/C++, Docker, and Kubernetes manifests/lockfiles (`go.sum`).
- `crates/dais-proxy/src/tls.rs` & `dais-cli/src/main.rs`: added `inspect_tls_endpoint` and `dais tls inspect <host[:port]> [--require-pqc]` probing live TLS endpoints for `X25519MLKEM768` vs classical fallback.
- `crates/dais-dashboard`: added local dark-mode Security Center web UI (`/`, `/api/snapshot`) and `dais dashboard` CLI.
- `crates/dais-vault/src/kms.rs` & `lib.rs`: added `CloudKmsBackend`, `CloudKmsConfig`, and `EnvelopeKmsKeyProvider` for external KMS DEK wrapping.
- `crates/dais-gateway` & `dais-cli/src/main.rs`: added paired hybrid PQC TLS tunnel (`PqcGateway`, `dais gateway`) for legacy TCP endpoints.
- Verified full `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, and `cargo fmt --all`.
**Next step:** Monitor GitHub Actions CI on `main`, and optionally tag `v0.2.1` when ready.
**Problems / broken things:** None.
**New dependencies:** None (internal crates `dais-dashboard`, `dais-gateway` using existing workspace deps).
**Decisions made:** Embedded single-binary Rust HTTP UI in `dais-dashboard` to avoid Node.js runtime bloat.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch, `/swarm`)
**Tasks touched:** DAIS v0.2 Phase 7–8 (`V2-012` — done)
**What changed:**
- `crates/dais-undo/tests/v02_adversarial_security.rs` & `Cargo.toml`: added 8-test end-to-end v0.2 adversarial security suite (TLS downgrade rejection, hybrid receipt tampering/substitution + v0.1 checkpointing, `KeyStore` purpose/rotation/revocation, vault `OperationJournal` crash recovery & `KekUsageTracker` fail-closed limits, `dais-migrate` approval & rollback guards, `dais-approvals` binding drift/expiry, SQL firewall bypass blocking, and PQC scan → CycloneDX CBOM → critical HNDL risk).
- `docs/V0_2_COMPATIBILITY.md`: added PostgreSQL & cloud PQC compatibility matrix (`observe`/`compatible`/`strict` TLS modes, tested vs pending live cloud endpoint PQC negotiation, and v0.2 limitations).
- `.github/workflows/ci.yml`: added `v0.2-dev` to `push.branches` and `pull_request.branches` alongside `main`.
- Verified full workspace: `168` tests passed, `0` failed, `0` ignored; `cargo clippy --workspace -- -D warnings` & `cargo fmt --all -- --check` clean.
**Next step:** Review GitHub Actions CI on `v0.2-dev`, open PR to `main` when ready for v0.2-beta, or run external crypto/pen-test review before tagging `v0.2.0`.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Keep `main` at v0.1.0 for launch (`T-055`/`T-056`) until v0.2-beta is ready to merge.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch, `/swarm`)
**Tasks touched:** DAIS v0.2 Phase 6 (`V2-011` — done)
**What changed:**
- `crates/dais-classify/src/hardening.rs` & `lib.rs`: added `inspect_hardened_sql` detecting `COPY ... FROM/TO PROGRAM`, server-path `COPY`, FDW DDL (`FOREIGN DATA WRAPPER`, `SERVER`, `USER MAPPING`), role/privilege escalation (`SUPERUSER`/`REPLICATION`/`BYPASSRLS`, `GRANT ... TO ...`), and agent replication commands (`IDENTIFY_SYSTEM`, `START_REPLICATION`, `CREATE_REPLICATION_SLOT`, `BASE_BACKUP`) (`20 passed` in `dais-classify`).
- `crates/dais-proxy/src/proxy.rs`: wired `inspect_hardened_sql` into `check_sql_policy` respecting `shadow` vs `enforce` and receipt shipping (`22 passed` in `dais-proxy`).
- `crates/dais-approvals/src/binding.rs` & `lib.rs`: added `ApprovalBinding`, `ExecutionContext`, `bind_approval`, and `validate_approval_binding` binding approvals to operation, parameter, policy, and schema digests + expiry (`13 passed` in `dais-approvals`).
- Verified full workspace: `153` tests passed, `0` failed, `0` ignored; `cargo clippy --workspace -- -D warnings` & `cargo fmt --all -- --check` clean.
**Next step:** Phase 7–8 (`V2-012`) — adversarial PQC/downgrade/tampering test matrix, compatibility matrix, and v0.2-beta readiness.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Constant-time comparison (`subtle::ConstantTimeEq`) for approval digest validation and explicit `STDIN`/`STDOUT` streaming allowance for `COPY`.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch, `/swarm`)
**Tasks touched:** DAIS v0.2 Phase 5 (`V2-010` — done)
**What changed:**
- `crates/dais-migrate/src/lib.rs`: added controlled migration engine (`MigrationPlan`, `MigrationStep`, `MigrationStatus`, `DaisPqcConfig`, `build_migration_plan`, `dry_run_plan`, `approve_plan`, `apply_pqc_config`, `verify_pqc_config`, `rollback_plan` refusing silent classical downgrade unless `allow_unsafe_downgrade == true`). (`5 passed`).
- `crates/dais-cli/src/migrate_cli.rs` & `main.rs`: wired `dais migrate plan | dry-run | apply | verify` (`12 passed` in `dais-cli`).
- Verified full workspace: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, and `cargo fmt --all -- --check` all passed cleanly.
**Next step:** Phase 6 (`V2-011`) — SQL firewall hardening (`COPY` / FDW / replication) & approval binding to parameter + policy digests.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Enforced explicit `allow_unsafe_downgrade` guard on `rollback_plan` and `MigrationStatus::Approved` before `apply_pqc_config`.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch, `/swarm`)
**Tasks touched:** DAIS v0.2 Phase 4 (`V2-008`, `V2-009` — done)
**What changed:**
- `crates/dais-scan/src/pqc.rs` & `lib.rs`: added `scan_pqc_workspace`, `scan_pqc_text`, `summarize_pqc_findings`, and `detect_ecosystem` scanning Rust, Python, JS/TS, PEM certs/keys, TLS/JWT configs, and lockfiles for quantum-vulnerable primitives while redacting secrets/PEM bodies (`7 passed` in `dais-scan`).
- `crates/dais-cbom`: added CycloneDX 1.6 JSON CBOM exporter (`CbomDocument`, `CbomAsset`, `QuantumStatus`, `CryptoPurpose`, `export_cyclonedx_json`, `4 passed`).
- `crates/dais-risk`: added HNDL risk assessment engine (`HndlInput`, `RiskAssessment`, `MigrationPriority`, `DataSensitivity`, `NetworkExposure`, `assess_hndl`, `5 passed`).
- `crates/dais-cli/src/pqc_cli.rs` & `main.rs`: wired `dais scan --pqc`, `dais cbom generate --format cyclonedx|json`, and `dais risk assess` (`8 passed` in `dais-cli`).
- Verified full workspace: `cargo test --workspace`, `cargo clippy --workspace -- -D warnings`, and `cargo fmt --all -- --check` all passed cleanly.
**Next step:** Phase 5 (`V2-010`) — controlled migration engine (`dais-migrate`: `plan`, `dry-run`, `apply`, `verify`).
**Problems / broken things:** None.
**New dependencies:** None (internal crates `dais-cbom`, `dais-risk` using existing workspace `serde`, `serde_json`, `thiserror`).
**Decisions made:** Kept `dais-scan` PQC scanner secret-redacting by skipping PEM bodies and redacting credential assignments.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch)
**Tasks touched:** DAIS v0.2 Phase 3 (`V2-006`, `V2-007` — done)
**What changed:**
- `crates/dais-receipts/src/hybrid.rs`: added schema v2 `HybridReceipt` (`Ed25519 + ML-DSA-65` dual signatures), `HybridSigningKeys`, `verify_hybrid_receipt` (rejects missing/duplicate/tampered signatures), and `create_v01_checkpoint` / `verify_v01_checkpoint` to anchor historical v0.1 chains without mutating them.
- `crates/dais-vault/src/journal.rs`: added `OperationJournal` (durable JSONL crash-recovery journal surfacing `Prepared` uncertain ops) and `KekUsageTracker` (fails closed at AES-GCM invocation limits).
- Verified `cargo test -p dais-receipts -p dais-vault` (`8` + `7` = `15 passed, 0 failed`) and `cargo clippy -p dais-receipts -p dais-vault -- -D warnings` (clean).
**Next step:** Phase 4 (`V2-008`, `V2-009`) — PQC vulnerability scanning in `dais-scan`, CycloneDX CBOM export, and HNDL risk scoring.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Kept schema v1 `Receipt` and `verify_chain` intact while adding schema v2 `HybridReceipt` + v0.1 checkpointing.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch)
**Tasks touched:** DAIS v0.2 Phase 2 (`V2-004`, `V2-005` — done)
**What changed:**
- `Cargo.toml` / `Cargo.lock`: enabled `aws_lc_rs` feature on `rustls` (`0.23.48`, pulling `aws-lc-rs 1.19.0`, `ISC AND (Apache-2.0 OR ISC)`).
- `crates/dais-proxy/src/tls.rs`: added `PqcTlsMode` (`Observe`, `Compatible`, `Strict`), `TlsNegotiationReport`, `is_hybrid_pqc_group_name`, `evaluate_negotiated_tls`, and `connect_upstream_with_pqc` using `aws_lc_rs::default_provider()` (`X25519MLKEM768`), inspecting `negotiated_key_exchange_group()`, disabling 0-RTT, and disabling session resumption + TLS 1.2 in `Strict` mode.
- `crates/dais-proxy/src/proxy.rs` & `lib.rs`: added `ProxyServer::bind_with_pqc` and wired `PqcTlsMode` into `handle_connection`.
- Verified `cargo test -p dais-proxy` (`19 passed, 0 failed`) and `cargo clippy -p dais-proxy -- -D warnings` (clean).
**Next step:** Phase 3 (`V2-006`, `V2-007`) — hybrid `Ed25519 + ML-DSA-65` receipt signatures (schema v2) in `dais-receipts` and vault hardening in `dais-vault`.
**Problems / broken things:** None.
**New dependencies:** `aws-lc-rs` (1.19.0, `ISC AND (Apache-2.0 OR ISC)` via `rustls/aws_lc_rs`).
**Decisions made:** Preserved `ProxyServer::bind` defaulting to `PqcTlsMode::Compatible` for v0.1 compatibility while adding `ProxyServer::bind_with_pqc` for explicit `Strict`/`Observe` enforcement.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch)
**Tasks touched:** DAIS v0.2 Phase 1 (`V2-001`, `V2-002`, `V2-003` — done)
**What changed:**
- Added `crates/dais-crypto`: central crypto-agility layer (`CryptoSuiteId`, `CryptoRegistry`, FIPS 203 `ML-KEM-768`/`1024`, FIPS 204 `ML-DSA-65`/`87`, `Ed25519`, `AES-256-GCM` with AAD, `SHA-256/384/512`, `HKDF-SHA256`, `zeroize`). Verified `5 passed` + clippy clean.
- Added `crates/dais-keys`: isolated `KeyStore` enforcing strict `KeyPurpose` separation (`Signing`, `Encryption`, `KeyEncapsulation`), `Zeroizing` key material, rotation (`Rotated`), revocation (`Revoked`), and non-secret audit trail. Verified `1 passed` + clippy clean.
- Verified `ml-kem`, `ml-dsa`, `hkdf`, `zeroize` (`Apache-2.0 OR MIT`) against `deny.toml`.
**Next step:** Phase 2 (`V2-004`, `V2-005`) — upgrade `dais-proxy` TLS to `rustls` + `aws-lc-rs` with `X25519MLKEM768` and `observe`/`compatible`/`strict` modes.
**Problems / broken things:** None.
**New dependencies:** `ml-kem` (0.3.5, `Apache-2.0 OR MIT`), `ml-dsa` (0.1.2, `Apache-2.0 OR MIT`), `hkdf` (0.12.4, `MIT OR Apache-2.0`), `zeroize` (1.9.2, `Apache-2.0 OR MIT`).
**Decisions made:** Chose RustCrypto `ml-kem` + `ml-dsa` for portable pure-Rust FIPS 203/204 primitives in `dais-crypto`, keeping `aws-lc-rs` scoped to `rustls` TLS 1.3 `X25519MLKEM768` in Phase 2.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-09 — Antigravity (`v0.2-dev` branch)
**Tasks touched:** DAIS v0.2 Phase 0 (Repository Security & Crypto Audit)
**What changed:**
- Created isolated branch `v0.2-dev` from `main` (`84e10b3`), keeping `main` (`v0.1.0`) untouched.
- Added `docs/V0_2_PLAN.md`: unified v0.2 post-quantum architecture, standards, and 8-phase roadmap.
- Added `THREAT_MODEL.md`: trust boundaries, protected assets, and v0.1 → v0.2 threat matrix.
- Added `docs/V0_2_PHASE0_AUDIT.md`: verified audit of all 14 Rust crates, crypto dependencies (`ring` vs `aws-lc-rs`, `ed25519-dalek`, `aes-gcm`, `sha2`), gap analysis, dependency graph, and prioritized backlog (`V2-001`–`V2-012`).
**Next step:** Phase 1 (`V2-001`, `V2-002`, `V2-003`) — verify `aws-lc-rs`/`zeroize` compatibility with `cargo-deny` and create `dais-crypto` + `dais-keys` on `v0.2-dev`.
**Problems / broken things:** None.
**New dependencies:** None in Phase 0 (planned for Phase 1: `aws-lc-rs`, `zeroize`).
**Decisions made:** Keep `main` strictly at v0.1.0 for launch (`T-055`/`T-056`) while developing v0.2 incrementally on `v0.2-dev`.
**Open questions:** None.
**Proposals (not built):** Full v0.2 PQC roadmap captured in `docs/V0_2_PLAN.md`.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-051 (done)
**What changed:**
- `crates/dais-proxy/src/proxy.rs`: added `strip_channel_binding_sasl` (with unit test) so non-TLS local clients don't fail on `SCRAM-SHA-256-PLUS` when `dais-proxy` terminates TLS upstream (e.g. Neon).
- `crates/dais-proxy/examples/proxy_bench_server.rs` and `bench/perf.sh`: added live `pgbench` comparison (Direct vs DAIS Proxy in enforce mode) recording p50/p95/p99 latency, CPU, and RSS memory in `bench/RESULTS.md`.
- Ran `bench/perf.sh` against Neon PostgreSQL 17.12 (`0` failed tx, proxy CPU `0.5%`, RSS `13.0 MiB`).
**Next step:** `T-055` (30-day design partner pilot) and `T-056` (public launch / tag `v0.1.0`).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-050 (done), T-051 (in progress: added bench/perf.sh), T-052 (done), T-053 (done), T-054 (done)
**What changed:**
- `T-050`: Implemented `crates/dais-undo/examples/incident_replay_bench.rs` and `bench/run.sh`; executed `./bench/run.sh` with **10/10 (100.0%)** scenarios blocked, quarantined, held, or recovered, saved to `bench/INCIDENT_REPLAY_RESULTS.md`.
- `T-051`: Added `bench/perf.sh` for direct vs. proxy `pgbench` comparison (live run against Postgres pending to populate `bench/RESULTS.md`).
- `T-052`: Implemented `crates/dais-undo/tests/security_self_test.rs` (6/6 passing) covering direct DB access, unapproved policy edits, Vault Object Lock deletion, tampered receipts, trigger/schema sabotage, and MCP privilege escalation + forged Slack callbacks.
- `T-053`: Added `.github/workflows/release.yml` building Linux/macOS release tarballs, Sigstore `cosign` keyless signatures, and CycloneDX SBOMs on `v*` tags.
- `T-054`: Updated `README.md` (Quick Start <10m, CLI reference, dev commands) and added `CONTRIBUTING.md` and `SECURITY.md`.
**Next step:** Run `T-051` (`./bench/perf.sh` against a live Postgres + proxy instance to publish `bench/RESULTS.md`), then `T-055` (design partner pilot) and `T-056` (public launch).
**Problems / broken things:** None.
**New dependencies:** None (dev-dependencies in `dais-undo` wired to workspace crates `dais-approvals`, `dais-mcp`, `dais-receipts`, `dais-scan`, `ed25519-dalek`).
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-046 (done)
**What changed:**
- `T-046` (Phase 2 complete!): Implemented `crates/dais-hooks/src/pkg_gate.rs` (`extract_package_installs` for npm/pnpm/yarn/bun/pip/uv/cargo, `OsvRegistryOracle` querying OSV.dev `MAL-*` advisories + npm/PyPI/crates.io registry 404 checks, `InMemoryPackageOracle`, and `check_shell_command_with_pkg_gate`). Added unit test verifying known-malicious packages are blocked and nonexistent names are held.
**Next step:** Start Phase 3 (`T-050`): `bench/run.sh` incident-replay benchmark over all 10 scenarios, reporting blocked / recovered / time-to-undo as markdown.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-045 (done)
**What changed:**
- `T-045`: Created minimal TypeScript npm wrapper in `packages/dais-cli/` (`package.json`, `tsconfig.json`, `src/index.ts`, `src/cli.ts`, `src/test.ts`) resolving macOS (`arm64`, `x64`) and Linux (`x64`) release binaries, verifying SHA-256 checksums, caching under `~/.dais/bin/`, and forwarding args (`npx dais init`). All 3 Node tests pass.
**Next step:** Start `T-046` (`F-28`, stretch): malicious / nonexistent package gate in `dais-hooks`.
**Problems / broken things:** None.
**New dependencies:** Dev-only `@types/node`, `typescript` in `packages/dais-cli/package.json`.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-043 (done), T-044 (done)
**What changed:**
- `T-044`: Implemented `crates/dais-log/src/lib.rs` (`DecisionLogEntry`, `DecisionLogger`, `new_decision_entry`, `parse_decision_log_jsonl`) writing one JSONL line per decision per `ARCHITECTURE.md` §4.4 with no row values or secrets.
- `T-043`: Added `WeeklyReport`, `summarize_weekly_from_receipts`, `summarize_weekly_from_log`, `format_weekly_report`, and `format_history_from_receipts` in `crates/dais-log/src/lib.rs`, and wired `dais history` and `dais report --weekly` into `crates/dais-cli/src/main.rs`.
**Next step:** Start `T-045` (`F-24`): minimal TypeScript npm wrapper `packages/dais-cli` (`npx dais init`) resolving macOS (arm64, x64) and Linux (x64) binaries.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-042 (done)
**What changed:**
- `T-042`: Implemented `crates/dais-policy/src/guard.rs` (`ApprovedPolicyGuard`, `PolicyReloadStatus`) so production `.dais.yaml` edits are validated and staged as `PendingApproval` while `active_engine()` continues enforcing the last approved policy until `approve_pending()` is called. Added unit test verifying unapproved `.dais.yaml` edits do not weaken production enforcement.
**Next step:** Start `T-043` (`F-26`): `dais history` and `dais report --weekly`.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-041 (done)
**What changed:**
- `T-041`: Implemented `crates/dais-cli/src/init.rs` (`detect_provider` for Supabase/Neon/RDS/LocalPostgres, `build_default_dais_yaml` defaulting to `mode: shadow`, `execute_init` writing `.dais.yaml`, `.mcp.json`, `.claude/settings.json`, `.cursor/hooks.json`, `.agents/hooks.json`, and optionally installing `dais_capture` triggers via `discover_protected_tables` + `install_triggers`). Wired `dais init` into `crates/dais-cli/src/main.rs`.
**Next step:** Start `T-042` (`F-25`): production policy changes require approval; proxy keeps last approved policy.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-040 (done)
**What changed:**
- `T-040`: Implemented `crates/dais-scan/src/lib.rs` (`scan_workspace`, `scan_text`, `check_backup_health`) detecting direct PostgreSQL URLs, AWS/GitHub/Slack/Stripe/Neon/Supabase tokens, and PEM keys with redacted previews (never logging raw secrets), plus backup health checks for Neon, Supabase, RDS, and local Postgres. Wired `dais scan [--path <dir>] [--backups <neon|supabase|rds|local>]` into `crates/dais-cli/src/main.rs`.
**Next step:** Start `T-041` (`F-24`): `dais init` (detect database type, choose tables, install triggers, write `.dais.yaml`, configure hooks + MCP, start in shadow mode).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-038 (done), T-039 (done)
**What changed:**
- `cargo-deny` fix: switched `reqwest` in `Cargo.toml` from `rustls-tls` to `rustls-tls-native-roots` so `webpki-roots` (`CDLA-Permissive-2.0`) is not pulled in.
- `T-038`: Implemented `crates/dais-mcp/src/lib.rs` stdio JSON-RPC 2.0 MCP server exposing strictly `request_approval`, `check_status`, `why_blocked`, and `list_recent_actions` (verified by unit test asserting no privileged approve/undo/kill/policy tools exist). Wired `dais mcp` and `dais mcp template` into `crates/dais-cli/src/main.rs`.
- `T-039`: Added cooperative agent instructions in `integrations/claude-code/SKILL.md` and `integrations/AGENTS_DAIS.md`.
**Next step:** Start `T-040` (`F-20`, `F-21`): `dais-scan` workspace credential scanner and backup health checks.
**Problems / broken things:** None.
**New dependencies:** None (enabled `io-std` feature on `tokio`).
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-037 (done)
**What changed:**
- `T-037`: Checked current Cursor (`beforeShellExecution`) and Antigravity (`.agents/hooks.json` `PreToolUse` on `run_command`) hook specs and recorded findings in `ARCHITECTURE.md` §8.4. Added `parse_cursor_before_shell`, `format_cursor_hook_response`, `cursor_hook_template`, `parse_antigravity_pre_tool_use`, `format_antigravity_hook_response`, and `antigravity_hook_template` to `crates/dais-hooks/src/lib.rs`, and wired `--cursor` / `--antigravity` into `dais hook check` / `dais hook template` in `crates/dais-cli/src/main.rs`.
**Next step:** Start `T-038` (`F-22`): `dais-mcp` stdio MCP server exposing only `request_approval`, `check_status`, `why_blocked`, `list_recent_actions`.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Recorded Cursor and Antigravity hook contracts in `ARCHITECTURE.md` §8.4.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-035 (done), T-036 (done)
**What changed:**
- `T-035`: Implemented `crates/dais-proxy/src/control.rs` (`ControlState` for active session tracking, `kill_sessions`, `set_lockdown`/`is_locked_down`, and `build_kill_backends_sql`). Wired emergency lockdown check into `dais-proxy::check_sql_policy` (blocks writes/DDL and writes signed receipts) and added `dais kill` + `dais lockdown on|off|status` to `crates/dais-cli/src/main.rs`.
- `T-036`: Implemented `crates/dais-hooks/src/lib.rs` (`check_shell_command`, `parse_claude_pre_tool_use`, `format_claude_hook_response`, `claude_code_hook_template`) guarding `rm -rf /`, `terraform destroy`, `kubectl delete`, `dropdb`, and `git push --force` to `main`/`master`. Wired `dais hook check` / `dais hook template` into `crates/dais-cli/src/main.rs`.
**Next step:** Start `T-037` (`F-19`): Cursor hook template + Antigravity integration docs (check current docs first; record findings in `ARCHITECTURE.md` §8).
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-034 (done)
**What changed:**
- `T-034`: Implemented `crates/dais-approvals/src/slack.rs` (`build_slack_approval_payload`, `post_slack_webhook`, `compute_slack_signature`, `verify_slack_signature` with 5-minute replay window + constant-time HMAC-SHA256 verification, and `handle_slack_interaction_callback` supporting both JSON and form-encoded `payload=...`). Added test verifying Slack approve/reject and rejection of forged/expired callbacks.
**Next step:** Start `T-035` (`F-07`, `F-08`): kill switch (`dais kill <agent>` / `--all`) and emergency lockdown (`dais lockdown on/off`).
**Problems / broken things:** None.
**New dependencies:** `hmac` v0.12 (`MIT OR Apache-2.0`), `subtle` v2 (`BSD-3-Clause`), `reqwest` v0.12 (`MIT OR Apache-2.0`, `rustls-tls`).
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-033 (done)
**What changed:**
- `T-033`: Implemented `crates/dais-approvals/src/lib.rs` (`ApprovalQueue`, `ApprovalRequest`, `ApprovalStatus`, `ApprovalOutcome`, `persist_request_to_dir`, `resolve_request_in_dir`) with fail-closed timeout-to-reject. Wired `approval_queue` into `dais-proxy::PolicySettings` and `check_sql_policy` (using `dais-classify::summarize_sql` for human-facing approval text), and wired `dais approve` / `dais reject` into `crates/dais-cli/src/main.rs`. Added 3 unit tests in `dais-approvals` and an end-to-end held-statement approval/rejection test in `dais-proxy`.
**Next step:** Start `T-034` (`F-17`): Slack approvals via webhook with interactive buttons and HMAC-SHA256 signed callback verification.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** Held statements use `dais-classify::summarize_sql` for the human approval summary and fail closed on timeout.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-032 (done)
**What changed:**
- `T-032`: Implemented `crates/dais-classify/src/summary.rs` (`summarize_sql`, `summarize_raw_stmt`, `format_thousands`) generating deterministic plain-English summaries strictly from `pg_query` AST nodes (never copying raw agent SQL). Added `snapshot_summaries_for_20_statement_types` covering 22 statement types (`DELETE`, `DELETE` no-WHERE, `UPDATE`, `UPDATE` no-WHERE, `INSERT`, `INSERT ON CONFLICT`, `SELECT`, `TRUNCATE`, `DROP TABLE/DATABASE/SCHEMA/INDEX/VIEW`, `ALTER TABLE DROP/ADD COLUMN/DISABLE TRIGGER`, `CREATE TABLE/INDEX`, `DO`, `CALL`, `BEGIN`, `GRANT`).
**Next step:** Start `T-033` (`F-17`): `dais-approvals` pending queue, `dais approve` / `dais reject`, timeout -> reject, and wire into `dais-proxy` + `dais-cli`.
**Problems / broken things:** None.
**New dependencies:** None.
**Decisions made:** None.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-028 (done: fixed edge_case_10), T-030 (done: clippy fix), T-031 (done)
**What changed:**
- `T-030` clippy fix: switched `chunks_exact(2)` to `as_chunks::<2>()` in `crates/dais-receipts/src/lib.rs`.
- `T-031`: Added `receipt_object_key` + `VaultStore::put_receipt` in `crates/dais-vault/src/store.rs` (re-exported in `crates/dais-vault/src/lib.rs`). Implemented `ReceiptShipper` (`record_decision`, `record_undo`, `hash_sql_normalized`) and `verify_vault_receipts` in `crates/dais-receipts/src/shipper.rs`. Wired `receipt_shipper` into `dais-proxy::PolicySettings` and `check_sql_policy`. Added end-to-end vault chain tests in both `dais-receipts` and `dais-proxy`.
**Next step:** Start `T-032` (`F-18`): deterministic plain-English summaries from parsed SQL in `dais-classify` with 20 snapshot tests.
**Problems / broken things:** None.
**New dependencies:** None (reused `time`, `tokio`, `dais-vault` already in workspace).
**Decisions made:** Receipts are stored in the vault under `<project>/<env>/receipts/<yyyy>/<mm>/<dd>/<receipt_id>.json` with Object Lock retention via `VaultStore::put_receipt`.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-06 — Antigravity
**Tasks touched:** T-028 (done: fixed edge_case_10), T-030 (done)
**What changed:**
- `T-028`: Fixed `crates/dais-classify/src/lib.rs` to recursively walk `FuncCall` / `CallStmt` AST nodes (including `InsertStmt` `values_lists`, `UpdateStmt`, `DeleteStmt`, `SelectStmt`, `ResTarget`, `AExpr`, `SubLink`, `JoinExpr`, `CommonTableExpr`) so function calls inside write statements like `INSERT INTO outbox (payload) VALUES (send_webhook_email('x'));` are always detected.
- `T-030`: Implemented `crates/dais-receipts/src/lib.rs` with recursive canonical JSON serialisation, SHA-256 `prev` hash chaining (`GENESIS_PREV`), Ed25519 signing and strict verification (`ed25519-dalek`), `ReceiptChainBuilder`, `verify_chain`, JSONL parsing, and hex/base64 key parsing. Wired `dais verify <receipts.jsonl> --pubkey <hex_or_b64_or_file>` in `crates/dais-cli/src/main.rs`. Added 6 unit tests in `dais-receipts` (canonical JSON, valid chain, edited field, removed middle receipt, wrong key, hex/base64 key parsing).
**Next step:** Start `T-031` (`F-16`): wire signed receipt generation into `dais-proxy` decisions and `dais-undo` applies and ship receipt chains to `VaultStore`.
**Problems / broken things:** None.
**New dependencies:** `ed25519-dalek` v2 (`MIT OR Apache-2.0`), `base64` v0.22 (`MIT OR Apache-2.0`).
**Decisions made:** Canonical signing payload excludes `sig` and sorts all nested JSON object keys; `receipt_hash` hashes the full canonical receipt including `sig`.
**Open questions:** None.
**Proposals (not built):** None.

---

### 2026-12-05 — Antigravity
**Tasks touched:** T-000 (done), T-001 (done), T-002 (done), T-003 (done), T-004 (done), T-006 (done), T-010 (done), T-011 (done), T-012 (done), T-013 (done), T-014 (done), T-015 (done), T-016 (done), T-017 (done), T-018 (done), T-019 (done), T-020 (done), T-021 (done), T-022 (done), T-023 (done), T-024 (done), T-025 (done), T-026 (done), T-027 (done), T-028 (done)
**What changed:**
- Set up WSL2 (`Ubuntu`) dev environment: `build-essential`, `pkg-config`, `libssl-dev`, `libclang-dev` (for `pg_query`/`bindgen`), `curl`, `git` 2.53.0, Rust `1.100.1` (`rustup`), Node `v26.14.0` (`nvm`).
- Created `GEMINI.md` pointing to `AGENTS.md`.
- `T-000`: Initialized local `main` git repository, committed initial docs (`6f6fd67`), created private GitHub repo `Vijendraitudr0294/dais`, added `origin` (`https://github.com/Vijendraitudr0294/dais.git`), connected GitHub (`Vijendraitudr0294`) to Render, and created Free-tier Neon Postgres project `dais` (`lively-frog-06118448`, Postgres 17, AWS US East 2 Ohio) after deleting the 30-day Render `dais-db`.
- `T-001`: Added `LICENSE` (Apache-2.0), `README.md` (pre-alpha, links to `PRD.md`), and `.gitignore`.
- `T-002`: Created `Cargo.toml` workspace with all 14 crates under `crates/` (`dais-core`, `dais-proxy`, `dais-classify`, `dais-policy`, `dais-capture`, `dais-vault`, `dais-undo`, `dais-receipts`, `dais-approvals`, `dais-hooks`, `dais-scan`, `dais-mcp`, `dais-cli`, `dais-log`).
- `T-003`: Added `docker-compose.yml` (Postgres 16 + MinIO) and `scripts/init-dev-vault.sh` (creates `dais-vault-dev` with 7-day GOVERNANCE object lock).
- `T-004`: Added `deny.toml` (licence allowlist from `AGENTS.md`) and `.github/workflows/ci.yml` (`fmt`, `clippy`, `build`, `test`, `cargo-deny`, plus `libclang-dev`).
- `T-006`: Added `bench/POLICY_LIST.md`, `bench/scenarios/setup.sql`, 10 incident-replay scenarios (`01`–`10`), and `bench/scenarios/run_all.sh`; all 10 scenarios ran against local Postgres and reproduced damage.
- `T-010`: Implemented `dais-core` (`error.rs`, `types.rs`, `config.rs`, `lib.rs`) with `Decision`, `ChangeRecord`, `Receipt`, `Mode`, and `.dais.yaml` loader + validation; 5 unit tests pass.
- `T-011`: Implemented `dais-proxy` (`error.rs`, `wire.rs`, `tls.rs`, `proxy.rs`, `examples/passthrough.rs`) with PostgreSQL v3 frame codec and upstream TLS (`tokio-rustls`). Verified with `psql` and `pgbench -M prepared` (50/50 txns, 0 failed, 248.45 tps).
- `T-012`: Implemented `dais-classify` (`pg_query` AST parser outputting `StatementKind`, `tables`, `has_where`, `functions`, `DdlType`) with 10 unit tests and a `cargo-fuzz` target in `crates/dais-classify/fuzz/`.
- `T-013`: Added `dais-classify::explain` (`EXPLAIN (FORMAT JSON)` row-count estimator for single `UPDATE`/`DELETE` statements, reading `ModifyTable` `Outer` child `Plan Rows` since Postgres sets `ModifyTable."Plan Rows"` to `0` without `RETURNING`). Verified with 4 unit/live-DB tests against `dais_bench` (`customers`=20, `users`=10, `events`=250).
- `T-014`: Implemented `dais-policy` (`PolicyEngine` compiling `.dais.yaml` `EnvironmentConfig` into Cedar policies with explicit `PolicyId`s for `dais_schema_protect`, `truncate`, `delete_without_where`, `update_without_where`, `drop_database`, `drop_table`, `drop_column`, `mass_write`, `unknown_function_write`, `agent_read_only_default`). 6 unit tests pass.
- `T-015`: Wired `dais-classify` + `dais-policy` into `dais-proxy` (`PolicySettings`, `check_sql_policy`, simple `'Q'` and extended `'P'`/`'S'` interception returning PostgreSQL `ErrorResponse` + `ReadyForQuery` with rule ID). Narrowed `dais_schema_protect` in `dais-policy` to `dais_capture` and `dais_quarantine` so `dais_bench` isn't matched as an internal schema. Verified `TRUNCATE` (`[rule: truncate]`) and `DELETE` without `WHERE` (`[rule: delete_without_where]`) are blocked through `dais-proxy`.
- `T-016`: Implemented shadow mode logging (`would_block` / `would_hold` via `tracing::warn!` + optional `ShadowEvent` sink, never logging row values or SQL literals) in `dais-proxy` when `Mode::Shadow` is active; 4 tests pass in `dais-proxy`.
- `T-017`: Implemented `dais-proxy::detect` (`is_production_target` by env/host/size, `parse_startup_params`, `detect_agent_identity`) and wired read-only-by-default enforcement for agent identities in production (`agent_read_only_default`); 7 tests pass in `dais-proxy`.
- `T-018`: Implemented `dais-proxy::session` (`SessionTags`, `build_set_local_sql`, SQL literal escaping) and wired transaction-scoped `BEGIN; SET LOCAL dais.session / dais.agent / dais.decision;` + auto-`COMMIT`/`ROLLBACK` (or `SET LOCAL` inside existing transactions) into `dais-proxy`. Verified live with `psql` (`INSERT ... RETURNING current_setting(...)` returned `S1|psql|dec_1`).
- `T-019`: Implemented `dais-capture` (`dais_capture.changes` schema per `ARCHITECTURE.md` §4.1, `capture_row_change()` trigger function, `install_triggers`, `uninstall_triggers`, `discover_protected_tables`). Verified INSERT/UPDATE/DELETE and FK cascade capture with `dais.*` session tags (5 captured rows, all tagged `S_CAP_1`, `cursor-42`, `dec_99`).
- `T-020`: Extended `dais-classify` (`touches_dais_internal`), `dais-policy` (`dais_schema_protect`), and `dais-proxy` to block `DROP TRIGGER dais_capture_trg`, `ALTER TABLE ... DISABLE TRIGGER`, `DROP SCHEMA dais_capture`, `DROP FUNCTION dais_capture.*`, and DML on `dais_capture.changes`; 9 tests pass in `dais-proxy`.
- `T-021`: Implemented `dais-capture::dry_run` (`dry_run_preview`, `aggregate_counts`, `DryRunReport`, `TableDryRunCount`) running held writes in `BEGIN; SET LOCAL dais.session = 'dryrun_...'; ...; ROLLBACK;` and collecting per-table counts from `dais_capture.changes` without persisting any changes.
- `T-022`: Implemented soft `DROP TABLE` rewrite (`dais-classify::extract_drop_table_targets`, `dais-proxy::quarantine` moving tables into `dais_quarantine.<schema>__<table>__<ts>`, wired into `dais-proxy`) and `dais restore-table` in `dais-cli`.
- `T-023`: Implemented `dais-vault` (`error.rs`, `kms.rs` with `KeyProvider` trait + `LocalKeyProvider` dev key file, `batch.rs` with `.dais` binary header + AES-256-GCM envelope encryption + `(project, env)` AAD binding + SHA-256 batch hash). Round-trip, tamper, and AAD binding tests included.
- `T-024`: Implemented `dais-vault::store` (`VaultStore` trait, `S3VaultStore` using `aws-sdk-s3` with `GOVERNANCE` Object Lock and custom MinIO endpoint, `InMemoryVaultStore` with retention & outage simulation) and `dais-capture::shipper` (`ship_records_with_retry`, `ship_pending_batch` deleting local rows only after vault confirmation).
- `T-025`: Implemented `dais-undo` (`error.rs`, `scope.rs` with `UndoScope` + `filter_in_commit_order`, `inverse.rs` with `InverseOp`, `build_inverse_ops`, SQL renderer, and `proptest` property test proving random agent changes undone equal pre-agent state).
- `T-026`: Implemented `dais-undo::conflict` (`plan_undo`, `UndoPlan`, `RowResolution` for `Safe` / `ColumnMerged` / `Conflict` / `Refused`, `ConflictChoice`, `format_preview`, and `proptest` verifying interleaved human edits are always preserved).
- `T-027`: Implemented `dais-undo::apply` (`order_ops_for_fk`, `query_fk_edges`, `apply_undo_in_tx` with `BEGIN; SET CONSTRAINTS ALL DEFERRED;`, batching, and pre-commit verification + `row_checksum`), with Replit-style and PocketOS-style recovery tests.
- `T-028`: Added 12 integration tests in `crates/dais-undo/tests/edge_cases_prd_7_5.rs` covering all PRD §7.5 edge cases (#1–#12), completing **Phase 1 (Core build)**.
**Next step:** T-030 (Phase 2 start) — mark `T-030` `in progress` in `TASKS.md`, implement `dais-receipts` (canonical JSON, SHA-256 hash chain, `ed25519-dalek` signing, and `dais verify` offline verification).
**Problems / broken things:**
- Local Docker was stopped (`docker compose down`); online Neon Postgres `dais` (`lively-frog-06118448`) is ready via `DAIS_TEST_DATABASE_URL`.
- GitHub Actions CI (`https://github.com/Vijendraitudr0294/dais/actions/runs/47562098396`, commit `8fb9e3b`) is **100% green**: both `Build, Test, Lint, Fmt` (1m 1s) and `Licence & Dependency Check (cargo-deny)` (38s) passed.
**New dependencies:**
- `serde` 1.x (`MIT OR Apache-2.0`), `serde_json` 1.x (`MIT OR Apache-2.0`), `serde_yaml` 0.9 (`MIT OR Apache-2.0`), `thiserror` 2.x (`MIT OR Apache-2.0`)
- `bytes` 1.x (`MIT`), `tokio` 1.x (`MIT`), `tracing` 0.1 (`MIT`)
- `tokio-rustls` 0.26 (`MIT OR Apache-2.0`), `rustls` 0.23 (`Apache-2.0 OR ISC OR MIT`), `rustls-native-certs` 0.8 (`Apache-2.0 OR ISC OR MIT`, replaced `webpki-roots` which uses `CDLA-Permissive-2.0`)
- `pg_query` 6.2.1 (`BSD-3-Clause`), `tokio-postgres` 0.7 (`MIT OR Apache-2.0`)
- `cedar-policy` 4.15.0 (`Apache-2.0`)
- `aes-gcm` 0.10 (`MIT OR Apache-2.0`), `sha2` 0.10 (`MIT OR Apache-2.0`), `tempfile` 3 (`MIT OR Apache-2.0`, dev-dep)
- `async-trait` 0.1 (`MIT OR Apache-2.0`), `aws-config` 1 (`Apache-2.0`), `aws-sdk-s3` 1 (`Apache-2.0`), `time` 0.3 (`MIT OR Apache-2.0`)
- `proptest` 1 (`MIT OR Apache-2.0`, dev-dep)
*(Note: `deny.toml` also allows `Unicode-3.0` for `unicode-normalization`/`unicode-properties` and `Apache-2.0 WITH LLVM-exception` for `ar_archive_writer`, a `cedar-policy-core` build dependency.)*
**Decisions made:**
- Created `GEMINI.md` pointing to `AGENTS.md` (recorded below in 2026-12-05 planning entry too).
- Used `cgr.dev/chainguard/minio:latest` and `cgr.dev/chainguard/minio-client:latest` for local dev MinIO.
- Used `unsafe_code = "forbid"` in `[workspace.lints.rust]`.
- Recorded in `ARCHITECTURE.md` §8 #3: custom PostgreSQL v3 wire-frame codec on `tokio` + `tokio-rustls` instead of `pgwire` for transparent pass-through + frame interception.
**Open questions:** none new (T-005 customer interviews remain with founder).
**Proposals (not built):** none.

### 2026-12-05 — Claude Code (planning session)
**Tasks touched:** none started (planning only)
**What changed:** Created project docs: `PRD.md` (v1.0), `ARCHITECTURE.md` (v1.0), `AGENTS.md`, `CLAUDE.md`, `TASKS.md`, `PROGRESS.md`.
**Next step:** T-000 — install Git on the founder's machine (Git wasn't found on this computer), create the repository, commit these docs. Then T-001 and T-002.
**Problems / broken things:** Git is not installed on this computer.
**New dependencies:** none yet.
**Decisions made:**
- v0.1 scope = PRD section 7.1 (F-01 to F-27, F-28 stretch).
- Repository licence Apache-2.0; future team server AGPL-3.0 (recommended, to confirm); CLA from first outside PR; register trademark.
- Capture method v0.1 = triggers (logical decoding later).
- Policy engine = Cedar.
- Antigravity workspace rules: created `GEMINI.md` pointing to `AGENTS.md` (Antigravity also natively reads `AGENTS.md` and `.agents/rules/*.md`).
**Open questions:**
1. ~~Product / CLI name~~ **Decided 2026-12-05: keep "DAIS" and the command `dais`.** Before launch, check trademark availability and whether `dais` is free on npm and crates.io (use a scoped npm name like `@dais/cli` if taken).
2. ~~Which rules file Antigravity reads (to point it at `AGENTS.md`).~~ **Answered 2026-12-05: Antigravity natively reads `AGENTS.md` and `GEMINI.md` (as well as `.agents/rules/*.md`); created `GEMINI.md` pointing to `AGENTS.md`.**
3. Founder to fill in the Contacts table in `PRD.md`.
**Proposals (not built):** none.
**Reminder:** before writing the undo engine (T-025), read the eterdb and pg_brakes code for ideas (don't copy code) and note differences here.
