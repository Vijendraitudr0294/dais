# DAIS — Digital Asset Immune System
## Master engineering roadmap: next evolution of the existing DAIS product

**Planning date:** 2026-12-10  
**Supplied baseline:** `main` @ `4a1775e`  
**Existing licensing:** `MIT OR Apache-2.0` (as supplied)  
**Status:** Proposed engineering specification; repository audit and implementation verification pending.  
**Audience:** Founder, security architects, Rust engineers, Codex/Claude Code, pilot customers and reviewers.

> **Non-negotiable:** Upgrade the existing DAIS repository in place. Do not create a new product, rewrite the existing v0.1/v0.2 engine, discard its history, or rebuild functionality already implemented. Every capability below must be reconciled with the actual HEAD before coding. The six previously reported completion gaps may already be fixed; verify rather than assume either way.

## Contents

1. Product objective and market evidence
2. Existing baseline and compatibility contract
3. Release-blocking completion gaps
4. Target architecture and threat model
5. Shared security control plane and adapter contract
6. Twenty capability work packages
7. PQC hardening and migration coverage
8. Data, APIs, CLI, dashboard and deployment
9. Security validation and acceptance criteria
10. Upgrade, rollback and release engineering
11. Prioritized roadmap and pilot strategy
12. Master engineering instruction and references

---

# 1. Product objective and market evidence

## 1.1 Mission

Protect critical digital assets against unauthorized or unintended autonomous actions; preserve recoverable state; produce independently verifiable evidence; and help organizations discover and migrate quantum-vulnerable cryptography.

**Prevent · Control · Detect · Recover · Prove**

DAIS should be one integrated, self-hostable platform with PostgreSQL as its initial mature protection surface. The next commercial wedge is preventing an AI agent from destroying a database or its backups through an infrastructure API outside the SQL firewall. Agent identity, narrowly scoped access and cloud backup protection are prerequisites for trustworthy extension beyond PostgreSQL.

## 1.2 Market evidence and implications

| Evidence (as of planning date) | Product implication | Boundary |
|---|---|---|
| Cloudflare announced Project Quantum Leap on 2026-12-03, accelerating its full PQC target to 2027 [R1]. | Continue verified key establishment, signature migration, certificate discovery and crypto agility. | Cloudflare's target is not a deadline applicable to every customer; no affiliation implied. |
| Google Cloud published enterprise PQC preparation guidance on 2026-12-04 [R2]. | Build continuous asset inventories, migration planning and verified cryptographic policy. | Compete on supported local enforcement, not on replacing cloud provider controls. |
| NIST finalized PQC transition guidance in October 2026; FIPS 203/204/205 were published in August 2024 [R3–R5]. | Prioritize long-lived sensitive traffic, authentication and software trust separately. | Implementing standardized algorithms does not constitute FIPS module validation. |
| A reported April 2026 PocketOS incident involved deletion of production data and volume-level backups via a cloud API; later reporting describes provider-assisted recovery [R6–R7]. | Add infrastructure action controls, separated backup permissions and restore drills. | A SQL-only proxy cannot intercept this class of action. A reported incident is not a measured demand forecast. |
| OWASP's 2026 agentic application risk taxonomy and Agent Control Standard work [R8–R9]. | Use explicit identity, authorization, scoped delegation, isolation, approval and containment tests. | Alignment is not certification or proof that every attack is prevented. |
| NVIDIA OpenShell offers agent runtime isolation and policy-based resource control [R10]. | Integrate existing sandbox runtimes and add DAIS recovery and evidence rather than build a new hypervisor. | Runtime integration must be tested and cannot protect resources outside its boundary. |
| AWS Backup offers isolated recovery features [R11–R13]. | Use native immutability and cross-account recovery with independent credentials. | Service, region and account-specific limitations must be assessed. |
| MCP authorization guidance and GitHub SARIF ingestion [R14–R17]. | Build standards-aware MCP gateway and CI scanning integrations. | No claim of universal protocol compatibility. |

## 1.3 Competitive positioning (qualitative, not exhaustive)

| Market category / examples | DAIS differentiation hypothesis |
|---|---|
| PQC migration: Cloudflare, IBM Quantum Safe, SandboxAQ | Developer-first cryptographic evidence and migration linked to action enforcement and recovery. |
| Agent runtime security: NVIDIA OpenShell, Palo Alto Prisma AIRS, agent gateways | Recovery-aware resource authorization and infrastructure-specific blast-radius controls. |
| Database governance: Bytebase and existing database security tools | AI-specific action approvals, before-image capture and conflict-aware undo. |
| Cloud backup and IAM services | Coordinate native controls, independent recovery evidence and agent action policies; do not replace cloud infrastructure. |

Validate differentiation with customer interviews, pilots and actual competitor evaluations. No claim that individual DAIS features are unique or that competitors lack them.

## 1.4 Scope and non-goals

- **First priority:** finish and verify shipped functionality, then protect agent access to PostgreSQL and AWS database/backup infrastructure.
- **Second priority:** enforce MCP actions, infrastructure-as-code, filesystem/Git protections, selective recovery and DLP in bounded environments.
- **Later:** runtime crypto discovery, PKI, organization-wide migration, software attestation, agent memory and security graph.
- No quantum hardware or external LLM service is required for core protections. Do not add a compulsory cloud control plane or telemetry.
- No universal rollback of irreversible operations; no guarantee against a fully compromised host, account root or all administrators; no unqualified quantum-safe, unbreakable, or production-ready claims.
- No automatic changes to arbitrary customer production systems. Integrations must be authorized, narrowly scoped, verified and reversible where feasible.

# 2. Existing baseline and compatibility contract

## 2.1 All 21 supplied workspace crates

The following is the founder-supplied inventory, not an independent code audit. At Phase 0 compare this table to `cargo metadata`, the checked-out source, feature flags, tests, packaging and actual behavior. Report each item as `verified`, `partial`, `missing`, or `not tested`.

| # | Crate | Existing functionality to preserve |
|---:|---|---|
| 1 | `dais-core` | Config, shared types and interfaces. |
| 2 | `dais-classify` | `pg_query` AST classifier, EXPLAIN estimator, AST-only summaries, COPY/FDW/role/replication hardening. |
| 3 | `dais-policy` | Cedar policy engine and `ApprovedPolicyGuard`. |
| 4 | `dais-proxy` | PostgreSQL wire proxy, `dais_quarantine`, `SET LOCAL` tagging, kill switch, lockdown and hybrid PQC TLS. |
| 5 | `dais-capture` | Trigger DDL and batch shipper. |
| 6 | `dais-vault` | AES-256-GCM envelope encryption, `LocalKeyProvider`, `CloudKmsBackend`, S3 Object Lock, `OperationJournal`, `KekUsageTracker`. |
| 7 | `dais-undo` | Conflict-aware selective undo preserving newer human edits. |
| 8 | `dais-receipts` | Ed25519 v1 hash-chain receipts, v2 Ed25519 + ML-DSA-65 receipts, v0.1 checkpoints. |
| 9 | `dais-approvals` | Approval queue, Slack HMAC callbacks, `ApprovalBinding` context digests. |
| 10 | `dais-log` | Hash-only decision logging and weekly reporting. |
| 11 | `dais-hooks` | Claude Code, Cursor, Antigravity shell controls and OSV package gate. |
| 12 | `dais-mcp` | Read/request-only stdio MCP server. |
| 13 | `dais-crypto` | ML-KEM-768/1024, ML-DSA-65/87, Ed25519, AES-256-GCM, SHA-256/384/512, HKDF-SHA256, zeroization. |
| 14 | `dais-keys` | KeyStore, purpose separation, rotation and revocation. |
| 15 | `dais-gateway` | Paired X25519MLKEM768 tunnel. |
| 16 | `dais-scan` | Secrets, backups, PQC detection across Rust/Python/JS/TS/Go/Java/C++, Docker/K8s/PEM/lockfiles. |
| 17 | `dais-cbom` | CycloneDX 1.6 JSON cryptographic inventory. |
| 18 | `dais-risk` | HNDL scoring. |
| 19 | `dais-migrate` | Controlled PQC migration. |
| 20 | `dais-dashboard` | Embedded local web UI. |
| 21 | `dais-cli` | CLI plus existing `packages/dais-cli` npm wrapper. |

## 2.2 Supplied CLI baseline

Preserve command names, input/output compatibility and documented exit codes unless an explicit versioned change is approved.

- Setup/protection: `dais init`, `dais approve`, `dais reject`, `dais undo`, `dais restore-table`, `dais kill`, `dais lockdown`, `dais hook`, `dais mcp`.
- Audit/reporting: `dais history`, `dais report`, `dais verify`.
- PQC/migration: `dais scan --pqc`, `dais cbom generate`, `dais risk assess`, `dais migrate plan|dry-run|apply|verify`, `dais tls inspect`, `dais gateway`, `dais dashboard`.

## 2.3 Mandatory compatibility contract

- Retain git history, existing workspace, license files and npm distribution; audit new dependencies for license compatibility.
- Preserve policies, approval history, keys, encrypted before-images, journal state, existing receipts and checkpoints, configuration files, documented APIs and agent integrations.
- Introduce additive versioned schemas; read legacy data without silently changing its security interpretation. Do not rewrite signed historical bytes.
- Keep legacy verification explicit; new strict mode must never treat a legacy classical receipt as hybrid verified.
- Migration must be idempotent, restartable, auditable and tested against real legacy fixtures. An old binary must not write to an incompatible upgraded store.
- New modules are logical boundaries, not a mandatory crate count. Reuse current types, adapters and services before adding crates.
- No silent security downgrade, unauthorized production deployment, hidden telemetry, or unapproved change to license/business model.

## 2.4 Phase 0 audit outputs

Read `Cargo.toml`, `Cargo.lock`, `SECURITY.md`, existing tests, scripts, CI, schemas, docs and release packaging. Record actual HEAD and dirty worktree; use the supplied commit as historical baseline and identify later changes. Do not reset or overwrite user work.

Suggested read-only/local checks (adapt to CI and available tools):

```sh
git status --short
git rev-parse HEAD
git log -1 --oneline
cargo metadata --locked --format-version 1
cargo fmt --all -- --check
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
```

Feature combinations, platform-specific checks, dependency auditing, fuzzers and integration tests must be discovered from actual repository configuration. Do not run integration suites against production. Record unavailable checks as not run, with reason. Produce `docs/audit/baseline.md`, `docs/threat-model.md`, `docs/architecture/`, a compatibility matrix, test evidence and ticket backlog before large changes.

# 3. Six reported completion gaps — verify before implementing

| ID | Gap | Implementation requirements | Acceptance evidence |
|---|---|---|---|
| G01 | `dais proxy start` | Wire existing `ProxyServer` into CLI with config validation, safe bind default, graceful shutdown, health and readiness; no credential logging. | One-command sandbox launch, real SQL roundtrip, strict policy rejection and graceful shutdown tests. |
| G02 | SARIF + GitHub Action | Export SARIF 2.1.0 with stable rule IDs/fingerprints, secret redaction, relative paths and documented exit codes; use least workflow permissions; never expose secrets to untrusted PRs. | Valid SARIF, fixture regression, GitHub ingestion where available, local fallback. |
| G03 | `dais verify --require-hybrid` | Route v2 verification through existing receipt engine; verify both signatures and trusted signer identities; separate legacy checkpoint verification. | Missing/invalid/substituted signature rejected; valid hybrid passes; legacy explicitly labeled. |
| G04 | Live AWS KMS adapter | Implement `CloudKmsBackend` using supported SDK; use least privilege, encryption context, explicit key IDs and bounded retries; distinguish local vs managed key semantics. | Test account wrap/unwrap, wrong context rejection, key disabled and timeout behavior; no fallback to local key. |
| G05 | Inbound TLS, metrics and alerts | Add inbound hybrid TLS where protocol/client supports it; verify each leg independently. Expose authenticated or local metrics and redacted alerts; bound label cardinality. | Client-to-proxy and proxy-to-server tests; strict classical fallback rejected; metrics do not leak queries/keys. |
| G06 | Interactive dashboard | Use existing log, approvals and undo services; enforce server-side RBAC, authenticated sessions, CSRF protection, approval binding and revalidation. | Browser workflow for history, approve/reject and undo preview; authorization, CSRF and stale approval tests. |

**Gate:** if any gap is already implemented and passes the required tests, mark verified and move on. If implementation exists but tests fail, fix it rather than create parallel code.

# 4. Target architecture and threat model

## 4.1 Logical architecture

```mermaid
flowchart TD
    A[AI agents and applications] --> I[Identity and credential broker]
    I --> G[Protocol-specific enforcement gateways]
    G --> P[Existing Cedar policy and risk engine]
    P --> H[Approval and impact preview]
    H --> X[Authorized execution adapters]
    X --> DB[PostgreSQL]
    X --> C[Cloud and backup APIs]
    X --> F[Files and Git]
    X --> T[MCP and IaC tools]
    X --> V[Isolated vault and operation journal]
    V --> U[Conflict-aware recovery]
    P --> R[Hybrid receipts and external checkpoints]
    X --> R
    U --> R
    S[Crypto discovery CBOM risk and migration] --> P
    S --> R
    M[Admin console CLI and monitoring] --> P
    M --> H
    R --> M
```

Arrows are logical dependencies, not permission to share private keys or unrestricted access. The execution adapter is trusted only within its assigned resource and credential scope. The dashboard is not an enforcement boundary by itself.

## 4.2 Trust boundaries

| Boundary | Required isolation |
|---|---|
| Agent workload | No raw production credentials, policy signing keys, vault administration or unrestricted network paths. |
| Enforcement data plane | Mediates covered actions; uses scoped executor identity; resource-specific protocol checks. |
| Control plane | Independent administrator authentication and policy management; versioned changes and signed evidence. |
| Vault and keys | Independent permissions and retention; agents cannot read or delete recovery objects or disable key protection. |
| Evidence plane | Public verification material and independent checkpoint storage; deletion detection anchored outside mutable logs. |
| Recovery operator | Distinct authorization, scoped restore privileges, preview and approval. |
| Cloud/IAM and runtime | External controls ensure agents cannot directly reach protected resource APIs or bypass the proxy. |

## 4.3 Threat model

| Threat | Mitigation | Residual limitation |
|---|---|---|
| Malicious or confused agent | Deterministic authorization, session limits, restricted credentials | Unmediated actions are outside coverage. |
| Prompt injection or poisoned tool output | Treat content as untrusted; enforce action policy independently | Detection is not a complete security boundary. |
| Direct cloud API or database bypass | IAM explicit denies, controlled routing, separate principals, network policy | Root or privileged infrastructure admins may bypass unless independently constrained. |
| Privilege escalation or confused deputy | Audience-bound credentials, resource scopes, delegation limits | Identity provider compromise remains a risk. |
| Approval replay or TOCTOU | Canonical context binding, expiration, single-use consumption, precondition recheck | Provider APIs without atomic preconditions may require stricter handling. |
| Vault/backup loss | Independent accounts/roles, immutable retention, restore drills | Backup retention, provider outages and key availability still matter. |
| Quantum decryption | Negotiated approved hybrid key establishment on each protected link | Past captured traffic cannot be retroactively secured. |
| Future signature forgery | Hybrid signatures, versioned trust and anchored evidence | Classical historical signatures cannot gain retroactive authenticity. |
| Supply-chain compromise | Dependency review, signed builds, reproducible provenance | Trusted build systems and maintainers remain attack surfaces. |
| DoS and cascading failures | Bounds, budgets, timeouts, circuit breakers | Fail-closed protection can reduce availability. |
| Data theft through reads | Column permissions, masking, export limits, egress policy | DLP is not perfect; authorized or covert leakage remains possible. |
| Host/root compromise | External trust boundaries, independent credentials, separate backups | No guarantee within a fully compromised trust domain. |

# 5. Shared security control plane and adapter contract

## 5.1 One action model across resource types

Extend existing `dais-core`, `dais-policy`, `dais-approvals`, `dais-vault`, `dais-receipts` and `dais-undo`. Do not duplicate their policy logic per adapter. Proposed action envelope (illustrative schema, reconcile with actual types):

```yaml
schema_version: 1
action_id: unique-id
idempotency_key: opaque-id
tenant_id: organization-id
agent_id: workload-id
session_id: short-lived-session
delegated_by: authorized-principal
resource:
  kind: postgres | cloud | backup | mcp | filesystem | git | iac
  id: canonical-resource-id
  environment: staging | production
operation: canonical-operation
arguments_digest: sha256-of-canonical-arguments
resource_version: provider-version-or-precondition
policy_digest: approved-policy-digest
risk: bounded-risk-class
impact: estimated-resource-count-and-sensitivity
approval_id: optional-bound-approval
expires_at: timestamp
```

Actual arguments may contain secrets; do not persist them by default. Canonicalize resource IDs and authorization inputs before policy evaluation. Never accept tenant or agent identity solely from a caller-provided field. Use the authenticated context.

## 5.2 Proposed adapter contract

Each adapter should implement capabilities equivalent to the following, without imposing a new trait if existing interfaces suffice:

```text
classify(action, trusted_context) -> normalized_action
preview(normalized_action) -> impact + preconditions + coverage
prepare_recovery(normalized_action) -> durable_recovery_ref OR unsupported
execute(authorized_action, idempotency_key) -> provider_result
reconcile(action_id, provider_result) -> committed | aborted | uncertain
verify(action_id) -> observed_postconditions
preview_undo(recovery_ref) -> conflicts + recovery_plan
apply_undo(approved_recovery_plan) -> verified_result
```

Explicitly report whether an action is reversible, partially reversible or irreversible. Unsupported or unknown side effects are denied in strict protected scope. Preview is read-only unless performed inside an explicitly authorized isolated simulation; a transaction rollback cannot undo external effects.

## 5.3 Execution state machine

```mermaid
stateDiagram-v2
    [*] --> Received
    Received --> Denied: policy rejection
    Received --> AwaitingApproval: approval required
    Received --> Prepared: policy allows
    AwaitingApproval --> Denied: rejected or expired
    AwaitingApproval --> Prepared: bound approval and recheck
    Prepared --> Executing: recovery evidence durable
    Executing --> Committed: confirmed success
    Executing --> Aborted: confirmed no commit
    Executing --> Uncertain: timeout or crash
    Uncertain --> Committed: reconciliation
    Uncertain --> Aborted: reconciliation
    Committed --> RecoveryPreview: authorized recovery request
    RecoveryPreview --> Recovered: approved conflict-safe undo
    RecoveryPreview --> Conflict: newer change or unsupported action
```

No blind retry of an uncertain destructive operation. Persist intent and idempotency references before dispatch; reconcile with the provider. Record denied decisions as well as successful execution. Cross-system atomicity must not be assumed. If recovery evidence is required and cannot be durably stored, deny execution.

## 5.4 Approval and evidence invariants

- Bind approvals to actor, session, exact target, arguments digest, resource version, policy digest, impact budget, expiry and purpose. Approval is single-use and atomic with budget reservation where feasible.
- Re-evaluate authorization, resource preconditions and policy immediately before execution. Stale plans require fresh authorization.
- Build impact summaries independently of the requesting agent; redact sensitive data and limit summary size.
- Slack approval: verify request signatures, freshness and replay resistance; map approver identity to authorized role. A chat callback is not authorization by itself.
- Use existing hybrid receipt format where applicable, version new resource fields compatibly, and anchor chains externally. Include decision, outcome, observed postconditions, key IDs and relevant references; never store plaintext credentials or unnecessary customer data.
- Receipt verification proves signature and integrity relative to trust anchors, not truth of all claimed real-world events.

# 6. Twenty capability work packages

Priority: **P0** immediate safety/adoption, **P1** after core controls, **P2** later. All are proposed; audit for overlap first. New crate names are suggestions only.

## WP01 — Agent identity (P0)

**Extend:** `dais-core`, `dais-policy`, `dais-keys`; optional `dais-identity`.

- Register distinct workload identities, tenant, environment, owner and approved task purpose; use an existing identity provider or workload identity standard rather than custom authentication.
- Issue bounded sessions with expiration, audience, allowed resources and actions; support revocation and mapping to existing agent integrations.
- Enforce identity on server side; deny unknown, expired, revoked or cross-tenant sessions; handle clock skew and audit identity events.
- **Acceptance:** forged identity fields fail; a staging session cannot touch production; revocation prevents new actions within a measured bound; tests verify tenant isolation.

## WP02 — Universal MCP enforcement gateway (P0)

**Extend:** `dais-mcp`, `dais-policy`, `dais-approvals`.

- Preserve existing stdio read/request-only mode. Add a separate, explicitly configured mediated client/server path for approved remote or local MCP servers.
- Pin server identities and tool schemas/versions; validate arguments, allowed methods and result sizes; require reauthorization for material tool changes.
- Enforce MCP transport authorization and token audience validation; never pass through a caller token to an unrelated downstream service. Use appropriate controls for stdio vs HTTP.
- Treat tool descriptions, returned content, resource links and embedded instructions as untrusted. Restrict network access, redirects, and unknown destinations.
- **Acceptance:** unauthorized tool calls, schema changes, expired or wrong-audience credentials, oversized payloads and attempts to reach unapproved servers are blocked; legacy MCP integration continues functioning.

## WP03 — Just-in-time credential broker (P0)

**Extend:** `dais-keys`, `dais-proxy`; optional broker service.

- Issue narrowly scoped database/cloud credentials through trusted provider mechanisms (e.g. temporary AWS role credentials); restrict environment, resource and duration.
- Prefer broker-mediated actions when credentials cannot be safely narrowed. Do not expose executor credentials in agent prompts, files or logs.
- Handle renewal, expiry, revocation, connection pools and in-flight operation behavior. Provider revocation may not invalidate every existing session immediately; document and measure it.
- **Acceptance:** no long-lived production tokens in agent environment; direct forbidden calls fail at provider; expiry/revocation behavior verified; credential redaction tested.

## WP04 — Prompt injection and tool misuse defence (P1)

**Extend:** `dais-classify`, `dais-mcp`, `dais-policy`.

- Track provenance of instructions and tool output; separate untrusted content from policy and approved task intent.
- Optional local risk signals may flag suspicious inputs; deterministic authorization must decide actual access regardless of model output.
- Add approved fixtures for indirect injection, poisoned tool descriptions and misleading approval text; no production exploitation.
- **Acceptance:** unauthorized actions remain blocked even when classifier misses an injection; false positives are recorded and manageable.

## WP05 — Cumulative blast-radius budgets (P0)

**Extend:** `dais-policy`, `dais-approvals`, `dais-proxy`.

- Per session/tenant budgets for modified rows, files, resources, API calls, exported bytes, cost where reliably measurable and operation duration.
- Atomic reserve/commit/release; prevent concurrent actions bypassing aggregate limits. Estimates are not guarantees: account for actual effects and deny or stop before overshoot where supported.
- Define conservative behavior for unknown effects, nested calls, cascades, retries and distributed policy outages.
- **Acceptance:** parallel operations cannot exceed reserved budget; retries do not double-count or reset the budget; override requires scoped human approval; audit contains actual usage.

## WP06 — Runtime isolation (P1)

**Extend:** `dais-hooks`; integrate reviewed runtimes such as OpenShell, containers or stronger VM isolation where needed.

- Deny-by-default egress, restricted mounts, non-root runtime, resource limits, short-lived workload identity and control plane outside agent reach.
- Route sensitive actions through gateways; prevent access to host sockets, control credentials, vault and unapproved endpoints.
- Existing hooks remain useful UX/policy signals, not unbypassable isolation. Document host and platform limitations.
- **Acceptance:** shell-independent actions cannot reach protected resources directly; filesystem and network policy verified from sandbox; runtime escape assumptions documented.

## WP07 — AWS cloud infrastructure action firewall (P0)

**Extend:** `dais-policy`, `dais-approvals`, `dais-receipts`; optional `dais-cloud`.

- Begin with a narrowly scoped AWS RDS and AWS Backup adapter. Inventory target account, region, resource ID, tags, environment, ownership and backup status using read-only access.
- Classify destructive database, snapshot, retention, backup and related security changes; mediate through independent executor; use native IAM/SCP/resource policies and routing to block direct agent access.
- Use native deletion protection and backup controls; require explicit approvals and verified preconditions. If a destructive action cannot be safely reversed, default-deny for agent role.
- Ingest CloudTrail/provider events for reconciliation and anomaly alerts; do not confuse asynchronous detection with prevention.
- **Acceptance:** test-account direct agent deletion denied; gateway blocks unapproved action; approved supported action in disposable environment generates verifiable receipt; provider timeout reconciled without duplicate deletion.

## WP08 — Filesystem immunity (P1)

**Extend:** `dais-vault`, `dais-undo`, `dais-policy`; optional `dais-fs`.

- Start with an explicitly mounted protected workspace. Use sandbox/kernel-mediated access or a controlled filesystem interface; shell hooks alone are insufficient.
- Capture encrypted before-images and metadata for supported file mutations; handle atomic replace, rename, symlinks, path traversal, permissions, hard links and large files conservatively.
- Use version/hash checks and safe atomic writes for restoration; preserve newer human modifications, show conflicts and enforce retention policy.
- **Acceptance:** authorized file change captured; forbidden path denied; external symlink cannot bypass scope; undo preserves newer edits; crash leaves reconcilable journal.

## WP09 — Git immunity (P1)

**Extend:** `dais-hooks`, `dais-policy`, `dais-vault`, `dais-undo`; optional `dais-git`.

- Start with protected branches, repository deletion controls, force-push prevention and approved ref changes using server-side native policies/integrations.
- Capture ref/object recovery references in independent storage where allowed; support conflict-aware restoration via new branch or reviewed changes rather than blindly rewriting history.
- Distinguish working tree, local Git, hosted Git and organization administration scopes; do not promise recovery of objects never captured or retained.
- **Acceptance:** direct unauthorized protected ref changes fail; recovery creates safe reviewable state; newer human commits preserved; sensitive repository content remains local or in authorized vault.

## WP10 — Backup immunity (P0)

**Extend:** `dais-vault`, `dais-scan`, cloud adapter.

- Discover backup coverage, retention, deletion protection, ownership, restore permissions and key dependencies; report unverified controls distinctly.
- Integrate AWS native Vault Lock/logically air-gapped or cross-account backup features where supported; independently authorize restore and backup administration.
- Configure retention through human-approved changes only. Retention locks and key deletion can be irreversible; present impact and require appropriate administrative review.
- Schedule restore drills into isolated targets; measure recovery point and recovery time objectives; verify checksums or application-level consistency.
- **Acceptance:** agent cannot delete protected backup or alter retention in test account; independent role restores successfully; unavailable/deleted key scenario documented and tested where safe.

## WP11 — Infrastructure-as-code firewall (P1)

**Extend:** `dais-hooks`, `dais-policy`, `dais-approvals`.

- Parse Terraform plan JSON and Kubernetes proposed changes using supported tooling, classify deletes/replacements, privilege changes and security-impacting drift.
- Bind approvals to exact plan digest, state version, environment and provider identity; re-plan/reapprove after drift.
- For Kubernetes, integrate server-side admission and restricted RBAC as appropriate. For Terraform, control apply credentials and CI path. Never rely on wrapper alone.
- **Acceptance:** changed plan rejected; unauthorized apply blocked by actual provider permissions; dry-run does not mutate infrastructure; state artifacts and secrets protected.

## WP12 — Universal selective recovery (P1)

**Extend:** `dais-undo`, `dais-vault`, `OperationJournal`.

- Add typed recovery adapters for files, Git refs, versioned object storage and supported cloud configuration. Define capability matrix: exact, compensating, partial, restore-only or irreversible.
- Compare expected after-image/version before applying inverse changes; preserve later edits or surface conflict; account for dependencies and cross-resource operations.
- Use isolated recovery targets when necessary; do not blindly recreate resources or assume identical IDs, addresses or credentials.
- **Acceptance:** deterministic fixtures cover later edits, repeated undo, missing backups, uncertain operations and unsupported recovery; no silent overwrite of newer state.

## WP13 — Runtime cryptographic discovery (P1)

**Extend:** `dais-scan`, `dais-cbom`, `dais-risk`.

- Add authorized TLS probes and observed negotiations, runtime library/provider versions and container inventories; correlate with static findings.
- Distinguish configured, observed, inferred, unsupported and unverified algorithms. Preserve scan timestamp, endpoint and evidence confidence.
- Prefer passive or approved read-only observation; no production packet capture of plaintext secrets. Enforce scope, rate and output redaction.
- **Acceptance:** detects classical fallback despite hybrid-capable configuration; validates CBOM export; reports unknown coverage; never includes private keys or raw credentials.

## WP14 — Post-quantum PKI and certificates (P1)

**Extend:** `dais-crypto`, `dais-keys`, `dais-scan`; optional `dais-pki`.

- Inventory leaf/intermediate/root certificates, signature algorithms, trust anchors, expiry, ownership and certificate purpose.
- Integrate existing CA/PKI providers that support standardized PQC profiles. Test certificate chain, handshake signature, client authentication and revocation interoperability separately from KEM negotiation.
- Support staged issuance, trust distribution, rotation, revocation and historical verification. Do not invent a private certificate format or claim universal browser/client support.
- **Acceptance:** complete supported chain verified; untrusted/expired cert denied; compatibility matrix distinguishes key establishment and authentication; rollback cannot silently weaken policy.

## WP15 — Continuous crypto agility and migration (P1)

**Extend:** `dais-crypto`, `dais-migrate`, `dais-risk`, `dais-cbom`.

- Version approved suites and policy by scope; track deprecation, key ownership, provider capabilities and dependency relationships.
- Generate evidence-backed migration plans; stage approved changes, verify actual behavior, watch for regression and record results.
- Start with DAIS and documented PostgreSQL environments, then supported external adapters. Unsupported changes remain recommendations, not automatically applied edits.
- **Acceptance:** stale plan rejected; failed migration reconciled; downgrade alerts verified; historical data remains readable under explicit policy.

## WP16 — Software supply-chain security and PQC readiness (P1)

**Extend:** `dais-scan`, `dais-hooks`, `dais-receipts`; optional `dais-attest`.

- Produce release SBOM, dependency advisories, provenance and signed artifacts; pin CI dependencies and use isolated build environments.
- Add hybrid or PQC artifact signatures only where verification format and consumers support them; keep established ecosystem signatures and provenance compatible.
- Verify downloaded artifacts, trusted keys and policy before installation; separate signing roles from CI execution. Record algorithm coverage explicitly.
- **Acceptance:** modified artifact rejected; provenance matches commit and build; vulnerable dependency policy tested; no unsupported claim that standard signing ecosystem is quantum-safe.

## WP17 — Data exfiltration prevention (P0 for database basics; P1 broader DLP)

**Extend:** `dais-proxy`, `dais-classify`, `dais-policy`; optional `dais-dlp`.

- Start with native PostgreSQL roles, column restrictions, views/RLS where appropriate, sensitive field tagging, masking and row/byte/export quotas.
- Cover COPY and extended protocol paths; consider functions, encodings, aggregates, views and inference. Enforce result-stream bounds safely and maintain protocol state.
- Add sandbox egress restrictions for external destinations. Never assume keyword filters or regex masking are sufficient.
- **Acceptance:** agent cannot access restricted columns through tested paths; unauthorized export rejected; allowed masked reads correct; quota accounting and audit redaction verified. Document leakage limitations.

## WP18 — Continuous security testing (P1)

**Extend:** test suites and CI; optional `dais-test` library.

- Build synthetic authorized environments for policy, identity, MCP, SQL protocol, recovery, crypto and cloud configuration tests.
- Include malformed input, privilege boundaries, prompt injection fixtures, concurrency, timeouts, crashes and dependency failures.
- Run local/offline tests by default; paid or live cloud tests require explicit authorization and disposable resources.
- **Acceptance:** regression suite reproducible with documented commands; each finding maps to test and fix; no tests target unauthorized systems.

## WP19 — Automated incident containment (P0)

**Extend:** existing kill, quarantine and lockdown mechanisms.

- Suspend affected agent/session, revoke broker access, block new actions, restrict network where managed and preserve incident evidence.
- Define treatment of in-flight transactions and cloud requests; reconcile unknown results rather than claim cancellation.
- Use explicit incident severity, bounded actions, authorized escalation, operator acknowledgement and controlled recovery/unlock.
- **Acceptance:** compromised session blocked from new operations; unrelated tenant remains available; uncertainty accurately reported; unlock requires authorized approval; containment audit is verifiable.

## WP20 — Digital asset security graph (P2)

**Extend:** `dais-cbom`, `dais-risk`, `dais-dashboard`, logs.

- Link workloads, identities, permissions, resources, dependencies, cryptography, policies, recovery points and evidence.
- Start with existing metadata storage; avoid a dedicated graph database until justified. Record provenance, confidence and freshness; prevent sensitive cross-tenant correlations.
- Provide impact queries such as which agents can reach a production backup, or which service relies on a classical certificate.
- **Acceptance:** graph reflects verified and unknown relationships separately; access controls enforced on graph queries; stale edges flagged.

# 7. PQC hardening and migration coverage

Do not reimplement cryptographic primitives already supplied in `dais-crypto`. Review them, pin providers, test configuration and expand operational coverage. Use established standards and reviewed libraries.

| Area | Required action | Evidence |
|---|---|---|
| Key establishment | Existing ML-KEM-768/1024; prefer negotiated X25519MLKEM768 for supported TLS endpoints. | Provider test vectors and actual negotiation. |
| Authentication | Audit TLS certificate signatures, trust chain, client auth and service identity independently. | Approved profile and end-to-end interop tests. |
| Receipt signatures | Preserve v1 Ed25519; require both Ed25519 + ML-DSA-65 in hybrid mode. | Canonical signed payload, both verified under trusted keys. |
| Other signature profiles | Evaluate existing ML-DSA-87; SLH-DSA only if use case/library justify it. | Supported, reviewed profile; not mandatory for first release. |
| Symmetric storage | Retain AES-256-GCM; unique nonces per key, usage limits, AAD and protected DEK/KEK lifecycle. | Test vectors, nonce lifecycle tests, key isolation. |
| Hashing | Retain SHA-256/384/512 with versioned policy and security-purpose review. | Format compatibility and integrity verification. |
| Keys | Purpose separation, rotation, revocation, backup/recovery and provider capability checks. | Key usage and provider failure tests. |
| Vault history | Preserve original encrypted records and signed receipts. Use hybrid checkpoints over verified old hashes. | Legacy fixtures; historical authenticity caveat. |
| CBOM | Extend existing CycloneDX 1.6 implementation with runtime evidence; schema version migrations explicit. | Schema validation and deterministic findings. |
| HNDL risk | Evaluate confidentiality lifetime, exposure, sensitivity, migration lead time and evidence uncertainty. | Prioritized inventory with rationale. |

### Transport modes

- **Observe:** report actual cryptography without implying enforcement.
- **Compatible:** prefer approved hybrid algorithms; explicitly report and alert on permitted classical fallback.
- **Strict:** require configured TLS profile and validated peer identity before credentials or protected data; deny unsupported connections. Disable unsafe early data; session resumption allowed only after its security properties are verified.

Apply separately to agent→proxy, proxy→database, gateway↔gateway, management, vault and KMS links as relevant. Local sockets have different trust assumptions and must not be labeled PQC TLS. A paired gateway protects its tunnel, not legacy links on either end. Test self-hosted PostgreSQL, RDS/Aurora, Neon, Supabase, and other providers only within authorized supported versions; report each endpoint individually.

### Quantum claim rules

AES-256 is considered viable against anticipated quantum attacks when implemented and managed securely. SHA-256 is a hash, not a 256-bit encryption key. Quantum attacks affect different hash properties differently. Classical public-key algorithms such as RSA, ECDH, ECDSA and Ed25519 are vulnerable to sufficiently capable quantum computers. PQC is intended to resist known quantum attacks, not a guarantee of permanent security. Hybrid key exchange alone does not establish PQC authentication. FIPS-standardized algorithms do not make the DAIS build FIPS-validated. Do not imply past harvested traffic can be made safe retroactively.

# 8. Data, interfaces and deployment

## 8.1 Data entities (logical additions; reuse existing schemas)

| Entity | Essential metadata |
|---|---|
| Agent/session | Tenant, identity issuer, purpose, scope, expiry, status. |
| Resource | Canonical ID, provider, environment, owner, coverage, version. |
| Action | Normalized kind, context digest, lifecycle state, policy revision, correlation ID. |
| Budget | Scope, limit, reservation, consumption, expiry, unit. |
| Approval | Bound action/context, approver, expiry, decision, one-time use. |
| Recovery reference | Asset version, encrypted evidence reference, recovery capability, retention. |
| Receipt/checkpoint | Existing versioned signed payload, outcome, trusted keys and anchor. |
| Crypto finding | Algorithm, purpose, asset, evidence, confidence, timestamp, priority. |
| Migration plan | Source/target profile, preconditions, stages, approval and verification. |
| Incident | Scope, severity, containment state, evidence and resolution. |

Prefer data minimization, explicit retention, tenant scoping, encrypted sensitive fields and independently enforced vault permissions. Never store raw tokens or private key material in ordinary metadata. Validate destructive cleanup against retention, legal obligations and recovery policy.

## 8.2 Proposed CLI additions

These are target names only; preserve existing command syntax and avoid duplicates discovered in audit.

```text
dais proxy start|status
dais verify --require-hybrid
dais scan --pqc --format sarif
dais agent register|list|revoke
dais session inspect|revoke
dais policy test
dais budget inspect
dais mcp gateway start
dais cloud inventory|status
dais backup audit|restore-preview|verify
dais iac inspect
dais recovery preview|apply
dais crypto inventory
dais certificates inspect
dais incident status|contain
```

Use explicit environment and target selectors for mutating operations; no default production targeting. All mutations share the same approval and evidence path as API/dashboard actions. Document stable machine-readable exit codes and redacted JSON outputs.

## 8.3 Proposed management API

- Read: `/v1/agents`, `/v1/sessions`, `/v1/assets`, `/v1/actions`, `/v1/approvals`, `/v1/receipts`, `/v1/findings`, `/v1/migrations`, `/v1/incidents`.
- Mutating examples: `POST /v1/sessions/{id}/revoke`, `POST /v1/approvals/{id}/decision`, `POST /v1/recovery/preview`, `POST /v1/recovery/{id}/apply`, `POST /v1/incidents/{id}/contain`.
- Use authenticated context, server-side authorization, versioned schemas, pagination, request bounds, replay protection, idempotency, audit and consistent errors. No raw query execution endpoint with administrative credentials.
- Protect browser sessions and CSRF; local UI binds to loopback by default and still authenticates privileged actions. Do not expose metrics or admin endpoints publicly by default.

## 8.4 Dashboard and roles

Extend embedded `dais-dashboard`, rather than replacing it automatically. Views: overview with coverage status, agents/sessions, assets, firewall decisions, approvals, budgets, backups and restore drills, recovery/conflicts, receipts/checkpoints, PQC findings/CBOM, migrations, incidents, integrations and settings.

Roles: workload/agent, developer, approver, security administrator, infrastructure operator, recovery operator, auditor and organization administrator. Separation of duties for high-risk actions; auditor read-only; no agent access to policy administration, keys or raw recovery data. Tenant separation is mandatory before multi-tenant deployment.

## 8.5 Deployment and observability

- Preserve local binary, existing npm wrapper and self-hosted mode. Add container/systemd packaging as justified; Kubernetes deployment after trust boundaries and persistence are tested.
- Run vault, control plane and agent workloads under distinct principals. Use network rules, least privilege, secure storage, health/readiness checks and disaster recovery documentation.
- Prometheus metrics: actions by bounded type/outcome, policy latency, budget rejections, approval age, vault failures, TLS profile/violations, receipt verification failures, recovery conflicts, scanner errors, backup freshness and incident state. No raw SQL, customer values, keys or high-cardinality identity labels.
- Structured redacted logs, correlation IDs, alert routing to Slack/SIEM where configured, rate limiting and retry controls. Default local-only telemetry; customer opt-in for external reporting.
- Provide explicit coverage report: mediated resources, denied direct routes, monitored-only resources, supported recovery capabilities, unverified resources and provider limits.

# 9. Security validation and acceptance criteria

## 9.1 Mandatory test matrix

| ID | Test area | Pass criterion | Release stage |
|---|---|---|---|
| T01 | Existing workspace regression | All existing supported tests pass or documented blockers prevent release; compare v0.1/v0.2 fixtures. | All |
| T02 | Legacy data/CLI | Existing data, policies, receipts and commands remain compatible or have explicit tested migration. | All |
| T03 | SQL protocol coverage | Simple and extended query, bind/execute, transactions, multi-statement, COPY, functions, triggers, cascading changes, privilege and replication paths handled conservatively. | v0.2.x |
| T04 | Proxy bypass | Network and database roles deny direct agent access in protected deployment. | v0.2.x |
| T05 | Hybrid TLS | Approved group negotiated per leg; valid peer identity; credentials not sent if strict policy fails. | v0.2.x |
| T06 | TLS downgrade/resumption | Classical fallback denied in strict, explicitly reported in compatible; resumed sessions comply or are disabled. | v0.2.x |
| T07 | Crypto test vectors | Approved primitive known-answer tests and provider interop pass; no unreviewed crypto. | v0.2.x |
| T08 | Hybrid receipts | Both signatures, suite and signer authorization verified; malformed/substituted/missing signatures rejected. | v0.2.x |
| T09 | Chain/checkpoint integrity | Tampered, reordered, replayed or deleted records detected relative to trusted anchors. | v0.2.x |
| T10 | Historical verification | Old receipt bytes unchanged; legacy authenticity and checkpoint status reported separately. | v0.2.x |
| T11 | Vault lifecycle | Encryption and key usage limits enforced; unique nonce handling per key; inaccessible to agent. | v0.2.x |
| T12 | Journal crash consistency | Fault injection at prepare, execute, commit and evidence stages; uncertain results reconciled. | All |
| T13 | Conflict-aware undo | Later edits preserved or conflicts surfaced; primary-key and schema changes handled safely. | All |
| T14 | Approval correctness | Stale, expired, wrong-target, altered-context and replayed approval rejected; one-time use enforced under concurrency. | All |
| T15 | Agent identity | Wrong issuer/audience, revoked or forged identities denied; cross-tenant and cross-environment access blocked. | v0.3 |
| T16 | Credential broker | Temporary credentials scoped and isolated; expiry/revocation tested; no token leakage. | v0.3 |
| T17 | MCP gateway | Invalid schemas, untrusted server changes, forbidden tools and token passthrough rejected. | v0.3 |
| T18 | Blast radius | Concurrent reservation and cumulative accounting; no budget reset by retries. | v0.3 |
| T19 | Cloud direct access | Agent cannot call prohibited provider APIs directly in supported test account. | v0.4 |
| T20 | Cloud execution | Approved supported operations verified; errors and uncertain outcomes reconciled; no duplicate mutation. | v0.4 |
| T21 | Backup isolation | Agent cannot destroy recovery copy or weaken retention; independent restore succeeds. | v0.4 |
| T22 | IaC drift | Altered plan and wrong environment denied; protected apply path enforced by native controls. | v0.4 |
| T23 | Filesystem path safety | Protected workspace boundaries survive symlink, rename and traversal test fixtures. | v0.5 |
| T24 | Git protection | Native branch/repository policy prevents unauthorized destructive change; safe restore preserves newer commits. | v0.5 |
| T25 | Data exfiltration | Forbidden columns/exports denied in supported paths, quotas enforced and outputs redacted. | v0.3–v0.6 |
| T26 | Runtime isolation | Protected resources cannot be accessed outside authorized gateway from tested sandbox. | v0.6 |
| T27 | Incident containment | New actions blocked for affected session; in-flight uncertainty reported; other tenants unaffected. | v0.3–v0.6 |
| T28 | PQC runtime discovery | Findings distinguish configuration from negotiated behavior; unknowns visible; secrets not exported. | v0.7 |
| T29 | PKI | Supported trust chains and authentication profiles pass; invalid and untrusted certificates rejected. | v0.7 |
| T30 | Migration safety | Plans bind to current state, require approvals; failed stages recover or stop without silent downgrade. | v0.7 |
| T31 | Supply chain | Artifact tampering and mismatched provenance rejected; dependency and license policies applied. | All, expand v0.8 |
| T32 | Scanner CI | SARIF and CBOM schema validation, stable rule IDs, safe redaction and known false-positive handling. | v0.2.x |
| T33 | Dashboard/API | RBAC, CSRF, session, injection, request limits, tenant isolation and audit tests. | All |
| T34 | DoS/fuzzing | Bounded parser/protocol/resource usage and no unresolved high-impact security findings. | All |
| T35 | Upgrade/rollback | Rehearsed from prior supported versions, including interrupted migration and key availability. | All |
| T36 | Independent review | Critical/high release blockers resolved; remaining risks documented and accepted by authorized owners. | Before production claims |

All adversarial testing must use authorized disposable targets. A passing suite establishes behavior only within tested scope, not the absence of vulnerabilities.

## 9.2 OWASP agentic risk mapping

| OWASP 2026 risk family | DAIS response |
|---|---|
| ASI01 Agent goal hijack | Task scope, deterministic authorization, input provenance. |
| ASI02 Tool misuse and exploitation | MCP enforcement, SQL/cloud adapters, validation. |
| ASI03 Identity and privilege abuse | Workload identity, delegated credentials, least privilege. |
| ASI04 Agentic supply-chain vulnerabilities | Dependency gate, tool pinning, provenance and signatures. |
| ASI05 Unexpected code execution | Runtime isolation and restricted process/network access. |
| ASI06 Memory/context poisoning | Later memory provenance, integrity, scoped writes and review. |
| ASI07 Insecure inter-agent communication | Later authenticated delegation, audience and scope checks. |
| ASI08 Cascading failures | Cumulative budgets, circuit breakers and containment. |
| ASI09 Human-agent trust exploitation | Independent approval previews, exact binding and separation of duties. |
| ASI10 Rogue agents | Revocation, kill, quarantine, evidence and selective recovery. |

Use the current OWASP source for the authoritative wording; the table is a condensed control mapping, not a certification checklist.

## 9.3 Performance and reliability targets (proposed, not measured)

- Establish direct PostgreSQL and existing DAIS baselines with published hardware, PostgreSQL version, network latency, payload sizes, workload and concurrency.
- Initial target for non-destructive local workloads: at least 90% of baseline throughput and less than 5 ms additional p95 latency where realistic; tune based on measurements. Do not trade away required security to meet a benchmark.
- Measure handshake latency and CPU, hybrid receipt size/sign/verify time, storage growth, approval latency, large capture batches, reconciliation time and restore RPO/RTO.
- Measure enforcement coverage as protected and verified resources divided by explicitly inventoried in-scope resources; show unknowns separately. Never extrapolate one provider's coverage to all infrastructure.
- Safety targets: zero known unresolved release-blocking bypasses, zero accepted invalid hybrid receipts in tests, zero silent strict-mode fallback, zero known secret leakage in tested scanner/log outputs.
- Operational failure behavior: timeout and backpressure budgets, graceful shutdown, bounded queues, independent recovery evidence and documented fail-closed behavior. Avoid retry storms.

## 9.4 Security review and documentation

Before beta, review architecture, cryptographic provider use, protocol parser, approval flow, permission boundaries, vault/key lifecycle and recovery state machine. Before strong production/security claims, commission an independent penetration and cryptographic review of the supported scope. Maintain a public `SECURITY.md`, coordinated vulnerability reporting, supported release policy and threat model. Use SBOM, CBOM, signed artifacts and documented test evidence. Assess FIPS 140-3, ISO 27001, SOC 2 or other customer requirements only when relevant; alignment/evidence support is not certification.

# 10. Upgrade, rollback and release engineering

## 10.1 Upgrade process

1. Identify actual installed version, config, schema, provider capabilities, active operations and verified backup availability.
2. Generate read-only upgrade assessment and signed/approved migration plan where applicable.
3. Snapshot configuration/metadata and independently retain original vault objects, receipts and required key material. Verify restore before mutation.
4. Test new version with copied or synthetic fixtures in isolated staging. Validate legacy reads, policy behavior, crypto and recovery.
5. Drain or safely reconcile in-flight operations; apply compatible schema changes in controlled stages. Use a writer version guard if formats change.
6. Deploy binary/config using a canary; run health, security enforcement, signature and restore smoke tests.
7. Enable new controls explicitly by environment and verified capability; strict policies must remain strict. Never enable a weaker fallback automatically.
8. Verify postconditions and sign change evidence; publish support matrix and operator instructions.

## 10.2 Rollback contract

- Define which releases support binary-only rollback and which require a tested data restore or forward fix. Never assume an older binary can interpret new signed formats or journal states.
- Preserve original data, signing public keys and required recovery keys. Rollback must not invalidate or delete evidence produced after upgrade.
- Stop new writes during incompatible rollback; reconcile in-flight changes and preserve legitimate later work. A database snapshot restore may lose newer data: preview impact and require approval.
- If rollback would violate an approved cryptographic/security policy, stop protected traffic or use an explicitly authorized alternative; never silently downgrade.
- Irreversible changes (e.g. some retention locks, deleted keys or cloud resources) require separate preflight review, a documented compensating plan and an independent backup if feasible.

## 10.3 CI/CD and release artifacts

- Preserve current CI conventions; add formatting/lint, workspace feature matrix, unit/integration tests, dependency advisory and license checks, secret scanning, fuzz smoke tests and schema validation.
- Run cloud/provider tests only on explicitly authorized test accounts with cost limits and cleanup procedures. Do not put production credentials into CI.
- Produce versioned binaries, npm wrapper where applicable, hashes, signed provenance and SBOM/CBOM. Pin workflow dependencies and protect release signing credentials.
- Publish release notes, configuration reference, supported environments, upgrade/rollback guide, security fixes, limitations and performance evidence.
- Gate merging on acceptance evidence, code review, backward compatibility and security assessment. A failed or skipped critical test is not a pass.

# 11. Prioritized roadmap and pilot strategy

Versions below are proposed labels, not claims that a release exists or a commitment to a schedule. Confirm current version tags and use the project's actual release convention. Work in small reviewed increments; do not attempt to implement all 20 work packages simultaneously.

| Release | Scope | Release gate |
|---|---|---|
| v0.2.x | Verify/fix G01–G06, audit all 21 crates, harden existing proxy/vault/crypto, release packaging. | T01–T14, T31–T35 relevant coverage; supported local install and upgrade documented. |
| v0.3 | Agent identity, JIT credentials, MCP gateway, blast-radius budgets, basic database DLP and session containment. | T15–T18, T25/T27 subset; direct access blocked in supported sandbox. |
| v0.4 | AWS RDS and Backup action firewall, independent recovery copies, initial IaC controls. | T19–T22; end-to-end disposable incident prevention and restore demo. |
| v0.5 | Protected filesystem, Git and expanded typed selective recovery. | T23–T24 and conflict/crash recovery tests for each adapter. |
| v0.6 | Runtime integration, broader DLP, injection resilience and incident management. | T25–T27; sandbox enforcement and redaction tested. |
| v0.7 | Runtime crypto inventory, PQC PKI and continuous controlled migration. | T28–T30; provider interop and trust-policy validation. |
| v0.8 | Software supply chain expansion, memory integrity and authenticated inter-agent delegation. | T31 plus provenance and delegated authorization tests. |
| v0.9 | Asset security graph, enterprise administration and mature integrations. | Tenant isolation, audit coverage, graph evidence and scale testing. |
| v1.0 | Independently reviewed production scope and operational maturity. | T36, documented support, restore drills, release evidence and response process. |

## 11.1 First engineering backlog (execution order)

- [ ] B00 — Confirm HEAD, repository status, workspace inventory, license and actual implemented gaps.
- [ ] B01 — Establish regression and adversarial baseline; reproduce existing CLI/proxy/undo flows.
- [ ] B02 — Verify G01–G06; implement only missing/partial items with tests.
- [ ] B03 — Verify SQL bypass boundaries, vault isolation, journal reconciliation and hybrid receipt verification.
- [ ] B04 — Define shared action/session/resource types and approval binding without breaking existing formats.
- [ ] B05 — Add identity and temporary credential broker; enforce provider-side direct-access restrictions.
- [ ] B06 — Add MCP authorization gateway; preserve old read/request-only mode.
- [ ] B07 — Implement aggregate blast-radius reservations and basic database DLP.
- [ ] B08 — Extend kill/quarantine to session containment and test in-flight operation outcomes.
- [ ] B09 — Build read-only AWS resource/backup inventory adapter; report coverage and unknowns.
- [ ] B10 — Add controlled AWS RDS/Backup execution adapter and provider-side explicit denies in test account.
- [ ] B11 — Integrate independent backup protection and restore drill; record RPO/RTO.
- [ ] B12 — Extend hybrid receipts to infrastructure decisions and verify independently.
- [ ] B13 — Publish sandbox demo, compatibility matrix, metrics and security limitations.
- [ ] B14 — Conduct pilot reviews and select next adapters according to customer evidence.

## 11.2 Dependencies and prioritization

| Dependency | Enables |
|---|---|
| Verified existing baseline and shared action contract | All future adapters; avoids duplicate code. |
| Identity + credential broker + external restrictions | Trustworthy MCP, cloud, IaC and runtime enforcement. |
| Approval binding + budget reservation + journal | Safe multi-resource operation orchestration. |
| Independent backups + key access + restore verification | Credible recovery for cloud destructive incidents. |
| Vault/undo adapter contract | Filesystem, Git and object-storage recovery. |
| CBOM evidence model + crypto policy + migration verification | Runtime discovery, PKI and continuous crypto agility. |
| Mature telemetry + evidence graph | Enterprise inventory and incident intelligence. |

Prioritize based on safety impact, verified pilot pain, engineering dependency, integration cost and confidence. Do not treat invented numeric market scores as empirical demand. If customers need a different provider than AWS, validate the choice before starting a second cloud integration.

## 11.3 Commercial adoption plan

- **Developer entry:** free/local PQC scan with SARIF and CBOM export; easy proxy install; independent receipt verification.
- **Core use case:** prevent autonomous agents from destructive PostgreSQL and selected infrastructure actions; recover protected state and prove decisions.
- **Enterprise hypothesis:** centralized policy/identity, supported cloud backup orchestration, continuous migration and evidence reporting. Keep core safeguards accessible; any commercial packaging or licensing change requires founder approval.
- **Pilot target:** recruit 5–10 engineering teams that use coding agents with PostgreSQL or cloud infrastructure. This is a proposed target, not existing traction.
- **Interview questions:** Which operations can agents execute today? Which credentials are overprivileged? Can backups be deleted by the same principal? When was the last restore drill? Which cryptographic assets are unknown? What is the cost of deploying a gateway? Which security evidence does procurement require?
- **Pilot metrics:** install success/time, mediated resource coverage, unsafe actions blocked in controlled scenarios, false positives, recovery conflicts, restore outcomes, measured RPO/RTO, overhead, verified PQC connections and repeat use. Avoid counting simulated incidents as actual prevented losses.

## 11.4 Demo scenarios

1. **Database mistake:** agent attempts an unauthorized broad data mutation; policy holds it, preview shows scope, approval or rejection is recorded; supported undo preserves later human changes.
2. **Infrastructure mistake:** agent in a disposable test environment attempts a prohibited database/backup deletion; provider denies direct access, DAIS records mediated denial, separate restore role verifies recovery copy.
3. **Quantum readiness:** repository scan produces redacted CBOM/SARIF; a compatible endpoint negotiates hybrid TLS; strict mode rejects a classical-only endpoint; hybrid receipt verifies under both trusted keys.
4. **Incident containment:** revoke a test session, deny subsequent actions, reconcile an uncertain in-flight operation and present verifiable evidence.

No demo should require destructive operations against real customer production data.

# 12. Master engineering instruction for Codex / Claude Code

Copy the following instruction into the existing repository context or reference this Markdown file as the specification. It is an execution mandate for an authorized coding environment, not evidence that any work has been done.

```text
Act as principal security architect, Rust engineer, database engineer, cryptography
reviewer and release engineer for DAIS.

MISSION
Upgrade the EXISTING DAIS repository in place. The supplied historical baseline is
main @ 4a1775e, with 21 workspace crates and MIT OR Apache-2.0 licensing. Determine
actual HEAD and implementation status. Do not reset, discard, replace or rewrite
existing work. Never assume that a proposed gap is still missing.

SOURCE OF TRUTH
The actual source code, configuration, tests and supported behavior take precedence
over the supplied inventory. This roadmap defines desired outcomes, not an assertion
that every feature is implemented. Record discrepancies and unknowns.

MANDATORY RULES
1. Preserve all existing functionality, data, vault objects, receipts, policies,
   CLI, API and integrations, with explicit tested migrations where necessary.
2. Use existing modules and interfaces before adding new crates or services.
3. Do not invent cryptographic algorithms, custom identity protocols or unsafe
   security fallbacks. Use reviewed implementations and explicit policy profiles.
4. Isolate execution credentials, signing keys, vault and control plane from agents.
5. Treat every agent request and tool output as untrusted; deterministic authorization
   and provider-side restrictions must enforce security outside the agent boundary.
6. Bind approvals to exact actions, context, policy, resource versions and expiry.
7. Capture durable recovery evidence before required protected mutations; reconcile
   uncertain outcomes without blind retries. Do not promise irreversible recovery.
8. Never use real production resources for tests or modify production without
   explicit authorization. Keep secrets out of source, logs, reports and CI.
9. Do not silently weaken security during upgrades, provider failures or rollback.
10. Preserve MIT OR Apache-2.0 licensing and audit new dependencies.
11. Use small reviewed changes, reproducible tests and documented security evidence.
12. Report limitations, skipped tests and unresolved risks; do not claim completion,
    production readiness, certification or universal quantum safety without evidence.

PHASE 0 — START HERE ONLY
Inspect current repository, Cargo metadata, dependency lockfile, CI, schemas,
configuration, security boundaries and existing tests. Audit all 21 baseline crates
and G01–G06. Capture actual HEAD, worktree status and verified capabilities.
Produce docs/audit/baseline.md, a threat model, data-flow/trust-boundary diagram,
compatibility matrix, test baseline, dependency graph and prioritized issue backlog.
Do not start a greenfield rewrite or large crypto change before review.

PHASE 1 — COMPLETE AND HARDEN CURRENT PRODUCT
Resolve verified missing G01–G06 only. Validate hybrid TLS and receipts, existing
vault/key isolation, PostgreSQL protocol coverage, journal and selective undo.
Provide regression, fault-injection and upgrade/rollback evidence.

PHASE 2 — AGENT SECURITY FOUNDATION
Extend current core/policy/keys/approvals/receipts with shared action contract,
agent identity, short-lived scoped credentials, MCP enforcement, aggregate budgets,
basic DLP and session containment. Prove direct access cannot bypass protected paths.

PHASE 3 — CLOUD AND BACKUP IMMUNITY
Build narrowly scoped AWS RDS/Backup adapters; first read-only inventory, then
approved execution. Integrate native provider denies, deletion protection,
independent backup roles/retention and restore drills in disposable environments.
Extend receipts to provider action decisions and verified outcomes.

PHASE 4 — EXPAND BY VERIFIED CUSTOMER NEED
Add IaC, filesystem/Git, typed recovery, runtime isolation, broader DLP, continuous
crypto discovery and migration, PKI, software provenance, memory/delegation controls
and asset graph in dependency order. Use WP01–WP20 acceptance criteria.

PER CHANGE DELIVERABLES
- Issue ID, requirements and impacted existing modules.
- Architecture decision record where trust boundaries or data formats change.
- Implementation diff, regression and new tests, exact test commands and results.
- Security and privacy assessment; rollback and compatibility notes.
- Updated CLI/config/API documentation and release notes.
- Unresolved findings, unsupported environments and explicit next dependency.

RELEASE GATE
Use T01–T36 as applicable. Do not mark a feature done merely because it compiles.
Each protected surface must have documented enforcement, bypass assumptions,
recovery capability, verified evidence and independent security review as required.

Stop after Phase 0 for review of the actual audit and prioritized backlog. Do not
implement all phases at once. Work only on explicitly authorized repository changes.
```

## Reference index

Sources checked during preparation on 2026-12-10. These substantiate market and standards context; they do not verify DAIS source code, a customer deployment or commercial demand.

- [R1] Cloudflare, *Project Quantum Leap: Cloudflare will be fully post-quantum in 2027*, 2026-12-03: https://blog.cloudflare.com/project-quantum-leap/
- [R2] Google Cloud, *Moving to post-quantum cryptography: How enterprises can prepare now*, 2026-12-04: https://cloud.google.com/blog/products/identity-security/moving-to-post-quantum-cryptography-how-enterprises-can-prepare-now
- [R3] NIST, *Report Provides Guidelines for Transition to Post-Quantum Cryptography Standards*, October 2026: https://www.nist.gov/news-events/news/2026/10/nist-report-provides-guidelines-transition-post-quantum-cryptography
- [R4] NIST NCCoE, *Migration to Post-Quantum Cryptography*: https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/
- [R5] NIST, approval of FIPS 203, 204 and 205, August 2024: https://www.nist.gov/news-events/news/2024/08/announcing-approval-three-federal-information-processing-standards-fips
- [R6] Alignment Incident Database, PocketOS/Railway incident record, April 2026 event: https://mcscope.github.io/Alignment-Incident-Database/incidents/AID-2026-0106/
- [R7] Tom's Hardware, follow-up reporting on provider recovery, 2026-04-27: https://www.tomshardware.com/tech-industry/artificial-intelligence/victim-of-ai-agent-that-deleted-companys-entire-database-gets-their-data-back-cloud-provider-recovers-critical-files-and-broadens-its-48-hour-delayed-delete-policy
- [R8] OWASP, *Top 10 for Agentic Applications 2026*: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- [R9] OWASP, Agent Control Standard announcement, September 2026: https://genai.owasp.org/2026/09/01/owasp-genai-security-project-unveils-2026-top-10-for-llm-applications-new-agent-control-standard-and-sponsors-as-community-tops-30000-members/
- [R10] NVIDIA, OpenShell secure runtime: https://www.nvidia.com/en-us/ai/openshell/
- [R11] AWS Backup, logically air-gapped vault: https://docs.aws.amazon.com/aws-backup/latest/devguide/logicallyairgappedvault.html
- [R12] AWS Backup, cross-account backup: https://docs.aws.amazon.com/aws-backup/latest/devguide/create-cross-account-backup.html
- [R13] AWS Backup, multi-party approval: https://docs.aws.amazon.com/aws-backup/latest/devguide/multipartyapproval.html
- [R14] MCP specification, authorization (2026-07-28 revision): https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/index.mdx
- [R15] MCP specification, authorization security considerations: https://github.com/modelcontextprotocol/modelcontextprotocol/blob/main/docs/specification/2026-07-28/basic/authorization/security-considerations.mdx
- [R16] GitHub Docs, upload SARIF: https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file
- [R17] GitHub Docs, SARIF support: https://docs.github.com/en/code-security/reference/code-scanning/sarif-files/sarif-support
- [R18] CycloneDX official schemas (CBOM/SBOM): https://github.com/cyclonedx/specification
- [R19] NIST PQC overview: https://www.nist.gov/pqc

## Final decision and limitations

**DAIS next evolution = existing 21-crate DAIS + verified completion and hardening + agent identity/action enforcement + infrastructure and backup immunity + bounded asset recovery + expanded quantum migration and operational evidence.**

The actual repository and commit were not inspected while preparing this roadmap. The implementation inventory came from the founder; every gap and capability must be checked against current HEAD. AWS-first, proposed version numbering, module names, performance targets and feature ordering are planning decisions, not confirmed implementation facts or measured market demand. Market references support the direction, but neither customer willingness to pay nor unique differentiation has been independently established. The roadmap is not a security audit, certification, completed implementation or guarantee of universal protection.
