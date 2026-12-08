# DAIS Threat Model (v0.1 Baseline → v0.2 Target)

This document defines the trust boundaries, threat actors, assets, and required security controls for DAIS.

---

## 1. Protected Assets

1. **Production & Staging PostgreSQL Data:** Application tables, schemas, and rows.
2. **Recovery Vault Objects (`dais-vault`):** Encrypted row before-images (`AES-256-GCM` + wrapped DEKs) and quarantined tables (`dais_quarantine`).
3. **Cryptographic Keys:** Vault KEKs/DEKs, receipt signing keys (`Ed25519`, `ML-DSA-65`), TLS private keys, and approval webhook secrets.
4. **Audit Receipts (`dais-receipts`):** Hash-chained decision records proving what was allowed, held, blocked, or undone.
5. **Security Policies (`.dais.yaml` / Cedar):** Firewall rules, production targets, and approved-policy hashes.

---

## 2. Trust Boundaries

```text
[ Untrusted / Semi-Trusted ]          [ DAIS Control & Data Plane ]           [ Protected Infra ]
AI Agent / IDE / Shell      ──(1)──▶  dais-hooks / dais-mcp / dais-proxy ──(2)──▶ PostgreSQL (Neon/RDS/etc.)
                                                 │
                                                (3)
                                                 ▼
Human Approver (CLI/Slack)  ──(4)──▶  dais-approvals / dais-vault / KMS / S3 Object Lock
```

1. **Agent → DAIS:** Untrusted SQL literals, untrusted MCP arguments, untrusted shell commands. Agents must never approve, undo, kill, lock down, or edit policy.
2. **DAIS → PostgreSQL:** Wire-protocol inspection (`pg_query` AST + protocol state). In v0.2 `strict` mode, requires verified hybrid PQC TLS (`X25519MLKEM768`) before transmitting credentials or SQL.
3. **DAIS → Vault / Receipts:** Encrypted before-images and signed receipts written to immutable/Object-Lock storage; keys isolated from agent processes.
4. **Human → DAIS:** Approval prompts rendered strictly from parsed SQL AST (`dais-classify::summary`), never from agent-supplied descriptions.

---

## 3. Threat Matrix & Mitigations

| Threat | v0.1 Mitigation | v0.2 Hardening Target |
|---|---|---|
| **Accidental / malicious SQL (`DELETE`, `TRUNCATE`, `DROP`)** | `dais-classify` + `dais-policy` (Cedar) + `dais_quarantine` | Bind approvals to parameter digest & schema; explicit `COPY`/replication/FDW handling |
| **Harvest Now, Decrypt Later (HNDL)** | Upstream TLS via `rustls` (`ring`) — *classical ECDHE only* | Enforce `X25519MLKEM768` (`aws-lc-rs`) via `observe` / `compatible` / `strict` modes; verify `negotiated_key_exchange_group()` |
| **Future quantum signature forgery** | `Ed25519` signed receipts + SHA-256 hash chain | Dual-sign schema v2 receipts (`Ed25519 + ML-DSA-65`); checkpoint historical v0.1 hashes |
| **Silent TLS downgrade** | `SslMode::Require` rejects plaintext | Reject classical fallback in `strict` mode; disable 0-RTT & unverified resumption |
| **Encryption key theft / memory scraping** | `LocalKeyProvider` on-disk KEK wraps random per-batch DEKs | `zeroize` key material in memory, separate signing/encryption keys, KMS/HSM support, key rotation |
| **Vault tampering / crash inconsistency** | S3 Object Lock + AES-256-GCM AEAD + hash chain | Durable write-ahead operation journal + external signed checkpoints |
| **Human work overwritten by undo** | Conflict-aware `dais-undo` checks after-images | Transaction-grouped undo, FK dependency checks, idempotent replay |
| **Policy tampering / agent escalation** | `ApprovedPolicyGuard` SHA-256 check; read/request-only MCP | Signed, versioned policy digests bound into receipts |
| **Supply-chain / malicious packages** | `dais-hooks` OSV package gate; `cargo-deny`; Sigstore release | CycloneDX SBOM + CBOM; PQC release artifact verification |

---

## 4. Explicit Out-of-Scope / Residual Risks

- DAIS cannot defend against a fully compromised host OS kernel, root user, or database superuser with direct out-of-band network access bypassing the proxy.
- Implementing NIST FIPS 203/204/205 algorithms provides algorithmic alignment, **not** FIPS 140-3 cryptographic module certification.
