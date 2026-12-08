# DAIS v0.2 — Complete Post-Quantum Security Architecture & Master Plan

> **Status:** Planning & Phase 0 Audit (`v0.2-dev` branch). DAIS v0.1 remains stable on `main`.
>
> **Core Principle:** `DAIS v0.2 = DAIS v0.1 + Security Hardening + Post-Quantum Protection + Cryptographic Intelligence + Migration Engine` — an incremental, backward-compatible upgrade within the existing Rust workspace.

---

## 1. Three Product Engines (One Unified Platform)

| Engine | Scope |
|---|---|
| **DAIS Immune** | AI-agent PostgreSQL delete firewall, human approvals, AES-256-GCM before-image vault, conflict-aware selective undo |
| **DAIS Quantum** | Crypto-agility (`dais-crypto`), hybrid PQC TLS (`X25519MLKEM768`), hybrid receipts (`Ed25519 + ML-DSA-65`), key lifecycle (`dais-keys`), vault hardening |
| **DAIS Intelligence** | Cryptographic vulnerability scanner (`dais scan --pqc`), CycloneDX CBOM (`dais cbom`), HNDL risk assessment (`dais-risk`), controlled migration (`dais-migrate`), continuous monitoring |

---

## 2. Cryptographic Standards Target

| Purpose | Target Algorithm / Standard |
|---|---|
| Hybrid TLS Key Exchange | `X25519MLKEM768` (`rustls` + `aws-lc-rs`, RFC 10024) |
| Post-Quantum KEM | `ML-KEM-768` / `ML-KEM-1024` (NIST FIPS 203) |
| Post-Quantum Signatures | `ML-DSA-65` / `ML-DSA-87` (NIST FIPS 204), `SLH-DSA` (FIPS 205) |
| Hybrid Audit Receipts | `Ed25519 + ML-DSA-65` (schema v2, backward-compatible with v0.1) |
| Vault Encryption & Hashing | `AES-256-GCM` (envelope DEK/KEK), `SHA-256` / `SHA-384` / `SHA-512`, `HKDF` |
| Memory Hygiene | `zeroize` / `secrecy` for all key material |
| Inventory Format | CycloneDX CBOM |

*Note: Implementing NIST FIPS 203/204/205 algorithms does not imply FIPS 140-3 module validation; validation is a separate certification process.*

---

## 3. TLS Enforcement Modes (`dais-proxy`)

| Mode | Behaviour |
|---|---|
| `observe` | Inspect and log negotiated TLS version, cipher, and key-exchange group without blocking |
| `compatible` | Prefer `X25519MLKEM768`; explicitly log and surface any classical fallback |
| `strict` | Reject connections that do not negotiate an approved hybrid PQC group; disable 0-RTT and unverified resumption |

---

## 4. Phased Delivery Plan

- **Phase 0 — v0.1 Security Audit:** Repo/dependency audit, `THREAT_MODEL.md`, gap matrix, dependency graph, prioritized backlog (`docs/V0_2_PHASE0_AUDIT.md`).
- **Phase 1 — Crypto-Agility Foundation:** `dais-crypto` + `dais-keys` (provider abstraction, `aws-lc-rs`, `ML-KEM`, `ML-DSA`, `zeroize`, key rotation/revocation, NIST KAT vectors).
- **Phase 2 — Hybrid PQC Transport:** Upgrade `dais-proxy` (`rustls` + `aws-lc-rs`), `X25519MLKEM768`, `observe`/`compatible`/`strict` modes, `negotiated_key_exchange_group()` verification, RDS/Aurora/Neon/Supabase compatibility tests.
- **Phase 3 — Hybrid Receipts & Hardened Vault:** Schema v2 `Ed25519 + ML-DSA-65` receipts, historical v0.1 checkpointing, vault key isolation, nonce/usage limits, crash-consistent durable journal.
- **Phase 4 — Quantum Scanner & CBOM:** Extend `dais-scan` for source/dependency/TLS/cert PQC discovery, CycloneDX CBOM export, HNDL risk scoring.
- **Phase 5 — Controlled Migration Engine:** `dais migrate plan | dry-run | apply | verify` with human approval and no silent downgrade on rollback.
- **Phase 6 — Management, CLI, Policy & Integrations:** Extended CLI commands, RBAC, monitoring/alerts, restricted MCP tools.
- **Phase 7 — Adversarial Security & Fuzz Testing:** Protocol/SQL bypasses, TLS downgrade tests, hybrid receipt tampering, crash/recovery, external security review.
- **Phase 8 — Controlled Beta & Release:** Compatibility matrix, signed binaries, SBOM + CBOM, migration docs.
