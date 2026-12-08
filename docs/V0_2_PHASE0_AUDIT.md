# DAIS v0.2 — Phase 0 Repository Security & Crypto Audit

**Branch:** `v0.2-dev` (branched from `main` @ `84e10b3`)  
**Scope:** Read-only audit of the existing 14-crate Rust workspace before modifying any cryptographic or proxy code.

---

## 1. Existing Workspace Inventory (14 Crates)

| Crate | Current v0.1 Role | Crypto / Security Primitives Observed |
|---|---|---|
| `dais-core` | Shared config, types, decision/receipt structs | Types only |
| `dais-classify` | `pg_query` AST classifier & plain-English approval summary | AST traversal (`FuncCall`/`CallStmt` recursion) |
| `dais-policy` | Cedar policy engine + `ApprovedPolicyGuard` | `sha2::Sha256` policy digest guard |
| `dais-proxy` | Async Postgres wire proxy, quarantine, lockdown, kill switch | `rustls = "0.23"` (`ring`, `tls12`), `tokio-rustls = "0.26"`, `rustls-native-certs` |
| `dais-capture` | Trigger DDL & batch shipper to vault | Calls `dais_vault::encrypt_batch` + `KeyProvider` |
| `dais-vault` | Envelope encryption + S3/Object-Lock/in-memory vault store | `aes-gcm` (`Aes256Gcm`), `OsRng`, `LocalKeyProvider` on-disk KEK |
| `dais-undo` | Conflict-aware selective undo + security self-test + replay bench | `sha2::Sha256` verification |
| `dais-receipts` | Canonical JSON receipt builder, hash chain, vault shipper | `ed25519-dalek = "2"`, `sha2::Sha256` |
| `dais-approvals` | File-backed approval queue + Slack webhook callback | `sha2::Sha256` / HMAC verification |
| `dais-hooks` | Claude Code / Cursor / Antigravity shell firewall + OSV pkg gate | HTTPS via `reqwest` (`rustls-tls-native-roots`) |
| `dais-mcp` | Read/request-only stdio MCP server | No privileged tools exposed |
| `dais-scan` | Workspace secret scanner + DB backup readiness checks | Regex/entropy secret checks; provider checks |
| `dais-log` | Structured decision log + weekly report | Hash-only logging |
| `dais-cli` | CLI (`init`, `approve`, `reject`, `undo`, `verify`, `kill`, etc.) | `ed25519-dalek` for `dais verify` |

---

## 2. Verified Cryptographic & Security Gaps (`v0.1` → `v0.2`)

1. **TLS Provider & Hybrid Key Exchange (`Cargo.toml`, `crates/dais-proxy/src/tls.rs`):**
   - `rustls` and `tokio-rustls` currently use the **`ring`** backend with `tls12` enabled (`features = ["ring", "std", "tls12"]`).
   - `X25519MLKEM768` (RFC 10024) is **not** available under `ring`; requires switching/enabling `aws-lc-rs` provider and verifying `cargo-deny` licence compatibility.
   - `tls.rs` does not inspect `negotiated_key_exchange_group()` after handshake, does not disable TLS 1.2 / 0-RTT, and has no `observe` / `compatible` / `strict` enforcement policy.
   - Inbound client ↔ `dais-proxy` connections are currently plaintext TCP (requiring `strip_channel_binding_sasl` for SCRAM-SHA-256-PLUS upstreams like Neon).

2. **Receipt Signatures (`crates/dais-receipts/src/lib.rs`, `shipper.rs`):**
   - Currently signs exclusively with classical `Ed25519` (`ed25519-dalek`).
   - No `crypto_suite` version field, no `ML-DSA-65` hybrid dual-signature, and no independent checkpoint anchoring for historical v0.1 receipts.

3. **Key Management & Vault Hardening (`crates/dais-vault/src/kms.rs`, `batch.rs`):**
   - Positive: already uses envelope encryption (random per-batch 256-bit AES-GCM DEK + random 96-bit nonce via `OsRng`, wrapped by `KeyProvider`).
   - Gaps: no `zeroize` / `secrecy` on in-memory key material (`LocalKeyProvider` holds `[u8; 32]`), no key rotation/revocation metadata, no KMS/HSM provider, no AES-GCM invocation limit tracking, and no crash-consistent durable journal between Postgres commits and vault writes.

4. **Crypto Discovery & CBOM (`crates/dais-scan/src/lib.rs`):**
   - Currently checks workspace files for leaked credentials and DB backup status.
   - Does not yet scan source code/lockfiles/TLS endpoints/certificates for RSA/ECC/Ed25519 usage or emit CycloneDX CBOM / HNDL risk scores.

5. **SQL Firewall & Approval Hardening (`crates/dais-proxy`, `crates/dais-approvals`):**
   - Approvals are not yet cryptographically bound to exact parameter digests + schema state.
   - `COPY` / replication / FDW protocol paths need explicit policy coverage and adversarial tests.

---

## 3. Implementation Dependency Graph

```text
Phase 0 (Audit + THREAT_MODEL.md + Backlog)  [DONE]
   │
   ├──▶ Phase 1: dais-crypto + dais-keys (crypto agility, aws-lc-rs, ML-KEM, ML-DSA, zeroize, KATs)
   │       │
   │       ├──▶ Phase 2: dais-proxy Hybrid TLS (X25519MLKEM768, observe/compatible/strict, RDS/Neon/Supabase)
   │       │
   │       └──▶ Phase 3: dais-receipts v2 (Ed25519 + ML-DSA-65) + dais-vault hardening (journal, KMS)
   │
   ├──▶ Phase 4: dais-scan --pqc + dais-cbom (CycloneDX) + dais-risk (HNDL scoring)
   │       │
   │       └──▶ Phase 5: dais-migrate (plan, dry-run, approve, apply, verify)
   │
   └──▶ Phase 6 & 7: CLI/API/RBAC/Monitoring + Fuzzing, Downgrade & Adversarial Tests ──▶ Phase 8: Beta
```

---

## 4. Prioritized v0.2 Engineering Backlog

| Priority | Task ID | Phase | Deliverable |
|---|---|---|---|
| **P0** | `V2-001` | Phase 1 | Check `aws-lc-rs` / `zeroize` / `secrecy` licence compatibility with `cargo-deny` (`deny.toml`) |
| **P0** | `V2-002` | Phase 1 | Create `dais-crypto` trait layer (KEM, Signatures, AEAD, Hash, KDF, `CryptoSuiteId`) + NIST KAT tests |
| **P0** | `V2-003` | Phase 1 | Create `dais-keys` (zeroized keystore, separate signing vs encryption keys, rotation/revocation) |
| **P0** | `V2-004` | Phase 2 | Upgrade `dais-proxy` to `rustls` + `aws-lc-rs` with `X25519MLKEM768` & `negotiated_key_exchange_group()` |
| **P0** | `V2-005` | Phase 2 | Add `observe` / `compatible` / `strict` TLS modes + downgrade rejection tests |
| **P0** | `V2-006` | Phase 3 | Upgrade `dais-receipts` to schema v2 (`Ed25519 + ML-DSA-65`), preserve & checkpoint v0.1 receipts |
| **P0** | `V2-007` | Phase 3 | Harden `dais-vault` (envelope key limits, zeroization, durable crash-recovery journal) |
| **P0** | `V2-008` | Phase 4 | Extend `dais-scan` (`--pqc`, `--dependencies`, `--certificates`) + CycloneDX CBOM export (`dais cbom`) |
| **P1** | `V2-009` | Phase 4 | Add `dais-risk` HNDL exposure scoring & `dais tls inspect` |
| **P1** | `V2-010` | Phase 5 | Implement `dais-migrate` (`plan`, `dry-run`, `apply`, `verify`) for DAIS & Postgres TLS configs |
| **P1** | `V2-011` | Phase 6 | Harden SQL firewall (`COPY`/FDW/replication) & bind approvals to parameter + policy digests |
| **P2** | `V2-012` | Phase 7–8 | Adversarial downgrade/tampering/fuzz suite, compatibility matrix, signed v0.2.0-alpha/beta artifacts |
