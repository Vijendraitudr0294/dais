# DAIS v0.2 — PostgreSQL & Post-Quantum TLS Compatibility Matrix

> **Branch:** `v0.2-dev`  
> **Scope:** Upstream PostgreSQL TLS / hybrid PQC (`X25519MLKEM768`) compatibility, `dais-proxy` TLS enforcement modes (`observe`, `compatible`, `strict`), and known v0.2 security limitations.

---

## 1. Implementation & Verification Status

Before reviewing per-provider rows, note the boundary between what is **implemented and verified in automated tests** versus what is **pending live endpoint testing**:

| Capability | Status | Evidence |
|---|---|---|
| `rustls` + `aws-lc-rs` provider exposing `X25519MLKEM768` | **Implemented & Tested** | `crates/dais-proxy/src/tls.rs` (`aws_lc_provider_exposes_x25519mlkem768`) |
| PostgreSQL `SSLRequest` (`'S'` / `'N'`) upstream negotiation | **Implemented & Tested** | `crates/dais-proxy/src/tls.rs` (`connect_upstream_with_pqc`), `crates/dais-proxy/src/proxy.rs` |
| `Observe` / `Compatible` / `Strict` policy evaluation & downgrade rejection | **Implemented & Tested** | `evaluate_negotiated_tls` unit tests & `v02_adversarial_security` suite |
| `Strict` mode disabling TLS 1.2, 0-RTT (`enable_early_data = false`), and session resumption | **Implemented** | `build_tls_client_config` in `crates/dais-proxy/src/tls.rs` |
| Live `X25519MLKEM768` handshake against hosted cloud PostgreSQL endpoints | **Pending Live Testing** | Not yet tested against live AWS, Neon, Supabase, GCP, or Azure endpoints |

---

## 2. PostgreSQL & Cloud Provider Compatibility Matrix

DAIS `dais-proxy` connects upstream using PostgreSQL `SSLRequest` followed by `tokio-rustls` backed by `aws-lc-rs`, which offers `X25519MLKEM768` alongside classical key-exchange groups.

| Target Environment | Wire / TLS Negotiation in DAIS | Hybrid PQC (`X25519MLKEM768`) Status | Recommended `PqcTlsMode` | Notes & Verification Status |
|---|---|---|---|---|
| **Self-hosted PostgreSQL** (PostgreSQL 16+ with OpenSSL 3.5+ / PQC-enabled TLS) | **Implemented** (`SSLRequest` + `rustls` `aws-lc-rs`) | **Supported by protocol stack** when server TLS library enables `X25519MLKEM768`; **live handshake testing pending** | `compatible` (upgrade to `strict` after verifying `X25519MLKEM768` in logs) | OpenSSL < 3.5 or older distro packages negotiate classical `X25519` / `secp256r1` and will be rejected in `strict` mode. |
| **AWS RDS / Aurora PostgreSQL** | **Implemented** (`SSLRequest` + native root certs) | **Pending live endpoint PQC negotiation testing** | `compatible` (or `observe` during rollout) | Managed RDS/Aurora TLS termination may negotiate classical TLS 1.2/1.3 (`X25519` / ECDHE) depending on engine version and AWS TLS policy. Do not enable `strict` until `X25519MLKEM768` is observed. |
| **Neon** (Serverless Postgres) | **Implemented** (`SSLRequest` + SNI) | **Pending live endpoint PQC negotiation testing** | `compatible` | Neon proxies TLS at its edge. Classical fallback is logged with a warning in `compatible` mode. |
| **Supabase** (Managed Postgres / Supavisor) | **Implemented** (`SSLRequest` + SNI) | **Pending live endpoint PQC negotiation testing** | `compatible` | Connection pooler / edge TLS behavior depends on Supabase infrastructure OpenSSL/TLS stack. |
| **Google Cloud SQL (PostgreSQL)** | **Implemented** (`SSLRequest` + TLS) | **Pending live endpoint PQC negotiation testing** | `compatible` | If using Cloud SQL Auth Proxy in front of `dais-proxy`, the hop between `dais-proxy` and the local Auth Proxy is separate from Cloud SQL's managed TLS. |
| **Azure Database for PostgreSQL** (Flexible Server) | **Implemented** (`SSLRequest` + TLS) | **Pending live endpoint PQC negotiation testing** | `compatible` | Managed Azure TLS endpoints may default to classical key exchange; verify negotiated group in `observe` or `compatible` mode first. |
| **Legacy Sidecar** (PQC-capable TLS terminator in front of legacy Postgres) | **Implemented** (`SSLRequest` or TLS tunnel) | **Recommended path for `strict` mode** when sidecar terminates `X25519MLKEM768`; **live E2E testing pending** | `strict` (once sidecar `X25519MLKEM768` is verified) | Useful when the underlying PostgreSQL server cannot be upgraded to a PQC-capable OpenSSL/TLS stack, provided the sidecar-to-Postgres hop is confined to localhost/private enclave. |

---

## 3. `PqcTlsMode` Guidance (`observe` / `compatible` / `strict`)

`dais-proxy` exposes three post-quantum TLS enforcement modes via `PqcTlsMode` (`crates/dais-proxy/src/tls.rs`):

| Mode | Allowed TLS Versions | 0-RTT & Resumption | Classical Key Exchange Behavior | When to Use |
|---|---|---|---|---|
| **`observe`** | Safe default (`TLS 1.3` + `TLS 1.2`) | 0-RTT disabled; default resumption | Allowed; logs `tls_version`, `kex_group`, and `hybrid_pqc` at `INFO` level | **Discovery & baselining.** Use to audit what your upstream PostgreSQL servers actually negotiate without risking connection failures. |
| **`compatible`** *(default)* | Safe default (`TLS 1.3` + `TLS 1.2`) | 0-RTT disabled; default resumption | Allowed with explicit `WARN` log (`"TLS negotiated classical key exchange (fallback); PQC hybrid group not used"`) | **Production transition.** Prefers `X25519MLKEM768` when offered by the server while maintaining availability against managed cloud Postgres. |
| **`strict`** | **TLS 1.3 only** (`TLS 1.2` disabled) | **0-RTT disabled** and **session resumption disabled** | **Rejected** (`ProxyError::Tls`); requires `SslMode::Require` | **Zero-downgrade PQC enforcement.** Use only after confirming your upstream or PQC sidecar negotiates `X25519MLKEM768`. |

### Operational Rollout Pattern

1. Start in **`observe`** (or **`compatible`**) and inspect `TlsNegotiationReport` logs (`protocol_version`, `cipher_suite`, `key_exchange_group`, `is_hybrid_pqc`).
2. Run `dais scan --pqc`, `dais cbom generate --format cyclonedx`, and `dais risk assess` to inventory quantum-vulnerable dependencies and Harvest-Now-Decrypt-Later (HNDL) exposure.
3. Generate and approve a migration plan (`dais migrate plan` → `dry-run` → `apply` → `verify`) before switching critical upstreams to **`strict`**.
4. Note that `dais-migrate` blocks silent rollbacks to classical cryptography unless `allow_unsafe_downgrade = true` is explicitly provided.

---

## 4. DAIS v0.2 Security Limitations

1. **Inbound client ↔ `dais-proxy` connections are plaintext TCP:**
   `ProxyServer::bind` and `ProxyServer::bind_with_pqc` accept plaintext TCP from SQL clients/AI agents and only negotiate TLS on the **upstream** leg to PostgreSQL. Deploy `dais-proxy` on `127.0.0.1`, inside the same pod/host network namespace, or behind an authenticated private mesh.
2. **Managed cloud Postgres PQC readiness is external to DAIS:**
   DAIS cannot force a managed PostgreSQL endpoint (RDS, Aurora, Neon, Supabase, Cloud SQL, Azure) to negotiate `X25519MLKEM768` if the provider's TLS stack does not support it. Enabling `strict` mode against such an endpoint will fail closed and reject all connections.
3. **No FIPS 140-3 module validation:**
   DAIS v0.2 implements NIST FIPS 203 (`ML-KEM-768`/`1024`) and FIPS 204 (`ML-DSA-65`/`87`) using `ml-kem`, `ml-dsa`, and `aws-lc-rs`. Implementing standardized PQC algorithms does not imply FIPS 140-3 certification.
4. **Key custody & external KMS/HSM:**
   `dais-keys` enforces key-purpose separation (`Signing`, `Encryption`, `KeyEncapsulation`), `Zeroizing` memory hygiene, and rotation/revocation states, and `dais-vault` includes `OperationJournal` and `KekUsageTracker` fail-closed limits. However, production external KMS/HSM envelope wrapping is not yet wired in v0.2.
5. **Historical v0.1 receipts remain classical:**
   `dais-receipts` schema v2 (`HybridReceipt` with `Ed25519 + ML-DSA-65`) protects new receipts, while historical v0.1 `Ed25519` chains are preserved unchanged and anchored via `create_v01_checkpoint` rather than re-signed.
6. **SCRAM-SHA-256-PLUS channel binding:**
   Because the client ↔ `dais-proxy` leg is plaintext TCP, end-to-end TLS channel binding (`SCRAM-SHA-256-PLUS`) cannot be forwarded transparently; `dais-proxy` strips channel-binding SASL mechanisms where needed for upstream compatibility.
