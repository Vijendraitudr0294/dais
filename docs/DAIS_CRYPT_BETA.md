# `dais-crypt` — Encryption-as-a-Service (Beta)

> **Status: Beta** — Pending external cryptographic and security review before production GA.

`dais-crypt` is an Encryption-as-a-Service (EaaS) HTTP daemon and Rust library (`crates/dais-crypt`) providing versioned AES-256-GCM encryption, decryption, key rotation, key metadata inspection, and optional signed audit receipts (`X-Dais-Receipt: true`).

## Security Properties

- **AES-256-GCM AEAD** with 256-bit per-version Data Encryption Keys (DEKs) wrapped by the configured `CryptKeyProvider`.
- **Unique 96-bit Nonces**: Each key version derives a 4-byte CSPRNG salt paired with an atomic 64-bit monotonic counter (`AtomicU64`), preventing nonce reuse even under concurrent load.
- **Per-Version Usage Limits**: Each key version enforces `max_encryptions` (default `2^32`, configurable via `--max-encryptions` / `DAIS_CRYPT_MAX_ENCRYPTIONS`). Reaching the limit returns HTTP `429 Too Many Requests` until the key is rotated.
- **AAD Binding**: Optional base64-encoded Additional Authenticated Data (`aad`) is bound into the AEAD tag on encrypt and verified on decrypt.
- **No Silent KMS Fallback**: `KmsKeyProvider` wraps `dais_vault::kms::CloudKmsBackend` and fails closed (`503 Service Unavailable`) if KMS is misconfigured or unreachable. It never falls back to `LocalKeyProvider`.
- **Redacted Errors & Logs**: Error responses and `Debug` implementations never include plaintext, ciphertexts, nonces, or key material.
- **Optional Signed Receipts**: Sending `X-Dais-Receipt: true` attaches a hash-chained Ed25519 `dais_core::Receipt` to `/encrypt`, `/decrypt`, and `/rotate` responses.

## HTTP API

Default listen address: `127.0.0.1:8443`.
When `--auth-token` / `DAIS_CRYPT_AUTH_TOKEN` is set, all `/v1/*` endpoints require `Authorization: Bearer <token>`. `/healthz` and `/readyz` remain unauthenticated for health probes.

### `POST /v1/keys/{name}/encrypt`
Auto-creates version `1` if `{name}` does not exist.
```json
// Request
{ "plaintext": "<base64>", "aad": "<optional base64>" }

// Response (200 OK)
{
  "key_name": "orders",
  "key_version": 1,
  "algorithm": "AES-256-GCM",
  "nonce": "<base64 12B>",
  "ciphertext": "<base64>",
  "receipt": { "...optional when X-Dais-Receipt: true..." }
}
```

### `POST /v1/keys/{name}/decrypt`
```json
// Request (`key_version` defaults to current_version if omitted)
{ "ciphertext": "<base64>", "nonce": "<base64 12B>", "key_version": 1, "aad": "<optional base64>" }

// Response (200 OK)
{
  "key_name": "orders",
  "key_version": 1,
  "plaintext": "<base64>",
  "receipt": { "...optional when X-Dais-Receipt: true..." }
}
```

### `POST /v1/keys/{name}/rotate`
Generates a new active key version while retaining previous versions for decryption.
```json
// Response (200 OK)
{
  "key_name": "orders",
  "key_version": 2,
  "previous_version": 1,
  "algorithm": "AES-256-GCM",
  "receipt": { "...optional when X-Dais-Receipt: true..." }
}
```

### `GET /v1/keys/{name}`
Returns non-secret metadata only (versions, algorithms, encryption counts, limits).

### `GET /healthz` & `GET /readyz`
- `GET /healthz` -> `200 OK` `{"status":"ok","service":"dais-crypt","version":"0.1.0"}`
- `GET /readyz` -> `200 OK` `{"status":"ready","provider":"local|kms"}` (`503` if provider is not ready)

## CLI & Environment Configuration

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--listen <addr>` | `DAIS_CRYPT_LISTEN` | `127.0.0.1:8443` | TCP bind address |
| `--provider <local\|kms>` | `DAIS_CRYPT_PROVIDER` | `local` | Key-wrapping provider |
| `--local-key-file <path>` | `DAIS_CRYPT_LOCAL_KEY_FILE` | ephemeral | 32-byte local KEK file (dev only) |
| `--kms-key-arn <arn>` | `DAIS_CRYPT_KMS_KEY_ARN` | — | Required when `provider=kms` |
| `--kms-region <region>` | `DAIS_CRYPT_KMS_REGION` | env | AWS KMS region override |
| `--kms-endpoint <url>` | `DAIS_CRYPT_KMS_ENDPOINT` | — | Custom KMS endpoint (e.g. LocalStack) |
| `--auth-token <token>` | `DAIS_CRYPT_AUTH_TOKEN` | — | Optional Bearer token for `/v1/*` |
| `--max-encryptions <n>` | `DAIS_CRYPT_MAX_ENCRYPTIONS` | `4294967296` | Max encryptions per key version |
| `--receipt-signing-key <b64>` | `DAIS_CRYPT_RECEIPT_SIGNING_KEY` | ephemeral | Base64 Ed25519 32-byte seed |
