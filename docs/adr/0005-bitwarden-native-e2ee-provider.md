# Native pure-Go Bitwarden E2EE Secret Provider adapter

Status: accepted

Goatwarden integrates Bitwarden and Bitwarden-compatible open-source servers (including Vaultwarden and NodeWarden) through a single unified `provider.type: "bitwarden"` adapter implemented natively in pure Go against the Bitwarden Password Manager client protocol (`/identity/accounts/prelogin`, `/identity/connect/token`, `/api/sync`) and client-side zero-knowledge encryption (PBKDF2-SHA256 / Argon2id, HKDF-Expand, AES-256-CBC + HMAC-SHA256, RSA-OAEP for Organization keys, and per-cipher keys).

## Why not wrap the `bw` CLI or target Bitwarden Secrets Manager (`bws`)?

- **Why not `bw` CLI / `bw serve`**: The official CLI is a heavy Node.js binary that persists vault state files to disk, conflicting with Goatwarden's `CGO_ENABLED=0` single static binary, `read_only: true` container hardening, and ADR-0004 (zero secrets at rest).
- **Why not Bitwarden Secrets Manager (`bws`)**: Vaultwarden and NodeWarden do not implement the BWS API, and the official `bitwarden/sdk-go` depends on Rust FFI / CGO. A separate `bitwarden_sm` adapter can still be added later without affecting the Password Manager adapter.

## Consequences

- One adapter covers official Bitwarden (Cloud US/EU and self-hosted), Vaultwarden, and NodeWarden using `base_url` (with optional `identity_url` / `api_url` overrides) and `CGO_ENABLED=0`.
- Because Bitwarden uses client-side zero-knowledge encryption, the Broker holds the Master Password (and Personal API Key) for a **dedicated least-privilege account** in memory only to decrypt requested secrets just-in-time on Grant redemption; no decrypted vault data is stored on disk or in SQLite.
- Operators should provision a dedicated Bitwarden/Vaultwarden account granted read-only Organization Collection access (or a dedicated vault) containing only secrets intended for Agents, rather than reusing a personal vault.
