# Local RFC 6238 TOTP generation for Bitwarden Login ciphers

Status: accepted

A Bitwarden namespace may map `field: "totp"` on a Login cipher. The Broker decrypts the cipher's authenticator key in memory and generates the current RFC 6238 code just-in-time at Grant redemption, returning only the short numeric code through the existing `FetchSecrets` value map. The Broker keeps the plaintext authenticator key out of its database, logs, audit events, and API responses.

## Why not call a server-side TOTP endpoint (Plan B)?

The intended zero-knowledge-preserving design was `GET /api/ciphers/{id}/totp`, which returns a generated code instead of the key. That route is not available on the target backend. Measured against `vaultwarden/server:latest` (Vaultwarden 1.37.5, config version 2026.6.0):

- `GET /api/ciphers/{id}/totp` returns HTTP 404 with and without a bearer token. On the same server, registered cipher routes return 401 unauthenticated, so the 404 means the route is absent rather than forbidden.
- `GET /api/ciphers/{id}` works but still returns the E2EE ciphertext, including the encrypted `login.totp`.
- `GET /api/sync?revisionDate=` does not narrow ciphers: far-future and ancient cursors both return the full cipher set, and the profile carries no `revisionDate` on this build. Incremental sync cannot be relied upon here.

Because no backend endpoint produces the code, the only available path is client-side generation using the same in-memory keyring that already decrypts every other cipher field.

## Trust boundary

The Bitwarden provider holds the dedicated account's master password and caches the derived user and organization keys. During redemption it decrypts the requested `login.totp` in Broker memory. It validates the parameters before decoding the seed and clears the decoded byte slice after generating the code. Go manages the lifetime of the decrypted URI string. Parser errors use fixed messages because the Broker logs provider failures.

A deployment that requires the plaintext seed to stay outside the Broker needs a backend that can generate codes. Enabling this local field gives the Broker access to that seed.

## Semantics and limits

- The provider uses the Broker clock at Grant redemption. A code generated near the end of a period can expire immediately after delivery.
- The existing `map[string]string` response carries the code for immediate use. Grant and Lease expiry govern access to redemption.
- The provider accepts SHA-1, SHA-256, SHA-512, 6 to 8 digits, and a configurable period. The stored value can be an otpauth URI or a bare Base32 secret. HOTP and Steam codes use other formats.
- The Broker host needs a synchronized clock.
