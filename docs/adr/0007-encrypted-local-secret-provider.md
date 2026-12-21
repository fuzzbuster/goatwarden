# Encrypted local Secret Provider with audited management

Status: accepted

Goatwarden supports `provider.type: local` for deployments without an external Secret Provider. The local provider owns a separate SQLite database containing authenticated ciphertext and non-secret metadata. The Broker continues to enforce Policy Rules, approvals, Grants, and just-in-time redemption.

## Storage and memory

Each Secret Reference identifies one `secret` or `totp` entry. AES-256-GCM authenticates the ciphertext together with its reference, kind, and version. A separate 32-byte key comes from an environment variable or a protected file through the existing configuration indirection. Startup verifies the key before serving requests.

The provider decrypts only entries involved in an operation. It does not cache plaintext. TOTP redemption decrypts the authenticator key, generates the current RFC 6238 code, and clears provider-owned byte buffers. Admin TOTP reveal returns the code and expiry, never the authenticator key.

The key remains usable while the Broker runs. Go strings, HTTP serialization, browser memory, and child process environments can contain runtime-managed copies. Clearing owned buffers and references does not guarantee immediate physical erasure of every copy. Imported source files remain the operator's responsibility.

The approval database retains the ADR-0004 guarantee. Local secret ciphertext lives in an isolated storage boundary, as anticipated by the v2 specification. This mode extends ADR-0006's TOTP generation behavior to the local provider.

## Management and incremental imports

Approvers manage entries through the Admin API, CLI, and existing HTMX Web UI. Agents use the existing discovery and approval/redemption API. Normal metadata responses and edit forms omit stored values. Revealing or copying a value requires an explicit authenticated action and a non-cacheable response.

Updates and deletes check versions. JSON and `.env` imports add missing entries and update changed entries without deleting omitted entries. `.env` imports ordinary secrets; JSON distinguishes ordinary secrets from TOTP. Identical imports leave versions unchanged. Batch validation and writes are atomic.

## Audit completeness

Local operations use the existing immutable Audit Event log and hash chain. Events cover initialization, metadata reads, creation, updates, deletion, reveal/copy purposes, TOTP generation, import preview/application, per-entry import outcomes, redemption, and failures or rejections.

Mutation transactions also persist recoverable audit records in the local database. Stable event IDs let the Broker merge those records into its existing audit chain after interruption without duplicate events. Audit failures are visible and cannot silently convert an incomplete operation into a completed success.

Audit metadata follows an allowlist. It excludes secret values, encryption keys, passwords, TOTP keys and codes, full request bodies, and import contents. Clipboard success is a browser-reported result; issuing a value for copying proves only that the server supplied it.
