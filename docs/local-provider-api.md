# Local Secret Provider Admin API

All routes require an Approver Bearer token or a valid Web session. Session writes also require the existing CSRF token. Management requires `provider.type: local`. Responses use `Cache-Control: no-store`.

## Routes

| Method | Path | Request | Result |
| --- | --- | --- | --- |
| GET | `/v1/admin/secrets` | Optional `namespace` and `q` query parameters | `secrets` metadata array and configured `namespaces` |
| GET | `/v1/admin/secrets/item` | Required `ref` query parameter | One metadata object |
| PUT | `/v1/admin/secrets/item` | JSON entry with required `expected_version` | Mutation result |
| DELETE | `/v1/admin/secrets/item` | Required `ref` and `expected_version` query parameters | Mutation result |
| POST | `/v1/admin/secrets/reveal` | JSON `secret_ref` and `purpose` of `view` or `copy` | Explicit value or current TOTP code |
| POST | `/v1/admin/secrets/import` | JSON `entries` array and optional `dry_run` | Batch summary and per-entry results |

Successful requests return HTTP 200. Metadata contains `secret_ref`, `namespace`, `key`, `kind`, `version`, and UTC `updated_at`. It never contains the stored value.

## Entries and versions

Write entries contain these fields.

```json
{
  "secret_ref": "dev/APP_PASSWORD",
  "kind": "secret",
  "value": "example-input",
  "expected_version": 0
}
```

`kind` is `secret` or `totp`. Values must be non-empty. A new entry uses `expected_version: 0`; updates and deletes use its current version. Recreating a deleted entry uses 0, but its resulting version remains monotonic so old updates cannot overwrite it.

Mutation results contain `operation_id`, `secret_ref`, `kind`, `result`, `previous_version`, and `version`. `result` distinguishes `created`, `updated`, `unchanged`, and `deleted`. Identical writes retain the version.

## Reveal

Ordinary secret reveal contains `operation_id`, `secret_ref`, `kind`, `version`, and `value`. TOTP reveal contains `code` and UTC `valid_until` instead of `value`. Every purpose returns a current code for TOTP; the authenticator key is never returned.

`purpose: copy` records that the server issued the value for copying. It does not prove a clipboard write succeeded.

## Incremental import

```json
{
  "dry_run": true,
  "entries": [
    {"secret_ref": "dev/APP_PASSWORD", "kind": "secret", "value": "example-input"}
  ]
}
```

Omitted `expected_version` allows incremental upsert. Providing it enables a conditional update. Duplicate references are rejected. A batch applies atomically, updates changed entries, skips identical entries, and preserves omitted entries. `dry_run` records a preview without changing secrets. An accepted design, pending implementation, binds an explicit confirmation to the previewed batch and rejects the whole batch if a target entry changes. [Preview confirmation decision](adr/0007-encrypted-local-secret-provider.md#导入预览的确认范围)

Batch results contain `operation_id`, `dry_run`, `entries`, `created`, `updated`, and `unchanged`. Per-entry results use the mutation result fields. Failed batches remain visible in the audit log with a shared operation ID and per-entry failure results.

The logical value budget is 1 MiB, with at most 4096 import entries and at most 1 MiB of total imported values. The HTTP envelope limit is 8 MiB to accommodate JSON or form encoding. CLI and Web source import files remain limited to 1 MiB.

## Errors and audit

Errors use the existing `error` and `message` response fields. Input errors return 400, authentication errors 401, permission/CSRF errors 403, unknown entries or Namespaces 404, version conflicts 409, oversized envelopes 413, locked providers 423, and unavailable storage or audit 503. A non-local provider returns 501.

A mutation can commit encrypted data and its durable audit record before audit delivery fails. The 503 response explicitly says the operation may have committed. Read current metadata before retrying a conditional mutation. A restart or subsequent operation recovers pending audit delivery using the same event ID.

Audit Events cover successful, unchanged, rejected, conflicting, and failed actions. Query them through `/v1/audit`, `goatwarden admin audit list`, or the Web audit page. `GET /v1/audit/verify` verifies the existing hash chain.
