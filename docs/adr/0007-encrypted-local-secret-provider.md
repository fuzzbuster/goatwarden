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

## 本地条目变更后的授权

此项决定已采纳，待实现。本地密钥的授权绑定到获批的条目及其凭据类型。管理员在原条目上轮换同一类型的值时，仍然有效的一次性授权凭证或租约可按原范围兑换当前值，审计记录实际兑换的版本。

删除条目后以同一引用名称重建，或者将原条目改成另一种凭据类型，都产生新的授权对象。旧凭证不能用于兑换这个新对象。执行方须重新提交访问申请，由当前策略决定自动批准、转人工或拒绝。

验收时分别检查三种变更。在原条目上更新密码后，仍有效的原授权可兑换新密码，审计版本与实际读取的版本一致。同名重建及类型变更分别使用独立样例，旧授权兑换应被拒绝，不交付新值、不扣使用次数。新申请按当时的策略处理。

## 导入预览的确认范围

此项决定已采纳，待实现。审批人查看导入预览后点击确认，确认的是预览中的整批变更。执行时核对本批目标条目在预览时的状态，包括当时尚未创建的条目。如果其中一条在预览后发生变化，整批不写入，向审批人指出冲突的密钥引用。审批人重新预览后，再决定是否提交。

该约定适用于预览后的确认操作。直接提交的增量导入继续按其请求中携带的预期版本处理。[增量导入接口](../local-provider-api.md#incremental-import)

验收时预览八条变更，在确认前由另一位审批人修改其中一条。确认应提示该条目发生冲突，并保留对方的修改，其余七条也不写入。重新预览并确认后，按新的预览一次提交整批变更。两次操作的结果均可在审计记录中查到。
