# 03: Reusable Lease Grants & two-way IM interactive approvals (B3)

**What to build:** Eliminate approval fatigue by activating time- and scope-bounded `lease` Grants and adding signed interactive Telegram/Feishu approval callbacks.

**Blocked by:** 01, 02

**Status:** resolved

- [x] Extend Approver decision APIs and Web UI to choose between `one_shot` and `lease` Grants (configurable TTL, `max_uses`, optional command pattern scope).
- [x] Auto-match new Access Requests against active `lease` Grants atomically via CAS while still writing `grant.redeemed` Audit Events on every use.
- [x] Add Admin API & Web UI views to list and immediately revoke active Leases.
- [x] Add signed, replay-protected Telegram Callback Query (polling + webhook), official Feishu App Bot SDK (`oapi-sdk-go/v3` WebSocket long connection + HTTP webhook), and Standard Webhooks bidirectional callback handlers with cross-channel terminal card synchronization.

## Comments

- Completed B3 Lease Grants + interactive IM channels (`imchannel` coordinator, Telegram dual-mode, Feishu official `oapi-sdk-go/v3`, Standard Webhooks). Verified with `CGO_ENABLED=0 go build ./...`, `go vet ./...`, `CGO_ENABLED=0 go test -count=1 ./...`, and `go test -race -count=1 ./...`.
