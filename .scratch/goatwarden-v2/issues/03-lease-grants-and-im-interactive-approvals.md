# 03: Reusable Lease Grants & two-way IM interactive approvals (B3)

**What to build:** Eliminate approval fatigue by activating time- and scope-bounded `lease` Grants and adding signed interactive Telegram/Feishu approval callbacks.

**Blocked by:** 01, 02

**Status:** needs-triage

- [ ] Extend Approver decision APIs and Web UI to choose between `one_shot` and `lease` Grants (configurable TTL, `max_uses`, optional command pattern scope).
- [ ] Auto-match new Access Requests against active `lease` Grants atomically via CAS while still writing `grant.redeemed` Audit Events on every use.
- [ ] Add Admin API & Web UI views to list and immediately revoke active Leases.
- [ ] Add signed, replay-protected Telegram Callback Query and Feishu interactive card webhook handlers that approve/deny/lease atomically and update the IM message card state.
