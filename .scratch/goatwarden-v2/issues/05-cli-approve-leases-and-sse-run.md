# 05: CLI approval commands, Lease management & SSE-powered run (C1)

**What to build:** Upgrade the `goatwarden` CLI to consume the new backend capabilities for both Approvers and Agents.

**Blocked by:** 02, 03, 04

**Status:** needs-triage

- [ ] Add `goatwarden approve list|show|allow|deny` supporting `--lease`, `--max-uses`, and `--note`.
- [ ] Add `goatwarden admin leases list|revoke`.
- [ ] Upgrade `goatwarden run` to consume SSE request events with automatic fallback to `?wait=20s` long-polling, display lease/risk context, and emit structured diagnostics on denials.
