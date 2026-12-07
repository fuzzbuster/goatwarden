# 04: Broker-side command Risk Scorer & policy controls (B4)

**What to build:** Add static `argv` risk analysis on the Broker to detect likely credential-exfiltration commands and surface risk metadata to Policy Rules, Web UI, and Notifiers.

**Blocked by:** 01

**Status:** needs-triage

- [ ] Implement a deterministic `internal/risk` analyzer inspecting structured `argv` for shell wrappers (`sh -c`, `eval`), environment dumpers (`env`, `printenv`), inline script runners (`python -c`, `node -e`), encoding/network exfiltration patterns, and sensitive flag patterns.
- [ ] Persist `risk_level` and `risk_reasons` on Access Requests via a versioned migration and include them in Audit Events, Web UI cards, and Notifier payloads.
- [ ] Extend Policy Rules with optional `max_risk` thresholds (e.g., disallowing `auto_approve` or denying high-risk commands).
