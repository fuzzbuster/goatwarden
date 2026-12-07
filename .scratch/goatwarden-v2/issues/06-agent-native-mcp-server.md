# 06: Agent-native MCP server (`goatwarden mcp`) (C2)

**What to build:** Expose a stdio MCP server in the `goatwarden` CLI so AI coding agents can discover permitted Secret References, inspect active Leases, and run approval-gated commands with structured feedback.

**Blocked by:** 05

**Status:** needs-triage

- [ ] Implement `goatwarden mcp` over stdio exposing read-only secret discovery, lease inspection, and controlled execution tools backed by the existing CLI runner & output scrubber.
- [ ] Return structured, actionable error payloads (policy denial, risk warnings, timeout) without ever leaking secret values into tool responses.
