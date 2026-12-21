# Goatwarden

<!-- impeccable:product-schema 1 -->

## Platform

web

Goatwarden is an approval-gated secret Broker and execution CLI for AI Agents and developers. Approvers control access through Policy Rules, Access Requests, Grants, and Audit Events.

The Web interface is an authenticated management tool for Approvers. Its primary tasks are approval decisions, Lease management, audit inspection, and local Secret Provider management. Agents discover references and redeem approved values through the API, CLI, or MCP tools.

The local Secret Provider works without an external secret backend. It stores encrypted ordinary secrets and TOTP authenticator keys, supports single-entry management and incremental JSON/.env imports, and audits management actions. Normal metadata views omit secret values. Showing or copying a secret is an explicit action.

The interface uses the existing embedded Go templates and HTMX. It has no external asset dependency or frontend build step. New management flows preserve the existing navigation, component styles, authentication, and CSRF behavior.
