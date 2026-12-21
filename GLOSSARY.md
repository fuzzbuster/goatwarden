# Goatwarden

A lightweight approval-gated secret broker and execution CLI that lets AI agents and developers run commands with ephemeral, audited secrets without exposing long-lived credentials on disk or in LLM context.

## Language

**Broker**:
The central Goatwarden service that evaluates policy, coordinates human approval, fetches secrets from a Secret Provider, and records audit trails.
_Avoid_: Gateway, proxy, backend server

**Agent**:
An authenticated non-human or CLI caller (such as an AI coding agent, automation script, or developer workstation) identified by a revocable API key issued by the Broker.
_Avoid_: Client, caller, bot, service account

**Secret Provider**:
A secret storage system that the Broker accesses through its provider interface. It can be external, such as Infisical OSS or Bitwarden / Vaultwarden / NodeWarden, or the built-in local provider with isolated encrypted storage. Agents access only the Broker.
_Avoid_: Vault, secret store, upstream

**Namespace**:
A logical prefix configured on the Broker (such as `prod` or `prod/billing`) that maps to a concrete location in a Secret Provider, hiding provider-specific identifiers from Agents.
_Avoid_: Project, folder, scope, environment

**Secret Reference**:
A logical pointer to a single secret in the form `<namespace>/<KEY>` used by Agents and Policy Rules without exposing the underlying Secret Provider structure.
_Avoid_: Secret path, key id, secret slug

**Notifier**:
A pluggable outbound notification channel (such as Generic Webhook, Telegram, or Feishu) used by the Broker to alert Approvers about pending Access Requests.
_Avoid_: Alerter, webhook sender, IM bot

**Access Request**:
A formal ask submitted by an Agent to use one or more Secret References for a declared CLI command or API action (with an optional reason), transitioning through pending, approved, denied, expired, or consumed states.
_Avoid_: Ticket, approval job, fetch call

**Grant**:
The short-lived authorization issued when an Access Request is approved (either by a human Approver or an automatic Policy Rule), supporting single-use (`one_shot`) or scoped time-bounded reusable (`lease`) modes.
_Avoid_: Token, session, pass

**Approver**:
A human administrator authorized to inspect an Access Request and approve or deny it.
_Avoid_: Reviewer, operator, admin user

**Policy Rule**:
A configured rule on the Broker that determines whether an Access Request requires human approval, is auto-approved, or is denied outright.
_Avoid_: ACL, whitelist, permission config

**Audit Event**:
An immutable record capturing every lifecycle action around secret access (request creation, approval decision, secret redemption, command exit metadata).
_Avoid_: Log entry, access history

**TOTP**:
A time-based one-time password (RFC 6238) computed from a shared authenticator key held on a Bitwarden Login cipher or encrypted local entry. The provider generates the current code just-in-time at Grant redemption and returns only that code. Local storage persists the key only as authenticated ciphertext. Plaintext keys never enter the approval database, logs, Audit Events, or reveal responses. The code is intended for immediate use.
_Avoid_: OTP seed, 2FA code, authenticator secret
