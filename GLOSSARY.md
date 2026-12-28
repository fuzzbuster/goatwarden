# Goatwarden

A lightweight approval-gated secret broker and execution CLI that lets AI agents and developers run commands with ephemeral, audited secrets without exposing long-lived credentials on disk or in LLM context.

## 中文术语

**访问申请（Access Request）**记录执行方这次想做什么。批准申请时，密钥代理服务会签发**授权凭证（Grant）**，或允许本次申请复用已有凭证。执行方用申请编号兑换密钥，服务在兑换时检查凭证。**租约（Lease）**是可以在限定范围内多次使用的授权凭证。

例如，审批人允许一个运维脚本在 15 分钟内使用指定的数据库密码，最多 10 次。脚本每次运行都提交一条访问申请。后续申请符合策略且匹配这份租约时，可以自动获批。每次成功兑换才扣一次，并单独记入审计。到期、次数用尽或租约被撤销后，执行方需要取得新的授权凭证。

| 术语 | 在本项目中的含义 |
| --- | --- |
| 密钥代理服务（Broker） | 简称“代理服务”。它接收申请、判断策略、协调审批，在兑换时取回获批的密钥并记录审计。 |
| 执行方（Agent） | 持有代理服务签发的专属接口密钥、提交申请并使用获批密钥的身份。编程智能体、自动化脚本和开发者使用的命令行工具都可以是执行方。 |
| 审批人（Approver） | 有权查看申请并批准或拒绝的人。当前也可管理执行方、撤销租约、查阅审计，以及管理本地密钥条目。 |
| 密钥提供方（Secret Provider） | 代理服务从中列出密钥名称、取回获批值的系统。可以是外部服务，也可以是内置的本地加密存储。 |
| 命名空间（Namespace） | 代理服务配置的逻辑前缀，可以嵌套（例如 `prod/billing`），用于映射密钥提供方中的实际位置。 |
| 密钥引用（Secret Reference） | 用“命名空间/键名”定位一个密钥（例如 `prod/billing/DB_PASSWORD`）。执行方和策略规则都使用这个名称。 |
| 策略规则（Policy Rule） | 决定一条申请自动批准、转人工审批或直接拒绝的规则。 |
| 访问申请（Access Request） | 执行方为一条声明的命令或接口操作申请使用一个或多个密钥引用的记录，可以附上理由。 |
| 授权凭证（Grant） | 代理服务在申请获批后保存的授权记录，限定执行方能用哪些密钥、何时可以兑换以及可用次数。 |
| 一次性授权凭证（One-shot Grant） | 只支持一次成功兑换的授权凭证（模式值 `one_shot`）。 |
| 租约（Lease） | 有效期和使用次数都有限的可复用授权凭证（模式值 `lease`）。复用还须符合执行方、密钥引用和命令或操作范围等条件。 |
| 兑换（Redeem） | 代理服务核对申请和授权凭证，从密钥提供方取值，提交用量和审计记录后，把获批的值返回给执行方。 |
| 通知渠道（Notifier） | 把待审批消息发给审批人的渠道，例如飞书或标准网络回调。 |
| 审计事件（Audit Event） | 记录申请、审批决定、兑换或执行方上报结果等动作的不可变记录。 |
| 动态验证码（TOTP） | 根据共享验证密钥和当前时间生成的一次性验证码，适合立即使用。执行方兑换时收到当期验证码。 |

申请的状态可以是“待审批（`pending`）”“已批准（`approved`）”“已拒绝（`denied`）”“已过期（`expired`）”或“已兑换（`consumed`）”。“已批准”描述审批结果，实际能否兑换还取决于授权凭证的状态和执行方的资格。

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
