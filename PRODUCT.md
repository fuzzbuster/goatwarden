# Goatwarden

<!-- impeccable:product-schema 1 -->

## Platform

web

Goatwarden's primary use case is a coding Agent invoking the CLI to run a command with approved secrets. The Broker runs as a single instance in a container. Persisted secret values must be encrypted. Developers and automation scripts can use the same CLI. Approvers control access through Policy Rules, Access Requests, Grants, and Audit Events.

The Web interface is an authenticated management tool for Approvers. Its approval queue shows every pending Access Request the Approver can act on. Chat cards provide reminders and quick approval or denial. The Broker records those decisions and the Web queue reflects them. Approvers also manage Leases and local secrets and inspect Audit Events. Agents discover references and redeem approved values through the API, CLI, or MCP tools.

The local Secret Provider works without an external secret backend. It stores encrypted ordinary secrets and TOTP authenticator keys, supports single-entry management and incremental JSON/.env imports, and audits management actions. Normal metadata views omit secret values. Showing or copying a secret is an explicit action.

The interface uses the existing embedded Go templates and HTMX. It has no external asset dependency or frontend build step. New management flows preserve the existing navigation, component styles, authentication, and CSRF behavior.

## 中文概述

首要使用场景是编程智能体通过命令行运行一条需要密钥的命令。密钥代理服务以单实例运行在容器中，持久保存的密钥值必须加密。自动化脚本和开发者也可使用同一命令行。执行方提交访问申请，说明需要哪些密钥、要执行什么操作。策略规则决定自动批准、转人工或拒绝。申请获批后，执行方通过授权凭证兑换密钥。租约允许后续符合条件的申请在规定的时间和次数内复用这份授权。[中文术语表](GLOSSARY.md#中文术语) · [首轮验收场景](e2e/README.md#容器内代理服务与真实智能体的首轮验收)

审批人登录网页控制台，在待办队列查看自己有权处理的全部申请，也可以管理租约、查看审计事件和管理本地密钥。聊天卡片提供提醒和快捷审批，卡片上的决定由代理服务记录，结果同步到网页。执行方通过程序接口、命令行或模型上下文协议（MCP）工具查找密钥引用，并兑换获批的值。

本地密钥提供方加密保存普通密钥和生成动态验证码所需的验证密钥，支持单条管理和增量导入（JSON、.env），并记录操作审计。列表和编辑页面只展示元数据，查看或复制密钥需要审批人主动操作。已采纳、待实现的授权规则允许同一条目轮换同类值时沿用有效凭证，同名重建或更换类型则须重新申请。[条目变更与授权](docs/adr/0007-encrypted-local-secret-provider.md#本地条目变更后的授权)

网页沿用内嵌模板和已有的页面交互机制（Go 模板、HTMX），部署时无需外部静态资源或前端构建。新增管理流程沿用现有导航、组件样式、身份认证和跨站请求伪造防护。

命令执行回报追踪是已采纳、待实现的必需能力。命令任务兑换成功后，审批人应能按原申请编号查看待回报任务、执行方已上报的结果，以及超时仍然未知的结果。执行方上报失败时须重试。[执行回报决策](docs/adr/0011-command-result-tracking.md)

已采纳的授权管理目标是让审批人按执行方查看所有已发且仍可使用的授权，并能单独撤销一次性授权凭证或租约。统一清单待实现。[授权管理决定](docs/adr/0003-separate-request-and-grant-for-future-leases.md#统一查看和撤销已发授权)
