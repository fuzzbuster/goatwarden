# 密钥审批与使用指南（Goatwarden）

简体中文 · [英文版](README.md)

这个项目首先服务于通过命令行执行任务的编程智能体。**密钥代理服务（Broker）**在容器中运行，持久保存的密钥值须加密。智能体作为**执行方（Agent）**声明要运行的命令和需要的密钥。申请获批后，代理服务在兑换时取回密钥，命令行工具将密钥注入目标子进程。脚本和开发者也可使用同一流程，无需保存含明文密钥的环境变量文件或持有外部密钥系统的长期凭据。[使用本地加密密钥库部署](docs/local-provider.md#start-the-broker)

**一次批准能用几次？** 一次性授权凭证只能成功兑换一次。频繁运行同类任务时，审批人可以签发**租约（Lease）**。例如，租约允许某个执行方在十五分钟内使用指定的数据库密码，最多十次。每次运行仍要提交访问申请，符合租约范围时可以自动获批，每次成功兑换都会扣一次并记录审计。[中文术语表](GLOSSARY.md#中文术语)

## 核心特性

- **密钥存储与兑换。** 审批库只保存元数据和审计事件。代理服务在兑换时向密钥提供方读取获批的值。可接入外部密钥服务（Infisical OSS）、密码管理器及其兼容服务（Bitwarden、Vaultwarden、NodeWarden），也可以使用本地加密存储。密码管理器适配器原生支持端到端加密。
- **本地密钥管理。** 审批人可以通过命令行、管理接口或网页管理密码、访问密钥对和动态验证码（TOTP）。本地模式支持单条写入、版本检查、增量导入（JSON、.env）和操作审计。[本地密钥管理说明](docs/local-provider.md)
- **策略与风险。** 代理服务按顺序采用首条匹配的策略规则，未匹配时默认拒绝。规则可按执行方身份、标签、密钥引用、调用方式及命令匹配。服务根据命令参数评估风险（低、中、高），结合规则和风险上限决定自动批准、转人工或拒绝。高风险申请禁止签发租约。
- **租约管理。** 审批人可以限定命令范围、有效期和最多使用次数，也可以通过网页、命令行或管理接口撤销租约。撤销从后续兑换起生效。
- **审批通知。** 标准网络回调（Standard Webhooks）支持双向签名、握手验证和重复消息识别（回调路径为 `/v1/callbacks/webhook`）。聊天机器人（Telegram）可通过轮询或回调接收按钮操作。飞书应用使用官方开发工具包（`larksuite/oapi-sdk-go/v3`），通过长连接或网络回调（WebSocket、HTTP）接收审批操作，并同步已送达卡片的状态。只需提醒时，也可以配置单向通知渠道。
- **网页控制台。** 审批人用网页队列查看完整待办，聊天卡片用于提醒和快捷审批。网页模板、样式和脚本随程序内置（HTMX、`embed.FS`），部署时无需外部静态资源或前端构建。控制台提供登录限流、跨站请求伪造防护（CSRF）、实时审批队列、风险提示、租约管理和审计查询。
- **命令行与智能体工具。** 运行命令时，命令行工具先通过服务器推送事件（SSE）等待审批，连接不可用时改用长轮询。它将密钥注入子进程，并对标准输出和标准错误做脱敏。智能体也可通过模型上下文协议（MCP）调用工具。
- **审计与部署。** 审计事件按顺序组成哈希链（SHA-256），可通过审计校验接口检查（`GET /v1/audit/verify`）。审批库使用串行写事务和版本化迁移，支持按执行方限流、限制待审批数量，以及对重复执行回报去重。服务可编译为单个静态可执行文件（Go 1.27 或更高版本、`CGO_ENABLED=0`），数据库驱动与对象映射库随程序编译（`modernc.org/sqlite`、Ent）。仓库提供多阶段构建、容器编排和双域名反向代理配置（`Dockerfile`、`docker-compose.yml`、`Caddyfile`）。

## 系统架构

```mermaid
flowchart LR
    Agent["执行方（命令行工具）"] -->|加密连接、接口密钥| Caddy["反向代理（Caddy）"]
    Approver["审批人（网页或命令行）"] -->|加密连接、受保护的会话或令牌| Caddy
    Caddy -->|容器内网| Broker["密钥代理服务（Echo、Ent、SQLite）"]
    Broker -->|兑换时读取| Provider["外部密钥提供方（Infisical、Bitwarden 及其兼容服务）"]
    Broker -->|按需解密| Local["本地密钥提供方（加密条目）"]
    Broker -.->|异步提醒| Notifiers["通知渠道（网络回调、Telegram、飞书）"]
```

- 执行方通过**密钥引用（Secret Reference）**指明需要哪个密钥（格式为 `<namespace>/<KEY>`）。只有代理服务持有密钥提供方的凭据，并负责把命名空间映射到实际项目、环境和目录。
- **访问申请（Access Request）**记录一次具体用途。**授权凭证（Grant）**记录这次兑换可以使用哪些密钥、何时到期以及剩余次数。租约是其中可复用的一种。[访问申请与授权凭证的设计决定](docs/adr/0003-separate-request-and-grant-for-future-leases.md#中文说明)

## 安全边界

- 审批依据是执行方**声明的**命令或操作。命令正则表达式（`command_regex`）匹配以空格拼接的参数，对实际可执行文件、脚本内容和运行环境没有校验能力。仅向可信执行方和命令授权。
- 输出脱敏覆盖受命令行工具管理的标准输出和标准错误。子进程及其后代可以读取注入的密钥，也可以写文件或访问网络。同一系统账户下的其他进程，以及经过其他变换的输出，超出脱敏保护范围。子进程环境会移除代理服务的认证变量（`GOATWARDEN_TOKEN`、`GOATWARDEN_APPROVER_TOKEN`）。审批凭据由审批人单独保管。
- 代理服务不会把兑换得到的值持久化。命令、申请理由和审批备注等元数据会进入审批库或通知渠道，这些字段应只填写非敏感信息。已交付的值无法通过撤销授权收回。
- 外部密钥服务的现有适配器（Infisical）在发现和兑换时都会把目录中的原始值读入代理服务内存。发现只向执行方返回名称，兑换只返回获批的键。[提供方读取范围的设计决定](docs/adr/0004-jit-secret-fetch-on-redeem.md)

## 快速开始

### 方式一　容器部署

使用内置加密密钥库时，按单容器部署步骤准备解锁密钥并启动服务。以下示例用于接入外部密钥服务（Infisical），通过反向代理（Caddy）提供访问。[单容器部署步骤](docs/local-provider.md#start-the-broker) · [外部密钥服务部署指南](docs/deployment.md)

```sh
# 1. 填写两个域名，以及外部密钥服务和数据库的启动密钥
cp .env.example .env

# 2. 启动反向代理和外部密钥服务，再在密钥服务中创建只读机器身份
docker compose up -d caddy

# 3. 在代理服务配置中填入机器身份凭据，然后启动服务
cp deploy/goatwarden.example.yaml deploy/goatwarden.yaml
# 编辑刚复制的配置文件后继续。
docker compose up -d --build goatwarden

# 4. 通过反向代理检查服务是否已启动
curl -fsS https://<GOATWARDEN_DOMAIN>/healthz
```

### 方式二　本地开发与调试

先安装编译工具（Go 1.27 或更高版本），然后构建程序。

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o goatwarden ./cmd/goatwarden
```

将下面的开发配置保存到本地文件（`local-dev.yaml`）。示例使用内存密钥提供方（`memory`），并允许在本机未启用加密连接时使用登录会话（`web.cookie_secure: false`）。

```yaml
server:
  listen_addr: "127.0.0.1:8080"
  external_url: "http://127.0.0.1:8080"
database:
  path: "./goatwarden.db"
web:
  cookie_secure: false
approvers:
  - id: "alice"
    token: "dev-approver-token"
provider:
  type: "memory"
  static:
    dev:
      REDIS_URL: "redis://localhost:6379"
    prod:
      STRIPE_API_KEY: "sk_live_example_secret_value"
policy:
  rules:
    - name: "auto-approve-dev"
      agent_tags: ["dev"]
      secret_refs: ["dev/*"]
      effect: "auto_approve"
    - name: "require-approval-prod"
      agent_tags: ["prod"]
      secret_refs: ["prod/*"]
      modes: ["cli"]
      effect: "require_approval"
```

用刚保存的配置启动代理服务。

```sh
./goatwarden server --config ./local-dev.yaml
```

打开本机登录页（`http://127.0.0.1:8080/login`），使用示例审批人令牌（`dev-approver-token`）登录控制台。

## 命令行使用指南

### 1. 管理执行方

以下操作由审批人执行。

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# 创建执行方。接口密钥的明文仅在创建时显示一次。
./goatwarden admin agents create --name dev-agent --tag dev --tag prod

# 列出已注册的执行方（支持 --json）
./goatwarden admin agents list

# 立即吊销该执行方的接口密钥
./goatwarden admin agents revoke <AGENT_ID>
```

### 2. 查看可以申请的密钥

以下操作使用执行方自己的接口密钥。列表给出可见的密钥引用及策略提示，具体申请还会按用途和风险重新判断。

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"

# 查看当前执行方可申请的密钥引用及策略提示，列表只显示元数据。
./goatwarden list
./goatwarden list --json
```

### 3. 注入临时密钥并执行命令

运行命令（`goatwarden run`）默认在标准输出返回一份结构化回执（JSON）。回执分别列出放行依据（`approval_source`）和凭证类型（`grant_mode`），保留子进程退出码。标准输出和标准错误分别脱敏，各捕获前 65,536 字节，超出部分用截断标记说明（`stdout_truncated`、`stderr_truncated`）。要把完整的脱敏输出实时接入终端或管道，使用流式选项（`--stream`）。下面三种环境变量映射都用双连字符（`--`）分隔工具选项与目标命令。[命令行回执约定](docs/adr/0002-env-injection-with-output-scrubbing.md#命令行默认返回结构化回执)

```sh
# 1. 默认使用密钥名作为环境变量名（prod/STRIPE_API_KEY → STRIPE_API_KEY）
./goatwarden run -s prod/STRIPE_API_KEY -r "执行账单核对" -- ./scripts/sync.sh

# 2. 为目标环境变量另取名称（prod/MAIN_DB_PASS → PGPASSWORD）
./goatwarden run -s PGPASSWORD=prod/MAIN_DB_PASS --timeout 5m -- psql -U app -h db.internal

# 3. 从只含引用和非敏感值的模板读取映射（--env-file）
./goatwarden run --env-file ./.env.goatwarden -- ./scripts/deploy.sh
```

只包含引用和非敏感常量的模板可以随代码提交。下面是模板文件（`.env.goatwarden`）的示例。

```dotenv
APP_ENV=production
STRIPE_API_KEY=gw://prod/STRIPE_API_KEY
PGPASSWORD=gw://prod/MAIN_DB_PASS
```

| 执行结果 | 退出码 | 行为 |
| --- | --- | --- |
| 目标命令执行完成 | 子进程的退出码 | 尽力上报退出码和耗时（`exit_code`、`duration_ms`），执行回报只包含元数据。 |
| 策略或审批人拒绝 | `77` | 在标准错误中显示原因，目标命令不会启动。 |
| 等待超时或申请过期 | `124` | 在标准错误中显示超时或过期信息。 |

命令行工具对两条输出流做脱敏。已兑换密钥达到最小长度要求（至少 6 个字符）时，工具会识别原始值、网址编码及常见的二进制转文本编码（Base64），统一显示替换标记（`[REDACTED]`）。

### 4. 审批访问申请和管理租约

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# 查看待审批的访问申请及风险提示
./goatwarden approve list
./goatwarden approve show <REQUEST_ID>

# 批准这次申请，或者签发十五分钟内最多可用十次的租约
./goatwarden approve allow <REQUEST_ID> --note "确认安全"
./goatwarden approve allow <REQUEST_ID> --lease 15m --max-uses 10 --note "批处理窗口"

# 拒绝待审批的申请
./goatwarden approve deny <REQUEST_ID> --note "请避免用命令解释器包装"

# 查看并撤销活跃租约
./goatwarden admin leases list --active
./goatwarden admin leases revoke <LEASE_ID>
```

### 5. 接入智能体工具服务（MCP）

支持模型上下文协议的编程客户端（例如 Claude Code、Cursor、Codex）可以通过标准输入输出启动工具服务。

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"
./goatwarden mcp
```

| 用途 | 工具名称 | 结果 |
| --- | --- | --- |
| 发现密钥 | `goatwarden_list_secrets` | 返回可见的密钥引用和策略提示。 |
| 查看租约 | `goatwarden_list_leases` | 返回当前执行方持有的活跃租约。 |
| 查询申请 | `goatwarden_check_request` | 返回申请状态、风险提示和审批备注。 |
| 运行命令 | `goatwarden_run_command` | 申请并等待审批，将兑换的密钥注入子进程，返回脱敏后的输出、执行结果或错误说明。 |

## 配置说明

| 用途 | 配置段 | 主要选项 |
| --- | --- | --- |
| 监听地址与时限 | `server` | 监听地址与对外地址（`listen_addr`、`external_url`），申请、授权凭证和租约的有效期（`request_default_ttl`、`request_max_ttl`、`grant_ttl`、`lease_default_ttl`、`lease_max_ttl`），租约默认使用次数（`lease_default_max_uses`）。 |
| 配额与限流 | `server` | 执行方的待审批配额（`max_pending_per_agent`），申请和登录的速率及突发上限（`request_rate_limit_per_minute`、`request_rate_limit_burst`、`login_rate_limit_per_minute`、`login_rate_limit_burst`）。 |
| 审批数据库 | `database` | 设置数据库路径。数据库（SQLite）启用预写日志、即时写事务和版本化迁移（WAL、`BEGIN IMMEDIATE`）。 |
| 网页会话 | `web` | 会话密钥、安全传输和会话有效期（`session_secret`、`cookie_secure`、`session_ttl`）。 |
| 审批人 | `approvers` | 配置身份标识和令牌。敏感字段支持从环境变量或文件读取（`env:VAR`、`file:/path`）。 |
| 密钥提供方 | `provider` | 可选本地加密存储（`local`）、外部密钥服务（`infisical`）、密码管理器及其兼容服务（`bitwarden`）或开发用内存存储（`memory`）。外部密钥服务支持机器身份认证（Universal Auth）和命名空间映射，密码管理器支持文件夹、集合和条目映射。 |
| 策略规则 | `policy.rules` | 按执行方、标签、引用、模式、命令和风险匹配（`agents`、`agent_tags`、`secret_refs`、`modes`、`command_regex`、`max_risk`），设置租约资格、有效期上限和处置方式（`allow_lease`、`max_lease_ttl`、`effect`）。 |
| 通知渠道 | `notifiers` | 设置超时和租约预设（`timeout`、`lease_presets`），配置标准回调、聊天机器人和飞书应用（`webhooks[]`、`webhook_callback`、`telegram`、`feishu`）。 |

各配置项的完整示例见[带注释的配置文件](deploy/goatwarden.example.yaml)。

## 程序接口与网页路径

| 入口 | 方法与路径 | 用途 |
| --- | --- | --- |
| 执行方接口 | `GET /v1/secrets` | 列出可申请的密钥引用及策略提示。 |
| 执行方接口 | `GET /v1/agent/leases` | 查看当前执行方的活跃租约。 |
| 执行方接口 | `POST /v1/requests` | 提交访问申请，声明命令行或接口操作（`cli`、`api`），由代理服务评估风险。 |
| 执行方接口 | `GET /v1/requests/{id}?wait=20s` | 查询申请状态，或长轮询等待审批结果。 |
| 执行方接口 | `GET /v1/requests/{id}/events` | 实时订阅指定申请的状态。 |
| 执行方接口 | `POST /v1/requests/{id}/redeem` | 兑换一次性授权凭证或租约，读取获批密钥。 |
| 执行方接口 | `POST /v1/requests/{id}/complete` | 上报命令退出码和耗时，每条申请只记一次完成事件。 |
| 审批接口 | `GET /v1/approvals`、`GET /v1/approvals/events` | 查看申请列表，订阅队列变更。 |
| 审批接口 | `GET /v1/approvals/{id}` | 查看申请详情、风险提示及能否签发租约。 |
| 审批接口 | `POST /v1/approvals/{id}/approve` | 批准申请，同一事务内签发一次性授权凭证或租约。 |
| 审批接口 | `POST /v1/approvals/{id}/deny` | 拒绝待审批的申请。 |
| 租约管理 | `GET /v1/leases`、`POST /v1/leases/{id}/revoke` | 查询或立即撤销租约。 |
| 执行方管理 | `POST /v1/admin/agents`、`GET /v1/admin/agents`、`POST /v1/admin/agents/{id}/revoke` | 创建、列出或吊销执行方。 |
| 审计接口 | `GET /v1/audit`、`GET /v1/audit/verify` | 分页查询审计事件，校验审计哈希链。 |
| 即时通信回调 | `POST /v1/callbacks/{webhook,telegram,feishu}` | 接收并验证来自通知渠道的审批操作。 |
| 网页控制台 | `GET/POST /login`、`POST /logout` | 审批人登录或退出。 |
| 网页控制台 | `GET /approvals`、`GET /approvals/events`、`GET /approvals/{id}` | 查看实时队列与风险提示，通过受保护的表单审批。 |
| 网页控制台 | `GET /leases`、`POST /leases/{id}/revoke` | 查看和撤销租约。 |
| 网页控制台 | `GET /audit` | 筛选、分页查看审计事件。 |
| 健康检查 | `GET /healthz` | 检查代理服务是否响应（`{"status":"ok"}`）。 |

兑换时，如果密钥提供方读取失败，执行方可以在授权凭证有效期内重试。如果代理服务已提交兑换，而响应在传输途中丢失，使用次数已经扣除，需要重新提交访问申请。[部署指南中的兑换重试说明](docs/deployment.md#5-run-commands-with-the-goatwarden-cli)

## 版本与升级

代理服务、命令行工具和智能体工具应一起跟进最新版。接口或返回字段有变化时，接入方负责人按变更说明更新自己的脚本。项目不保证旧版调用方继续兼容。[版本约定](docs/adr/0010-client-version-policy.md)

## 开发与测试

```sh
# 静态编译
CGO_ENABLED=0 go build ./...

# 运行全部测试，覆盖接口、命令行、模拟的外部密钥和通知服务，以及部署配置
CGO_ENABLED=0 go test -count=1 ./...

# 运行竞态检测测试
go test -race -count=1 ./...

# 使用本地容器环境运行外部密钥服务和代理服务的端到端测试（OrbStack 或 Docker、Infisical OSS）
./e2e/run.sh

# 可选。通过终端管理工具（Herdr）接入空闲编程智能体（例如 Codex），验证真实使用过程中的输出脱敏
./e2e/run.sh --herdr-pane <PANE_ID>
```

运行环境、浏览器验收和可选的智能体验证见[端到端测试说明](e2e/README.md)。

## 相关文档

- [产品概述](PRODUCT.md#中文概述)
- [中文术语表](GLOSSARY.md#中文术语)
- [自托管部署指南](docs/deployment.md)
- [本地密钥提供方与管理接口](docs/local-provider-api.md)
- [架构决策记录](docs/adr/)
