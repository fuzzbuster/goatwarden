# Goatwarden

[English](README.md) | 简体中文

**Goatwarden** 是一款可自托管、带人工审批机制的密钥代理服务（**Broker**）与命令行工具（`goatwarden`）。AI 编程/自动化 **Agent** 与开发者可临时、可审计地使用密钥，无需保存明文 `.env` 文件，也不必给 Agent 发放 Secret Provider 的长期凭据。

## 核心特性

- **零明文落盘（Zero Secrets at Rest）**：Broker 绝不在 SQLite 数据库中存储或缓存任何明文密钥。审批通过后签发一次性（`one_shot`）或时间窗口可复用（`lease`）**Grant**，在 Agent 原子兑换时向 **Secret Provider**（支持 **Infisical OSS**、原生纯 Go 端到端加密的 **Bitwarden / Vaultwarden / NodeWarden** 和本地加密 provider）实时拉取。
- **本地加密 Secret Provider**：使用 `provider.type: local`，无需外部秘密后端。通过 CLI、Admin API 和现有 HTMX Web 管理密码、AK/SK 与 TOTP，支持单条写入、JSON/.env 增量导入、版本校验和全动作审计。见[本地 provider 配置](docs/local-provider.md)。
- **默认拒绝（Deny-First）策略引擎与静态风险评估**：首条匹配 **Policy Rule**，支持 Agent 身份/标签、Secret Reference 通配符、`modes`、`command_regex`、`allow_lease` / `max_lease_ttl` 与 `max_risk` 风险阈值控制；内置确定性 `argv` 静态风险分析器（`low` / `medium` / `high`），自动拦截或升级高危外泄命令并禁止高风险请求发放 Lease。
- **可复用 Lease 授权**：审批人可按命令范围、TTL 和最大使用次数签发 **Lease Grant**（支持 Web UI、CLI、REST 与 IM 一键撤销），减少高频合法任务重复打扰，每次复用均记录独立审计事件。
- **双向交互式 IM 审批与 Standard Webhooks**：支持 **Standard Webhooks**（双向签名 + `/v1/callbacks/webhook` 握手验证与防重放）、**Telegram Bot**（`polling` / `webhook` 内联按钮审批）与 **飞书开放平台应用**（官方 `larksuite/oapi-sdk-go/v3` WebSocket 长连接或 HTTP 回调卡片 + 跨端状态自动同步），并兼容单向 Notifier。
- **内置嵌入式 HTMX + SSE Web 控制台**：全部静态资源通过 `embed.FS` 内嵌（零 CDN、零 Node 构建），支持登录限流、CSRF 防护、风险徽章/信号警告、SSE 实时队列 `/approvals`、`/leases` 租约管理与 `/audit` 审计查询。
- **实时 CLI、审批 CLI 与 Agent 原生 MCP Server**：`goatwarden run` 优先消费 SSE 事件流并自动降级至 `?wait=20s` 长轮询，子进程内存注入并对 `stdout`/`stderr` 全变体脱敏；审批人可使用 `goatwarden approve` / `goatwarden admin leases`；AI 编程 Agent 可直接接入 `goatwarden mcp`（stdio MCP Server）。
- **防篡改审计哈希链与运行加固**：每条 Audit Event 顺序链接 SHA-256 哈希链（支持 `GET /v1/audit/verify` 校验），配合 `BEGIN IMMEDIATE` 写事务串行化、版本化迁移、Agent 请求限流与待审配额、幂等 `/complete` 回调以及配置文件 `env:`/`file:` 密钥间接引用。
- **单静态二进制与内网隔离部署**：纯 Go 构建（`CGO_ENABLED=0`、Go 1.27+、`modernc.org/sqlite` + `ent`），附带多阶段 `Dockerfile`、内网隔离 `docker-compose.yml` 与双域名 `Caddyfile`。

## 系统架构

```mermaid
flowchart LR
    Agent["Agent / goatwarden CLI"] -->|HTTPS Bearer Key| Caddy["Caddy TLS"]
    Approver["审批人 (Web UI / Admin CLI)"] -->|HTTPS Session + CSRF / Bearer Token| Caddy
    Caddy -->|Docker 内网| Broker["Goatwarden Broker (Echo + ent/SQLite)"]
    Broker -->|实时拉取| Provider["Secret Provider (Infisical / Bitwarden / Vaultwarden / NodeWarden)"]
    Broker -->|按需解密| Local["Local Provider (加密 SQLite)"]
    Broker -.->|异步告警| Notifiers["Notifiers (Webhook / Telegram / 飞书)"]
```

- **Agent 永不直连 Secret Provider**：只有 Broker 在内网中持有 Secret Provider 凭据；Agent 仅通过逻辑 **Secret Reference**（`<namespace>/<KEY>`）访问密钥，完全隔离 Infisical 的 workspaceId、environment 和 secretPath。
- **Access Request 与 Grant 分离建模**：同时支持一次性 `one_shot` Grant 与带范围/TTL/次数限制的可复用 `lease` Grant，每次复用均记录独立审计事件并支持随时吊销。

## 安全边界

- Broker 审核的是 Agent **声明的**命令或操作。`command_regex` 匹配的是以空格拼接的参数列表，并不验证实际运行的可执行文件、脚本内容或环境。只为可信的 Agent 和命令授权。
- 输出脱敏只用于减少托管 `stdout`、`stderr` 上的意外披露，**不是沙箱**。目标进程及其后代能够读取注入的密钥；CLI 不限制文件和网络写入、同一操作系统账号下其他进程的访问，也无法覆盖任意输出变换。目标进程不继承 `GOATWARDEN_TOKEN` 和 `GOATWARDEN_APPROVER_TOKEN`；审批凭据也不应放在 Agent 自身的环境里。
- Broker 不持久化从 Secret Provider 拉取的值；命令、申请理由、审批备注等提交的元数据可能写入 SQLite 或发往 Notifier，不要把密钥写进这些字段。吊销可阻止后续兑换，无法收回已交付的值。
- 当前 Infisical 适配器在发现时会将目录原始值读入 Broker 内存，再只返回名称；兑换也读取目录，再只返回获批的键。上游读取范围见 [ADR-0004](docs/adr/0004-jit-secret-fetch-on-redeem.md)。

## 快速开始

### 方式一：Docker Compose + Caddy 自托管部署（推荐）

完整部署说明请参考 [docs/deployment.md](docs/deployment.md)。

```sh
# 1. 配置双域名及 Infisical/PostgreSQL 启动密钥
cp .env.example .env

# 2. 启动 Caddy 和 Infisical，在 Infisical 创建只读 Machine Identity
docker compose up -d caddy

# 3. 填好 Broker 配置（包括 Machine Identity），再启动 Broker
cp deploy/goatwarden.example.yaml deploy/goatwarden.yaml
# 编辑 deploy/goatwarden.yaml 后继续。
docker compose up -d --build goatwarden

# 4. 通过 Caddy 验证 Broker 健康状态
curl -fsS https://<GOATWARDEN_DOMAIN>/healthz
```

### 方式二：本地单二进制构建与运行

需要 Go 1.27+ 环境。

```sh
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o goatwarden ./cmd/goatwarden
```

创建一个用于本地开发的最小 YAML 配置文件（使用 `provider.type: "memory"`，并在本地 HTTP 调试时设置 `web.cookie_secure: false`）：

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

启动 Broker：

```sh
./goatwarden server --config ./local-dev.yaml
```

在浏览器访问 `http://127.0.0.1:8080/login`，使用审批人 Token（`dev-approver-token`）登录 Web 审批与审计控制台。

## CLI 使用指南

### 1. 管理 Agent（审批人 / 管理员）

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# 创建 Agent（明文 API Key 仅在创建时显示一次）
./goatwarden admin agents create --name dev-agent --tag dev --tag prod

# 列出已注册的 Agent（支持 --json）
./goatwarden admin agents list

# 立即吊销某个 Agent 的 API Key
./goatwarden admin agents revoke <AGENT_ID>
```

### 2. 发现可见密钥（Agent）

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"

# 列出当前 Agent 有权请求的 Secret Reference 及生效策略（不返回任何密钥值）
./goatwarden list
./goatwarden list --json
```

### 3. 注入临时密钥并执行命令（`goatwarden run`）

`goatwarden run` 支持三层环境变量映射，且必须使用 `--` 显式分隔待执行的目标命令：

```sh
# 1. 同名默认映射（prod/STRIPE_API_KEY -> STRIPE_API_KEY）
./goatwarden run -s prod/STRIPE_API_KEY -r "执行账单核对" -- ./scripts/sync.sh

# 2. 显式重命名目标环境变量（prod/MAIN_DB_PASS -> PGPASSWORD）
./goatwarden run -s PGPASSWORD=prod/MAIN_DB_PASS --timeout 5m -- psql -U app -h db.internal

# 3. 使用非敏感模板文件（--env-file）
./goatwarden run --env-file ./.env.goatwarden -- ./scripts/deploy.sh
```

可安全提交到 Git 的 `.env.goatwarden` 模板示例：

```dotenv
APP_ENV=production
STRIPE_API_KEY=gw://prod/STRIPE_API_KEY
PGPASSWORD=gw://prod/MAIN_DB_PASS
```

**CLI 行为与退出码约定：**

| 执行结果 | 退出码 | 行为说明 |
| --- | --- | --- |
| 目标命令执行完成 | 原样透传子进程退出码 | 尽力上报执行结果（`exit_code`、`duration_ms`，不上报输出文本）。 |
| 策略拒绝或审批人拒绝 | `77` | 向 `stderr` 输出拒绝信息，不启动子进程。 |
| 等待审批超时或请求过期 | `124` | 向 `stderr` 输出超时/过期提示并退出。 |

子进程的所有 `stdout` 和 `stderr` 均会经过流式滑动窗口脱敏器，自动将长度 ≥ 6 的已兑换密钥（原始值、URL 编码、Base64 编码）替换为 `[REDACTED]`。

### 4. 命令行审批与 Lease 管理（审批人 CLI）

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_APPROVER_TOKEN="dev-approver-token"

# 查看待审批请求与风险信号
./goatwarden approve list
./goatwarden approve show <REQUEST_ID>

# 批准一次性授权或签发可复用 Lease
./goatwarden approve allow <REQUEST_ID> --note "确认安全"
./goatwarden approve allow <REQUEST_ID> --lease 15m --max-uses 10 --note "批处理窗口"

# 拒绝待审批请求
./goatwarden approve deny <REQUEST_ID> --note "请避免使用 shell 包装"

# 查看并吊销活跃 Lease
./goatwarden admin leases list --active
./goatwarden admin leases revoke <LEASE_ID>
```

### 5. Agent 原生 MCP Server（`goatwarden mcp`）

通过 `stdio` 直接接入支持 MCP 的 AI 编程客户端（Claude Code、Cursor、Codex 等）：

```sh
export GOATWARDEN_URL="http://127.0.0.1:8080"
export GOATWARDEN_TOKEN="<AGENT_API_KEY>"
./goatwarden mcp
```

提供的 MCP 工具（全部响应均经过脱敏，绝不返回明文密钥）：
- `goatwarden_list_secrets`：只读发现策略允许的 Secret Reference 与生效策略
- `goatwarden_list_leases`：只读查看当前 Agent 持有的活跃 Lease
- `goatwarden_check_request`：只读查询指定 Access Request 状态、风险信号与审批备注
- `goatwarden_run_command`：提交审批（SSE 实时等待）、内存注入执行、全变体输出脱敏并返回结构化结果与可执行错误引导

## 配置说明

完整带注释的配置示例见 [deploy/goatwarden.example.yaml](deploy/goatwarden.example.yaml)，主要配置段包括：

- `server`：`listen_addr`、`external_url`、`request_default_ttl`、`request_max_ttl`、`grant_ttl`、`lease_default_ttl`、`lease_max_ttl`、`lease_default_max_uses`、`max_pending_per_agent`、`request_rate_limit_per_minute`、`request_rate_limit_burst`、`login_rate_limit_per_minute`、`login_rate_limit_burst`
- `database`：SQLite 数据库路径（自动启用 WAL 模式、`BEGIN IMMEDIATE` 写锁与版本化迁移）
- `web`：`session_secret`、`cookie_secure`、`session_ttl`
- `approvers`：审批人 ID 与 Bearer Token 列表（所有密钥字段支持 `env:VAR` 和 `file:/path` 间接引用）
- `provider`：`infisical`（Universal Auth + `namespaces` 逻辑映射）、`bitwarden`（纯 Go 原生 E2EE，统一兼容官方 Bitwarden、Vaultwarden 与 NodeWarden，支持 Folder / Collection / Item 映射）或 `memory`（仅限本地开发）
- `policy.rules`：首条匹配策略规则（`agents`、`agent_tags`、`secret_refs`、`modes`、`command_regex`、`max_risk`、`allow_lease`、`max_lease_ttl`、`effect`）
- `notifiers`：单向通知与双向交互审批通道（`timeout`、`lease_presets`、Standard `webhooks[]`、`webhook_callback`、`telegram` 轮询/回调、`feishu` 自定义机器人或应用 WebSocket/回调）

## REST API 与 Web 路由一览

| 类别 | 方法与路径 | 说明 |
| --- | --- | --- |
| Agent API | `GET /v1/secrets` | 列出允许请求的 Secret Reference 及生效策略（无密钥值） |
| Agent API | `GET /v1/agent/leases` | 列出当前 Agent 自身持有的活跃 Lease |
| Agent API | `POST /v1/requests` | 提交 Access Request（`cli` 或 `api` 模式，附带静态风险评分） |
| Agent API | `GET /v1/requests/{id}?wait=20s` | 查询请求状态或长轮询等待审批结果 |
| Agent API | `GET /v1/requests/{id}/events` | 通过 Server-Sent Events（SSE）实时订阅请求状态 |
| Agent API | `POST /v1/requests/{id}/redeem` | 原子兑换已批准的 `one_shot` 或 `lease` Grant（实时拉取密钥） |
| Agent API | `POST /v1/requests/{id}/complete` | 幂等上报命令退出码与耗时（审计闭环） |
| 审批 / 管理 API | `GET /v1/approvals`, `GET /v1/approvals/events` | 列出 Access Request 与订阅队列 SSE 事件 |
| 审批 / 管理 API | `GET /v1/approvals/{id}` | 查看单个 Access Request 详情、风险信号与 Lease 资格 |
| 审批 / 管理 API | `POST /v1/approvals/{id}/approve` | 原子批准并签发 `one_shot` 或 `lease` Grant |
| 审批 / 管理 API | `POST /v1/approvals/{id}/deny` | 原子拒绝待审批请求 |
| 审批 / 管理 API | `GET /v1/leases`, `POST /v1/leases/{id}/revoke` | 查询与立即吊销 Lease Grant |
| 审批 / 管理 API | `POST /v1/admin/agents`, `GET /v1/admin/agents`, `POST /v1/admin/agents/{id}/revoke` | 创建、列出与吊销 Agent |
| 审批 / 管理 API | `GET /v1/audit`, `GET /v1/audit/verify` | 分页查询 Audit Event 并校验 SHA-256 哈希链完整性 |
| IM 回调 | `POST /v1/callbacks/{webhook,telegram,feishu}` | 经签名校验的双向交互审批回调端点 |
| Web UI (HTMX + SSE) | `GET/POST /login`, `POST /logout` | 审批人登录 / 退出 |
| Web UI (HTMX + SSE) | `GET /approvals`, `GET /approvals/events`, `GET /approvals/{id}` | 实时队列、风险提示与 CSRF 保护审批页 |
| Web UI (HTMX + SSE) | `GET /leases`, `POST /leases/{id}/revoke` | 活跃 Lease 查看与一键吊销 |
| Web UI (HTMX + SSE) | `GET /audit` | 可筛选、分页的审计日志页面 |
| 健康检查 | `GET /healthz` | 存活探针（`{"status":"ok"}`） |

## 开发与测试

```sh
# 静态编译
CGO_ENABLED=0 go build ./...

# 运行全部测试（HTTP API、CLI 端到端、离线 Infisical/Notifier Fake、部署配置冒烟测试）
CGO_ENABLED=0 go test -count=1 ./...

# 运行竞态检测测试
go test -race -count=1 ./...

# 在本地 OrbStack/Docker 上运行真实 Infisical OSS + Goatwarden 容器全链路 E2E 测试
./e2e/run.sh

# 可选：通过 Herdr 联动空闲 AI Agent（如 Codex）执行真实 Agent 端到端防泄露验证
./e2e/run.sh --herdr-pane <PANE_ID>
```

完整说明见 [e2e/README.md](e2e/README.md)。

## 相关文档

- [GLOSSARY.md](GLOSSARY.md) — 领域核心术语表
- [docs/deployment.md](docs/deployment.md) — Docker Compose + Caddy 自托管部署指南
- [docs/adr/](docs/adr/) — 架构决策记录（Broker API、内存环境变量注入与输出脱敏、Request/Grant 分离、实时拉取与零落盘）
