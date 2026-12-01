# Goatwarden

[English](README.md) | 简体中文

**Goatwarden** 是一款可自托管、带人工审批机制的密钥代理服务（**Broker**）与命令行工具（`goatwarden`）。AI 编程/自动化 **Agent** 与开发者可临时、可审计地使用密钥，无需保存明文 `.env` 文件，也不必给 Agent 发放 Secret Provider 的长期凭据。

## 核心特性

- **零明文落盘（Zero Secrets at Rest）**：Broker 绝不在 SQLite 数据库中存储或缓存任何明文密钥。审批通过后签发一次性（`one_shot`）**Grant**，仅在 Agent 原子兑换时才向 **Secret Provider**（当前支持 Infisical OSS，并预留窄接口 `SecretProvider` 便于后续接入 Bitwarden）实时拉取并一次性返回。
- **默认拒绝（Deny-First）YAML 策略引擎**：自上而下首条匹配的 **Policy Rule**，未匹配则默认拒绝；支持按 Agent 名称/ID、标签（tags）、Secret Reference 通配符（`prod/*`、`prod/**`）、执行模式（`cli` / `api`）及可选 `command_regex` 精确限制命令形态，多密钥请求采用最严格优先聚合（`deny` > `require_approval` > `auto_approve`）。
- **人工审批与多通道异步通知（Notifier）**：当 **Access Request** 进入 `pending` 状态时，Broker 异步分发通知至 **通用 JSON Webhook**（支持 HMAC-SHA256 签名）、**Telegram Bot** 以及 **飞书自定义机器人**（支持 HMAC 时间戳+密钥签名），附带完整命令上下文与 Web 审批链接；通知失败仅记录日志，绝不阻塞或影响请求。
- **内置嵌入式 HTMX Web 界面**：HTML 模板、样式与 vendored HTMX 全部通过 `embed.FS` 编译进单一二进制文件（零外部 CDN、零 Node 构建链）。支持审批人 Token 登录（`HttpOnly; SameSite=Lax; Secure` 签名 Cookie）、CSRF 校验、防 IM 链接预览误触发（`GET` 永不修改状态）、实时轮询的 `/approvals` 队列、原子 CAS 审批以及可筛选的 `/audit` 审计视图。
- **子进程环境变量注入与流式脱敏**：`goatwarden run` 将密钥传给目标进程环境，不写入 env 文件。支持同名映射、显式重命名及 `gw://` 模板（`--env-file`），通过 HTTP 长轮询（`?wait=20s`）等待审批，并在 `stdout`/`stderr` 中跨分片替换长度 ≥ 6 的密钥原始值、URL 编码与 Base64 编码。
- **不可变审计日志（Audit Event）**：完整记录全生命周期事件（`agent.created`、`agent.revoked`、`request.created`、`request.auto_approved`、`request.approved`、`request.denied`、`request.expired`、`grant.redeemed`、`command.completed`），不含任何明文密钥，支持通过 `/v1/audit` 与 `/audit` 分页筛选查询。
- **单静态二进制与内网隔离部署**：纯 Go 构建（`CGO_ENABLED=0`、Go 1.27+、`modernc.org/sqlite` + `ent`），附带多阶段 `Dockerfile`、内网隔离 `docker-compose.yml` 与双域名 `Caddyfile`。

## 系统架构

```mermaid
flowchart LR
    Agent["Agent / goatwarden CLI"] -->|HTTPS Bearer Key| Caddy["Caddy TLS"]
    Approver["审批人 (Web UI / Admin CLI)"] -->|HTTPS Session + CSRF / Bearer Token| Caddy
    Caddy -->|Docker 内网| Broker["Goatwarden Broker (Echo + ent/SQLite)"]
    Broker -->|Universal Auth 实时拉取| Provider["Secret Provider (Infisical OSS)"]
    Broker -.->|异步告警| Notifiers["Notifiers (Webhook / Telegram / 飞书)"]
```

- **Agent 永不直连 Secret Provider**：只有 Broker 在内网中持有 Secret Provider 凭据；Agent 仅通过逻辑 **Secret Reference**（`<namespace>/<KEY>`）访问密钥，完全隔离 Infisical 的 workspaceId、environment 和 secretPath。
- **Access Request 与 Grant 分离建模**：当前 MVP 签发一次性 `one_shot` Grant，底层数据模型已为后续按时间窗口复用的 `lease` Grant 预留结构，升级无需重构表结构。

## 安全边界

- Broker 审核的是 Agent **声明的**命令或操作。`command_regex` 匹配的是以空格拼接的参数列表，并不验证实际运行的可执行文件、脚本内容或环境。只为可信的 Agent 和命令授权。
- 输出脱敏只用于减少托管 `stdout`、`stderr` 上的意外披露，**不是沙箱**。目标进程及其后代能够读取注入的密钥；CLI 不限制文件和网络写入、同一操作系统账号下其他进程的访问，也无法覆盖任意输出变换。目标进程不继承 `GOATWARDEN_TOKEN` 和 `GOATWARDEN_APPROVER_TOKEN`；审批凭据也不应放在 Agent 自身的环境里。
- Broker 不持久化从 Secret Provider 拉取的值；命令、申请理由、审批备注等提交的元数据可能写入 SQLite 或发往 Notifier，不要把密钥写进这些字段。吊销可阻止后续兑换，无法收回已交付的值。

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

## 配置说明

完整带注释的配置示例见 [deploy/goatwarden.example.yaml](deploy/goatwarden.example.yaml)，主要配置段包括：

- `server`：`listen_addr`、`external_url`、`request_default_ttl`（默认 `5m`）、`request_max_ttl`（默认 `30m`）、`grant_ttl`（默认 `60s`）
- `database`：SQLite 数据库路径（自动启用 WAL 模式、`busy_timeout` 与外键约束）
- `web`：`session_secret`、`cookie_secure`（默认 `true`）、`session_ttl`（默认 `12h`）
- `approvers`：审批人 ID 与 Bearer Token 列表
- `provider`：`infisical`（Universal Auth + `namespaces` 逻辑映射）或 `memory`（仅限本地开发）
- `policy.rules`：首条匹配策略规则（`agents`、`agent_tags`、`secret_refs`、`modes`、`command_regex`、`effect`）
- `notifiers`：`timeout`、`webhooks[]`、`telegram`、`feishu`

## REST API 与 Web 路由一览

| 类别 | 方法与路径 | 说明 |
| --- | --- | --- |
| Agent API | `GET /v1/secrets` | 列出允许请求的 Secret Reference 及生效策略（无密钥值） |
| Agent API | `POST /v1/requests` | 提交 Access Request（`cli` 或 `api` 模式） |
| Agent API | `GET /v1/requests/{id}?wait=20s` | 查询请求状态或长轮询等待审批结果 |
| Agent API | `POST /v1/requests/{id}/redeem` | 原子兑换已批准的 `one_shot` Grant（实时拉取密钥） |
| Agent API | `POST /v1/requests/{id}/complete` | 上报命令退出码与耗时（审计闭环） |
| 审批 / 管理 API | `GET /v1/approvals` | 列出 Access Request（支持按 `status` 筛选） |
| 审批 / 管理 API | `GET /v1/approvals/{id}` | 查看单个 Access Request 详情 |
| 审批 / 管理 API | `POST /v1/approvals/{id}/approve` | 原子批准并签发 `one_shot` Grant |
| 审批 / 管理 API | `POST /v1/approvals/{id}/deny` | 原子拒绝待审批请求 |
| 审批 / 管理 API | `POST /v1/admin/agents` | 创建 Agent（仅返回一次明文 API Key） |
| 审批 / 管理 API | `GET /v1/admin/agents` | 列出已注册 Agent |
| 审批 / 管理 API | `POST /v1/admin/agents/{id}/revoke` | 立即吊销 Agent |
| 审批 / 管理 API | `GET /v1/audit` | 分页筛选查询不可变 Audit Event |
| Web UI (HTMX) | `GET/POST /login`, `POST /logout` | 审批人登录 / 退出 |
| Web UI (HTMX) | `GET /approvals`, `GET /approvals/{id}` | 实时刷新待审批队列与 CSRF 保护的审批详情页 |
| Web UI (HTMX) | `GET /audit` | 可筛选、分页的审计日志页面 |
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
