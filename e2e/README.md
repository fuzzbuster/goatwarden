# Real End-to-End Test Suite (`e2e/`)

Runs a zero-mock end-to-end test stack on local Docker / OrbStack:

- **Secret Provider**: real `infisical/infisical:latest-postgres` + `postgres:16-alpine` + `redis:7-alpine`, bootstrapped headlessly via `POST /api/v1/admin/bootstrap` with a read-only (`viewer`) Universal Auth Machine Identity and 5 secrets across `dev:/`, `prod:/`, and `prod:/billing`.
- **Broker**: built from the repository's production [`Dockerfile`](../Dockerfile) (`read_only: true`, `no-new-privileges`, non-root UID 10001) talking to `http://infisical:8080` over the Docker network.
- **CLI & Notifier**: local static `goatwarden` CLI binary + local HTTP Webhook receiver verifying both Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`) and legacy `X-Goatwarden-Signature-256` signatures.
- **Real AI Agent option for the Infisical suite**: drives an idle coding agent (such as Codex or `pi`) inside [Herdr](https://herdr.dev) and checks that the child received the expected test secrets and that the tested secret variants stay out of the agent transcript. The primary product acceptance scenario uses a real coding agent and is specified [below](#容器内代理服务与真实智能体的首轮验收).

## Prerequisites

- Docker / OrbStack (`docker compose`)
- Go 1.27+
- Python 3 (standard library only, no `pip install` needed)
- `curl`

## Usage

### 1. Full Real Stack E2E (Infisical + Goatwarden Broker + CLI + Web UI + Standard Webhooks + MCP)

```sh
./e2e/run.sh
```

What this verifies:
1. Broker `/healthz` readiness
2. `goatwarden admin agents create` / `list` (never re-exposes plaintext API key)
3. `goatwarden list` against real Infisical (3 Namespaces, 5 Secret References, zero secret values)
4. Auto-approved `dev/*` `goatwarden run` with rename mapping, real JIT fetch from Infisical, and raw / URL-encoded / Base64 output scrubbing on `stdout`/`stderr`
5. `--env-file` (`gw://` template + static vars)
6. Policy deny (`deny-prod-env-dump` → exit code `77`)
7. Human approval through Web UI HTTP forms, including CSRF protection and a link-preview-safe `GET /approvals/{id}`. The receiver verifies both webhook signatures. The CLI waits for the decision, then fetches and scrubs secrets from the root and `/billing` folders. The Broker rejects replay of the `one_shot` Grant with HTTP `409`.
8. Human denial via `/v1/approvals/{id}/deny` → exit code `77`
9. Immutable Audit Trail via `/v1/audit` and Web UI `/audit`
10. Command Risk Scorer & `max_risk: low` automatic escalation from `auto_approve` to `pending`
11. Reusable Lease Grants via `goatwarden approve` / `admin leases` / Web UI `/leases`: interpreter default `exact:` scope, instant Lease auto-reuse, `max_uses` exhaustion, risk-escalation blocking on broad `cmd:python3` Leases, and immediate revocation
12. Bidirectional Standard Webhooks (`/v1/callbacks/webhook`): endpoint challenge handshake, invalid signature `401`, unmapped user `403`, signed approval `200`, replay `409`, and terminal `access_request.approved` delivery linked via `original_webhook_id`
13. Stdio MCP initialization, secret discovery, request status, and Lease listing. Command execution covers `working_dir` and relative `env_files`, output scrubbing, token isolation, and structured `policy_denied` errors. A child that exits with code `42` returns scrubbed output and produces one matching `command.completed` Audit Event.
14. One-shot Grant recovery during a real Infisical outage. Redemption returns HTTP `502` without recording a redemption. The same Grant returns the approved secret once after Infisical restarts, then rejects replay with HTTP `409`.
15. Broker restart with an unused and a consumed one-shot Grant. The check compares both Grants and the verified audit chain before and after restart. The consumed Grant still rejects replay. Redeeming the unused Grant appends one Audit Event linked to the pre-restart chain head.
16. Zero secrets at rest in raw SQLite files (`goatwarden.db`, `-wal`, `-shm`) and Broker container `debug` logs
17. Immediate Agent revocation via `goatwarden admin agents revoke`

### 2. Include real browser approval

Install [agent-browser](https://agent-browser.dev/) and run `agent-browser install` to prepare Chrome. Add `--browser` to check the Approver sign-in, approval submission, and HTMX updates in a separate browser session.

```sh
./e2e/run.sh --browser
```

To watch the two tabs as they update, run Chrome with a visible window.

```sh
AGENT_BROWSER_HEADED=1 ./e2e/run.sh --browser
```

The Pending tab stays open while a new request appears. The test clicks **Approve Access Request** in a second tab. The decision panel updates in place, and the Pending tab removes that request through another HTMX swap.

### 3. Include a Real AI Coding Agent via Herdr

Open an idle agent pane (e.g. Codex in `/tmp`) inside Herdr, inspect its pane ID with `herdr agent list`, and pass `--herdr-pane`:

```sh
./e2e/run.sh --herdr-pane w17:p1
```

### 4. Keep the Stack Running for Interactive Inspection

```sh
./e2e/run.sh --keep
```

Each run uses a new Compose project and private `e2e/.tmp/run.*` directory; it does not reset earlier runs. With `--keep`, follow the printed commands to stop the webhook and tear down that exact Compose project, then remove its run directory (it contains test credentials).

To run multiple stacks at the same time, set distinct `E2E_INFISICAL_PORT`, `E2E_BROKER_PORT`, and `E2E_WEBHOOK_PORT` values. The defaults are `18080`, `18081`, and `18082`.

## Local encrypted provider

Run the production binary against isolated local SQLite databases without Docker or an external provider. The script verifies management, incremental import, CAS, TOTP with an independent calculation, Agent redemption, restart recovery, wrong-key rejection, audit integrity, and plaintext absence in persistent files.

```sh
CGO_ENABLED=0 go build -o /tmp/goatwarden-local ./cmd/goatwarden
python3 e2e/local_provider_e2e.py --binary /tmp/goatwarden-local
```

Use `--keep` to leave the test Broker running for browser inspection. The printed artifact directory contains a private `connection.json`, a process ID, configuration, logs, and an acceptance receipt bound to the source and binary SHA. Stop that exact process after inspection. All entries and credentials are synthetic.

Clean up only the resources recorded by that run. The helper verifies the Broker's config path and permits only the browser session named by the receipt; it never uses a global browser close.

```sh
python3 e2e/local_cleanup.py --artifact-dir /path/from/run
```

Run the HTMX flow against that retained test Broker. It checks login, navigation, creation, metadata-only editing, reveal/copy feedback, replacement, version conflict, search, incremental import, TOTP, deletion, audit filtering, and mobile layout. It saves screenshots and closes its browser session.

```sh
python3 e2e/local_provider_e2e.py --binary /tmp/goatwarden-local --keep
python3 e2e/local_browser_e2e.py --connection /path/from/first/run/connection.json
```

## 容器内代理服务与真实智能体的首轮验收

首批组合已完成实跑。首要使用者是编程智能体，入口是命令行，代理服务以单实例运行在容器中。密钥值落盘必须加密。首套验收环境使用内置加密密钥库。审批库与密钥库是同一持久卷中的两个独立数据库，解锁密钥单独提供。[首批实测结果](../docs/verification/results.md#首批授权与执行回执验收) · [单容器配置](../docker-compose.local.yml) · [容器配置示例](../deploy/goatwarden.local.docker.example.yaml)

1. 审批人录入一个合成测试密钥，为它配置需要人工审批的策略。验证本地密钥库保存加密条目，审批库、数据库日志、服务日志和默认元数据页面中均没有测试密钥明文。
2. 给真实编程智能体的命令行执行环境配置专属执行方凭据。任务提示只给出要执行的操作和密钥引用。让智能体查看可申请的引用，再以默认输出模式通过命令行提交测试任务。记录申请编号，核对命令行正在等待，审批人能在网页待办中按同一编号看到命令、用途和引用。
3. 审批人在网页批准，并签发至少可使用两次的租约。执行方本机的目标子进程使用注入的测试值完成校验。智能体从这次调用的标准输出解析回执，核对申请编号、审批结论、退出码和脱敏输出，确认放行依据为“人工批准”、凭证类型为“租约”。
4. 智能体在租约有效期内再次提交相同用途、相同范围的命令，取得新的申请编号。第二份回执应显示“复用已有租约、租约”。分别按两次申请的编号核对审批决定、兑换审计与执行回报，两次均应能追溯到同一租约。[放行依据验收](../docs/adr/0009-centralized-authorization-decisions.md#成功申请的放行依据与凭证类型)
5. 核对两次执行回报的退出码与耗时。检查回执、智能体对话和终端输出中没有测试密钥明文，记录受测服务和命令行版本、容器标识及不含密钥值的验收结果。
6. 另起一条申请，显式选择流式模式。通过管道读取目标命令输出的测试标记，检查脱敏和退出码符合约定。[命令行回执与流式模式](../docs/adr/0002-env-injection-with-output-scrubbing.md#命令行默认返回结构化回执)

现有真实智能体脚本连接外部密钥服务（Infisical），本地密钥存储脚本在宿主机启动代理服务。两者提供可复用的步骤，首轮组合的通过依据须来自上述场景的一次完整运行。[真实智能体与命令行](verify_herdr_agent.py) · [本地加密存储检查](local_provider_e2e.py)
