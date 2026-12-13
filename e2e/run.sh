#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export E2E_INFISICAL_PORT="${E2E_INFISICAL_PORT:-18080}"
export E2E_BROKER_PORT="${E2E_BROKER_PORT:-18081}"
export E2E_WEBHOOK_PORT="${E2E_WEBHOOK_PORT:-18082}"
export E2E_INFISICAL_URL="http://127.0.0.1:${E2E_INFISICAL_PORT}"
export E2E_BROKER_URL="http://127.0.0.1:${E2E_BROKER_PORT}"
export E2E_APPROVER_TOKEN="${E2E_APPROVER_TOKEN:-e2e-approver-token-0123456789abcdef}"
export E2E_WEBHOOK_SECRET="${E2E_WEBHOOK_SECRET:-e2e-webhook-hmac-secret-0123456789}"

KEEP_STACK=0
HERDR_PANE=""
export E2E_BROWSER=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep)
      KEEP_STACK=1
      shift
      ;;
    --browser)
      E2E_BROWSER=1
      shift
      ;;
    --herdr-pane)
      HERDR_PANE="${2:?--herdr-pane requires a pane ID or agent name}"
      shift 2
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./e2e/run.sh [--keep] [--browser] [--herdr-pane <pane-id-or-agent>]

Spins up a real PostgreSQL + Redis + Infisical OSS + Goatwarden Broker stack
via Docker Compose (OrbStack/Docker), bootstraps Infisical headlessly, and runs
the full real end-to-end verification suite.

Options:
  --keep                  Keep containers and webhook receiver running after exit
  --browser               Also verify browser approval and live queue updates via agent-browser
  --herdr-pane <target>   Also drive an idle AI coding agent (e.g. Codex) via Herdr
EOF
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

for cmd in docker go python3 curl; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "Missing required command: $cmd" >&2
    exit 1
  fi
done

if [[ "$E2E_BROWSER" -eq 1 ]] && ! command -v agent-browser >/dev/null 2>&1; then
  echo "Missing required command for --browser: agent-browser" >&2
  exit 1
fi

mkdir -p "${SCRIPT_DIR}/.tmp"
TMP_DIR="$(mktemp -d "${SCRIPT_DIR}/.tmp/run.XXXXXXXX")"
RUN_ID="${TMP_DIR##*.}"
export COMPOSE_PROJECT_NAME="goatwarden-e2e-$(printf '%s' "$RUN_ID" | tr '[:upper:]' '[:lower:]')"
export E2E_TMP_DIR="${TMP_DIR}"
export E2E_WEBHOOK_LOG="${TMP_DIR}/webhooks.jsonl"
export E2E_GOATWARDEN_BIN="${TMP_DIR}/goatwarden"

WEBHOOK_PID=""
cleanup() {
  local exit_code=$?
  if [[ "$KEEP_STACK" -eq 0 ]]; then
    if [[ -n "$WEBHOOK_PID" ]]; then
      kill "$WEBHOOK_PID" 2>/dev/null || true
      wait "$WEBHOOK_PID" 2>/dev/null || true
    fi
    docker compose -f "${SCRIPT_DIR}/docker-compose.yml" --profile broker down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "${TMP_DIR}"
  else
    echo ""
    echo "[e2e] --keep specified: stack remains running:"
    echo "  Goatwarden Web UI: ${E2E_BROKER_URL}/login"
    echo "  Infisical OSS UI:  ${E2E_INFISICAL_URL}"
    if [[ -n "$WEBHOOK_PID" ]]; then
      printf '  Stop webhook:      kill %q\n' "$WEBHOOK_PID"
    fi
    printf '  Tear down later:   E2E_TMP_DIR=%q docker compose -p %q -f %q --profile broker down -v\n' \
      "$E2E_TMP_DIR" "$COMPOSE_PROJECT_NAME" "${SCRIPT_DIR}/docker-compose.yml"
    printf '  Run directory:     %s (contains test credentials; remove it after teardown)\n' "$E2E_TMP_DIR"
  fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "[e2e] Using isolated Compose project ${COMPOSE_PROJECT_NAME}"
mkdir "${TMP_DIR}/data"
chmod 777 "${TMP_DIR}/data"

echo "[e2e] Building local goatwarden CLI binary..."
(cd "${REPO_ROOT}" && CGO_ENABLED=0 go build -o "${E2E_GOATWARDEN_BIN}" ./cmd/goatwarden)

echo "[e2e] Starting PostgreSQL + Redis + Infisical OSS..."
docker compose -f "${SCRIPT_DIR}/docker-compose.yml" up -d postgres redis infisical

echo "[e2e] Waiting for Infisical OSS at ${E2E_INFISICAL_URL}/api/status..."
for _ in $(seq 1 60); do
  if curl -fsS "${E2E_INFISICAL_URL}/api/status" >/dev/null 2>&1; then
    break
  fi
  sleep 2
done
curl -fsS "${E2E_INFISICAL_URL}/api/status" >/dev/null

echo "[e2e] Bootstrapping Infisical OSS (org, project, secrets, read-only Universal Auth identity)..."
python3 "${SCRIPT_DIR}/bootstrap_infisical.py"

echo "[e2e] Starting local HMAC-verifying webhook receiver on port ${E2E_WEBHOOK_PORT}..."
python3 "${SCRIPT_DIR}/webhook_receiver.py" >"${TMP_DIR}/webhook.log" 2>&1 &
WEBHOOK_PID=$!
disown "$WEBHOOK_PID" 2>/dev/null || true

echo "[e2e] Building and starting Goatwarden Broker container from production Dockerfile..."
docker compose -f "${SCRIPT_DIR}/docker-compose.yml" --profile broker up -d --build goatwarden

echo "[e2e] Waiting for Goatwarden Broker at ${E2E_BROKER_URL}/healthz..."
for _ in $(seq 1 30); do
  if curl -fsS "${E2E_BROKER_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "${E2E_BROKER_URL}/healthz" >/dev/null

echo "[e2e] Running real Infisical + Goatwarden Broker + CLI + Web UI + Webhook E2E suite..."
python3 -u "${SCRIPT_DIR}/verify_stack.py"

if [[ -n "$HERDR_PANE" ]]; then
  echo "[e2e] Running real AI coding agent E2E via Herdr pane ${HERDR_PANE}..."
  python3 "${SCRIPT_DIR}/verify_herdr_agent.py" --pane "${HERDR_PANE}"
fi

echo "[e2e] All real E2E checks passed."
