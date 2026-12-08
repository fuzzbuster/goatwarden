#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

export E2E_VAULTWARDEN_PORT="${E2E_VAULTWARDEN_PORT:-18090}"
export E2E_BROKER_PORT="${E2E_BROKER_PORT:-18091}"
export E2E_VAULTWARDEN_URL="http://127.0.0.1:${E2E_VAULTWARDEN_PORT}"
export E2E_BROKER_URL="http://127.0.0.1:${E2E_BROKER_PORT}"
export E2E_APPROVER_TOKEN="${E2E_APPROVER_TOKEN:-e2e-vw-approver-token-0123456789abcdef}"

KEEP_STACK=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep)
      KEEP_STACK=1
      shift
      ;;
    -h|--help)
      cat <<'EOF'
Usage: ./e2e/run_vaultwarden.sh [--keep]

Spins up a real Vaultwarden + Goatwarden Broker stack via Docker Compose,
bootstraps PBKDF2 + Argon2id accounts, Personal API Key, Folders, Custom Fields,
and Organization Collections with per-cipher keys, and runs full real E2E tests.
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

mkdir -p "${SCRIPT_DIR}/.tmp"
TMP_DIR="$(mktemp -d "${SCRIPT_DIR}/.tmp/vw.XXXXXXXX")"
RUN_ID="${TMP_DIR##*.}"
export COMPOSE_PROJECT_NAME="goatwarden-vw-e2e-$(printf '%s' "$RUN_ID" | tr '[:upper:]' '[:lower:]')"
export E2E_TMP_DIR="${TMP_DIR}"
export E2E_GOATWARDEN_BIN="${TMP_DIR}/goatwarden"

cleanup() {
  local exit_code=$?
  if [[ "$exit_code" -ne 0 ]]; then
    echo ""
    echo "[e2e-vw] Failure detected (exit ${exit_code}); tailing container logs:"
    docker compose -f "${SCRIPT_DIR}/docker-compose.vaultwarden.yml" --profile broker logs --tail=30 vaultwarden goatwarden 2>/dev/null || true
  fi
  if [[ "$KEEP_STACK" -eq 0 ]]; then
    docker compose -f "${SCRIPT_DIR}/docker-compose.vaultwarden.yml" --profile broker down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "${TMP_DIR}"
  else
    echo ""
    echo "[e2e-vw] --keep specified: stack remains running:"
    echo "  Goatwarden Web UI: ${E2E_BROKER_URL}/login"
    echo "  Vaultwarden UI:    ${E2E_VAULTWARDEN_URL}"
    printf '  Tear down later:   E2E_TMP_DIR=%q docker compose -p %q -f %q --profile broker down -v\n' \
      "$E2E_TMP_DIR" "$COMPOSE_PROJECT_NAME" "${SCRIPT_DIR}/docker-compose.vaultwarden.yml"
  fi
  exit "$exit_code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "[e2e-vw] Using isolated Compose project ${COMPOSE_PROJECT_NAME}"
mkdir "${TMP_DIR}/data"
chmod 777 "${TMP_DIR}/data"

echo "[e2e-vw] Building local goatwarden CLI binary..."
(cd "${REPO_ROOT}" && CGO_ENABLED=0 go build -o "${E2E_GOATWARDEN_BIN}" ./cmd/goatwarden)

echo "[e2e-vw] Starting real Vaultwarden container..."
docker compose -f "${SCRIPT_DIR}/docker-compose.vaultwarden.yml" up -d vaultwarden

echo "[e2e-vw] Waiting for Vaultwarden at ${E2E_VAULTWARDEN_URL}/alive..."
for _ in $(seq 1 30); do
  if curl -fsS "${E2E_VAULTWARDEN_URL}/alive" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "${E2E_VAULTWARDEN_URL}/alive" >/dev/null
echo ""

echo "[e2e-vw] Bootstrapping Vaultwarden accounts, API key, folders, org collection, and ciphers..."
(cd "${REPO_ROOT}" && go run ./e2e/vaultwarden_e2e bootstrap)

# Load exported Bitwarden credentials for the Broker container environment.
# shellcheck disable=SC1091
source "${TMP_DIR}/vaultwarden_env.sh"

echo "[e2e-vw] Building and starting Goatwarden Broker container from production Dockerfile..."
docker compose -f "${SCRIPT_DIR}/docker-compose.vaultwarden.yml" --profile broker up -d --build goatwarden

echo "[e2e-vw] Waiting for Goatwarden Broker at ${E2E_BROKER_URL}/healthz..."
for _ in $(seq 1 30); do
  if curl -fsS "${E2E_BROKER_URL}/healthz" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
curl -fsS "${E2E_BROKER_URL}/healthz" >/dev/null
echo ""

echo "[e2e-vw] Running real Vaultwarden + Goatwarden Broker + CLI E2E verification..."
(cd "${REPO_ROOT}" && go run ./e2e/vaultwarden_e2e verify)

echo "[e2e-vw] All real Vaultwarden E2E checks passed."
