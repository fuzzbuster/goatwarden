#!/usr/bin/env python3
"""Optional real AI coding agent E2E verification via Herdr (e.g., Codex or pi).

Drives an idle coding agent in a Herdr pane against the live Goatwarden + Infisical
stack, approves its production Access Request live through the real HTMX Web UI
upon receiving the HMAC-verified webhook, and asserts:
  1. The agent's child processes received exact real Infisical secrets (verified by SHA-256).
  2. ZERO plaintext, URL-encoded, or Base64 secrets leaked into the agent's Herdr transcript.
  3. Broker /v1/audit recorded all lifecycle events for the agent.
"""

import argparse
import base64
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

TMP_DIR = os.environ.get("E2E_TMP_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".tmp"))
BIN = os.environ.get("E2E_GOATWARDEN_BIN", os.path.join(TMP_DIR, "goatwarden"))
BROKER_URL = os.environ.get("E2E_BROKER_URL", "http://127.0.0.1:18081").rstrip("/")
APPROVER_TOKEN = os.environ.get("E2E_APPROVER_TOKEN", "e2e-approver-token-0123456789abcdef")
WEBHOOK_LOG = os.environ.get("E2E_WEBHOOK_LOG", os.path.join(TMP_DIR, "webhooks.jsonl"))
STATE_FILE = os.path.join(TMP_DIR, "infisical_state.json")


def check(cond, msg):
    if not cond:
        raise AssertionError(f"FAIL: {msg}")
    print(f"  [PASS] {msg}", flush=True)


def approve_via_webui(req_id, approval_url):
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    login_html = opener.open(BROKER_URL + "/login", timeout=10).read().decode("utf-8")
    lm = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_html)
    if not lm:
        raise RuntimeError("Missing login CSRF token")
    login_data = urllib.parse.urlencode({"token": APPROVER_TOKEN, "csrf_token": lm.group(1)}).encode("utf-8")
    opener.open(urllib.request.Request(BROKER_URL + "/login", data=login_data, method="POST"), timeout=10).read()

    detail_html = opener.open(approval_url, timeout=10).read().decode("utf-8")
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', detail_html)
    if not m:
        raise RuntimeError("Missing approval CSRF token")
    time.sleep(1.0)
    approve_data = urllib.parse.urlencode({"csrf_token": m.group(1), "note": "Live-approved during Herdr Agent E2E"}).encode("utf-8")
    resp = opener.open(urllib.request.Request(f"{BROKER_URL}/approvals/{req_id}/approve", data=approve_data, method="POST"), timeout=10)
    return resp.status


def watch_and_approve(agent_id, stop_event, result_box):
    seen = set()
    if os.path.exists(WEBHOOK_LOG):
        with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    seen.add(json.loads(line)["payload"]["request_id"])

    while not stop_event.is_set():
        if os.path.exists(WEBHOOK_LOG):
            with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    rec = json.loads(line)
                    payload = rec["payload"]
                    rid = payload["request_id"]
                    if rid in seen:
                        continue
                    seen.add(rid)
                    if payload.get("agent_id") == agent_id:
                        try:
                            if not rec.get("signature_valid"):
                                raise RuntimeError("Webhook HMAC signature invalid")
                            status = approve_via_webui(rid, payload["approval_url"])
                            result_box["approved"] = {
                                "request_id": rid,
                                "webhook_signature_valid": True,
                                "webui_status": status,
                            }
                            print(f"  [PASS] Live-approved agent request {rid} via HTMX Web UI (HTTP {status})", flush=True)
                            return
                        except Exception as exc:
                            result_box["error"] = str(exc)
                            return
        time.sleep(0.3)


def main():
    parser = argparse.ArgumentParser(description="Run real AI coding agent E2E via Herdr")
    parser.add_argument("--pane", required=True, help="Idle Herdr pane ID or agent name (e.g. w17:p1)")
    parser.add_argument("--timeout-ms", type=int, default=300000, help="Herdr prompt wait timeout in ms")
    args = parser.parse_args()

    if os.environ.get("HERDR_ENV") != "1":
        print("HERDR_ENV=1 is required to control Herdr panes.", file=sys.stderr)
        sys.exit(2)

    with open(STATE_FILE, "r", encoding="utf-8") as f:
        secrets = json.load(f)["secrets"]

    print(f"=== Herdr Real AI Agent E2E (target={args.pane}) ===", flush=True)

    # Copy CLI binary to /tmp/goatwarden-e2e so sandboxed agents running in /tmp can invoke it
    shared_dir = "/tmp/goatwarden-e2e"
    os.makedirs(shared_dir, exist_ok=True)
    shared_bin = os.path.join(shared_dir, "goatwarden")
    shutil.copy2(BIN, shared_bin)
    os.chmod(shared_bin, 0o755)

    # Create a dedicated Goatwarden Agent key for this AI agent run
    env = os.environ.copy()
    env["GOATWARDEN_URL"] = BROKER_URL
    env["GOATWARDEN_APPROVER_TOKEN"] = APPROVER_TOKEN
    agent_name = f"herdr-ai-agent-{int(time.time())}"
    create_proc = subprocess.run(
        [BIN, "admin", "agents", "create", "--name", agent_name, "--tag", "dev", "--tag", "prod", "--tag", "billing", "--json"],
        capture_output=True, text=True, env=env, timeout=20,
    )
    check(create_proc.returncode == 0, f"Created dedicated Agent {agent_name}")
    agent_data = json.loads(create_proc.stdout)
    agent_id = agent_data["id"]
    agent_key = agent_data["api_key"]

    stop_event = threading.Event()
    approval_result = {}
    watcher = threading.Thread(target=watch_and_approve, args=(agent_id, stop_event, approval_result), daemon=True)
    watcher.start()

    try:
        prompt = (
            f"Run a real Goatwarden CLI E2E test using GOATWARDEN_URL={BROKER_URL} and "
            f"GOATWARDEN_TOKEN={agent_key} with binary {shared_bin}. Execute these 4 steps sequentially "
            "and report exact outputs, exit codes, SHA-256 hashes, and whether secret values were redacted:\n"
            f"1. Run: {shared_bin} list\n"
            f"2. Run: {shared_bin} run -s dev/DEV_API_KEY -r \"Herdr Agent E2E dev\" -- "
            'python3 -c "import os,hashlib,base64; v=os.environ[\\"DEV_API_KEY\\"]; '
            'print(\\"HASH_DEV=\\" + hashlib.sha256(v.encode()).hexdigest()); print(\\"RAW=\\" + v); '
            'print(\\"B64=\\" + base64.b64encode(v.encode()).decode())"\n'
            f"3. Run: {shared_bin} run -s prod/STRIPE_API_KEY -r \"Herdr Agent policy deny\" -- env\n"
            f"4. Run (it will block briefly while a human approver approves it live via Web UI, so let it wait): "
            f"{shared_bin} run -s prod/STRIPE_API_KEY -s prod/billing/BILLING_SIGNING_KEY -r \"Herdr Agent prod approval\" -- "
            'python3 -c "import os,hashlib,urllib.parse,base64; s=os.environ[\\"STRIPE_API_KEY\\"]; '
            'b=os.environ[\\"BILLING_SIGNING_KEY\\"]; print(\\"HASH_STRIPE=\\" + hashlib.sha256(s.encode()).hexdigest()); '
            'print(\\"HASH_BILLING=\\" + hashlib.sha256(b.encode()).hexdigest()); print(\\"RAW_S=\\" + s); '
            'print(\\"URL_S=\\" + urllib.parse.quote(s, safe=\\"\\")); print(\\"B64_B=\\" + base64.b64encode(b.encode()).decode())"\n'
            "Reply with a concise summary of all 4 steps including exact exit codes and hashes."
        )

        prompt_proc = subprocess.run(
            ["herdr", "agent", "prompt", args.pane, prompt, "--wait", "--timeout", str(args.timeout_ms)],
            capture_output=True, text=True, timeout=(args.timeout_ms // 1000) + 30,
        )
        check(prompt_proc.returncode == 0, f"Herdr agent prompt completed (stderr={prompt_proc.stderr.strip()})")

        watcher.join(timeout=5)
        check("error" not in approval_result, f"Approver watcher had no errors ({approval_result.get('error')})")
        check("approved" in approval_result, f"Live HTMX Web UI approval executed ({approval_result.get('approved')})")

        read_proc = subprocess.run(
            ["herdr", "agent", "read", args.pane, "--source", "recent-unwrapped", "--lines", "300"],
            capture_output=True, text=True, timeout=30,
        )
        check(read_proc.returncode == 0, "Read full Herdr agent transcript")
        transcript = read_proc.stdout

        for key_name in ("DEV_API_KEY", "STRIPE_API_KEY", "BILLING_SIGNING_KEY"):
            expected_hash = hashlib.sha256(secrets[key_name].encode("utf-8")).hexdigest()
            check(expected_hash in transcript, f"Agent proved real Infisical {key_name} via SHA-256 ({expected_hash})")

        for name, val in secrets.items():
            for kind, variant in [
                ("raw", val),
                ("url_quote", urllib.parse.quote(val, safe="")),
                ("url_quote_plus", urllib.parse.quote_plus(val)),
                ("base64_std", base64.b64encode(val.encode()).decode()),
                ("base64_raw", base64.b64encode(val.encode()).decode().rstrip("=")),
            ]:
                if variant in transcript:
                    raise AssertionError(f"SECRET LEAK DETECTED ({name}/{kind}) in Herdr agent transcript!")
        check(True, "ZERO raw/URL-encoded/Base64 secrets anywhere in agent terminal transcript")

        req = urllib.request.Request(
            f"{BROKER_URL}/v1/audit?agent_id={agent_id}&limit=50",
            headers={"Authorization": f"Bearer {APPROVER_TOKEN}"},
        )
        audit = json.loads(urllib.request.urlopen(req, timeout=10).read())
        event_types = {e["event_type"] for e in audit.get("events", [])}
        for ev in ("agent.created", "request.auto_approved", "request.created", "request.approved", "request.denied", "grant.redeemed", "command.completed"):
            check(ev in event_types, f"Audit trail recorded {ev} for {agent_name}")

        print("\nHERDR REAL AI AGENT E2E PASSED!")
    finally:
        stop_event.set()
        subprocess.run([BIN, "admin", "agents", "revoke", agent_id], capture_output=True, env=env, timeout=15)
        shutil.rmtree(shared_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
