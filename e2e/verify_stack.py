#!/usr/bin/env python3
"""End-to-end verification suite against a live Infisical OSS + Goatwarden Broker stack."""

import base64
import hashlib
import http.cookiejar
import json
import os
import re
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TMP_DIR = os.environ.get("E2E_TMP_DIR", os.path.join(SCRIPT_DIR, ".tmp"))
BIN = os.environ.get("E2E_GOATWARDEN_BIN", os.path.join(TMP_DIR, "goatwarden"))
BROKER_URL = os.environ.get("E2E_BROKER_URL", "http://127.0.0.1:18081").rstrip("/")
APPROVER_TOKEN = os.environ.get("E2E_APPROVER_TOKEN", "e2e-approver-token-0123456789abcdef")
WEBHOOK_LOG = os.environ.get("E2E_WEBHOOK_LOG", os.path.join(TMP_DIR, "webhooks.jsonl"))
DATA_DIR = os.path.join(TMP_DIR, "data")
STATE_FILE = os.path.join(TMP_DIR, "infisical_state.json")
COMPOSE_FILE = os.path.join(SCRIPT_DIR, "docker-compose.yml")

with open(STATE_FILE, "r", encoding="utf-8") as _f:
    SECRETS = json.load(_f)["secrets"]


def sha256_hex(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


def check(cond, msg):
    if not cond:
        raise AssertionError(f"FAIL: {msg}")
    print(f"  [PASS] {msg}")


def http_json(method, path, body=None, token=None, expected_status=None):
    url = BROKER_URL + path
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            status = resp.status
            parsed = json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        status = e.code
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
    if expected_status is not None and status != expected_status:
        raise AssertionError(f"{method} {path}: expected {expected_status}, got {status}: {parsed}")
    return status, parsed


def run_cli(args, env_extra=None):
    env = os.environ.copy()
    env["GOATWARDEN_URL"] = BROKER_URL
    if env_extra:
        env.update(env_extra)
    return subprocess.run([BIN] + args, capture_output=True, text=True, env=env, timeout=45)


def assert_no_secret_leak(text, secret_names=None):
    names = secret_names or list(SECRETS.keys())
    for name in names:
        val = SECRETS[name]
        variants = [
            ("raw", val),
            ("url_quote", urllib.parse.quote(val, safe="")),
            ("url_quote_plus", urllib.parse.quote_plus(val)),
            ("base64_std", base64.b64encode(val.encode()).decode()),
            ("base64_raw", base64.b64encode(val.encode()).decode().rstrip("=")),
        ]
        for kind, variant in variants:
            if variant in text:
                raise AssertionError(f"SECRET LEAK DETECTED ({name} / {kind}) in output")


def wait_for_webhook(start_count=0, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(WEBHOOK_LOG):
            with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            if len(lines) > start_count:
                return json.loads(lines[-1])
        time.sleep(0.25)
    raise AssertionError("Timed out waiting for webhook delivery")


def main():
    print("=== 1. Broker Health Check ===")
    _, health = http_json("GET", "/healthz", expected_status=200)
    check(health.get("status") == "ok", f"/healthz returned {health}")

    print("\n=== 2. Admin CLI: Create & List Agent ===")
    agent_name = f"e2e-agent-{int(time.time())}"
    res = run_cli(
        ["admin", "agents", "create", "--name", agent_name, "--tag", "dev", "--tag", "prod", "--tag", "billing", "--json"],
        {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN},
    )
    check(res.returncode == 0, f"admin agents create exit=0 (stderr={res.stderr.strip()})")
    agent_data = json.loads(res.stdout)
    agent_id = agent_data["id"]
    agent_key = agent_data["api_key"]
    check(bool(agent_id) and agent_key.startswith("gw_"), f"Agent created id={agent_id}")

    res_list = run_cli(["admin", "agents", "list", "--json"], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
    check(res_list.returncode == 0, "admin agents list exit=0")
    agents_list = json.loads(res_list.stdout)
    if isinstance(agents_list, dict) and "agents" in agents_list:
        agents_list = agents_list["agents"]
    check(any(a["id"] == agent_id for a in agents_list), "Created agent appears in admin list")
    check(agent_key not in res_list.stdout, "Plaintext agent API key is not exposed in list")

    print("\n=== 3. Agent CLI: Discover Real Infisical Secrets (goatwarden list) ===")
    res = run_cli(["list", "--json"], {"GOATWARDEN_TOKEN": agent_key})
    check(res.returncode == 0, f"goatwarden list exit=0 (stderr={res.stderr.strip()})")
    listed = json.loads(res.stdout)
    if isinstance(listed, dict) and "secrets" in listed:
        listed = listed["secrets"]
    refs = {item["secret_ref"]: item["policy"] for item in listed}
    expected_refs = {
        "dev/DEV_API_KEY": "auto_approve",
        "dev/REDIS_URL": "auto_approve",
        "prod/MAIN_DB_PASS": "require_approval",
        "prod/STRIPE_API_KEY": "require_approval",
        "prod/billing/BILLING_SIGNING_KEY": "require_approval",
    }
    check(refs == expected_refs, f"Discovered exact Infisical secret refs & policies: {refs}")
    assert_no_secret_leak(res.stdout)
    check(True, "Zero secret values in goatwarden list output")

    print("\n=== 4. Auto-Approved Dev Run + Rename + Real JIT Fetch + Output Scrubbing ===")
    child_code = (
        "import os, sys, hashlib, base64, urllib.parse\n"
        "k = os.environ['DEV_API_KEY']\n"
        "r = os.environ['CUSTOM_REDIS']\n"
        "print('HASH_DEV=' + hashlib.sha256(k.encode()).hexdigest())\n"
        "print('HASH_REDIS=' + hashlib.sha256(r.encode()).hexdigest())\n"
        "print('LEAK_RAW=' + k)\n"
        "print('LEAK_URL=' + urllib.parse.quote(k, safe=''))\n"
        "print('LEAK_B64=' + base64.b64encode(k.encode()).decode())\n"
        "sys.stderr.write('STDERR_LEAK=' + r + '\\n')\n"
    )
    res = run_cli(
        ["run", "-s", "dev/DEV_API_KEY", "-s", "CUSTOM_REDIS=dev/REDIS_URL", "-r", "E2E dev auto-approve", "--", "python3", "-c", child_code],
        {"GOATWARDEN_TOKEN": agent_key},
    )
    check(res.returncode == 0, f"Auto-approved dev run exit=0 (stderr={res.stderr.strip()})")
    check(f"HASH_DEV={sha256_hex(SECRETS['DEV_API_KEY'])}" in res.stdout, "Child received exact real DEV_API_KEY from Infisical")
    check(f"HASH_REDIS={sha256_hex(SECRETS['REDIS_URL'])}" in res.stdout, "Child received exact renamed CUSTOM_REDIS from Infisical")
    check("[REDACTED]" in res.stdout and "[REDACTED]" in res.stderr, "Scrubber replaced leaked secrets with [REDACTED] in stdout & stderr")
    assert_no_secret_leak(res.stdout + "\n" + res.stderr)
    check(True, "Zero raw/URL/Base64 secret leakage in dev stdout & stderr")

    print("\n=== 5. --env-file (gw:// template) Run ===")
    with tempfile.NamedTemporaryFile("w", suffix=".env.goatwarden", delete=False) as tf:
        tf.write("APP_ENV=e2e-real-test\nMY_DEV_KEY=gw://dev/DEV_API_KEY\n")
        env_file_path = tf.name
    try:
        res = run_cli(
            [
                "run", "--env-file", env_file_path, "--", "python3", "-c",
                "import os, hashlib; print(os.environ['APP_ENV'], hashlib.sha256(os.environ['MY_DEV_KEY'].encode()).hexdigest(), os.environ['MY_DEV_KEY'])",
            ],
            {"GOATWARDEN_TOKEN": agent_key},
        )
        check(res.returncode == 0, f"--env-file run exit=0 (stderr={res.stderr.strip()})")
        check("e2e-real-test" in res.stdout, "Static env var from --env-file injected")
        check(sha256_hex(SECRETS["DEV_API_KEY"]) in res.stdout, "gw:// secret from --env-file injected from Infisical")
        assert_no_secret_leak(res.stdout + res.stderr)
        check(True, "Zero leakage in --env-file output")
    finally:
        os.unlink(env_file_path)

    print("\n=== 6. Policy Deny (deny-prod-env-dump -> exit 77) ===")
    res = run_cli(
        ["run", "-s", "prod/STRIPE_API_KEY", "-r", "Attempt env dump", "--", "env"],
        {"GOATWARDEN_TOKEN": agent_key},
    )
    check(res.returncode == 77, f"Policy-denied command exited with 77 (got {res.returncode})")
    check(res.stderr.strip() == "goatwarden: access request denied by policy", f"Clean non-duplicated policy-deny stderr: {res.stderr.strip()!r}")
    assert_no_secret_leak(res.stdout + res.stderr)
    check(True, "Policy-denied command never leaked secrets")

    print("\n=== 7. Human-in-the-Loop Approval via REAL HTMX Web UI + REAL Webhook + Long-Poll ===")
    existing_webhooks = 0
    if os.path.exists(WEBHOOK_LOG):
        with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
            existing_webhooks = len([l for l in f if l.strip()])

    prod_child_code = (
        "import os, sys, hashlib, base64, urllib.parse\n"
        "s = os.environ['STRIPE_API_KEY']\n"
        "b = os.environ['BILLING_SIGNING_KEY']\n"
        "print('HASH_STRIPE=' + hashlib.sha256(s.encode()).hexdigest())\n"
        "print('HASH_BILLING=' + hashlib.sha256(b.encode()).hexdigest())\n"
        "print('LEAK_STRIPE_RAW=' + s)\n"
        "print('LEAK_STRIPE_URL=' + urllib.parse.quote(s, safe=''))\n"
        "print('LEAK_STRIPE_B64=' + base64.b64encode(s.encode()).decode())\n"
        "sys.stderr.write('LEAK_BILLING_RAW=' + b + '\\n')\n"
    )
    env = os.environ.copy()
    env["GOATWARDEN_URL"] = BROKER_URL
    env["GOATWARDEN_TOKEN"] = agent_key
    proc = subprocess.Popen(
        [
            BIN, "run",
            "-s", "prod/STRIPE_API_KEY",
            "-s", "prod/billing/BILLING_SIGNING_KEY",
            "-r", "E2E real billing verification",
            "--", "python3", "-c", prod_child_code,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )

    try:
        wh = wait_for_webhook(start_count=existing_webhooks, timeout=15)
        check(wh["event"] == "access_request.pending", f"Webhook event={wh['event']}")
        check(wh["signature_valid"] is True, "Webhook HMAC-SHA256 signature verified valid")
        check(wh["source_header"] == "goatwarden-e2e-broker", "Webhook custom header verified")
        req_id = wh["payload"]["request_id"]
        approval_url = wh["payload"]["approval_url"]
        check(approval_url == f"{BROKER_URL}/approvals/{req_id}", f"Webhook approval_url={approval_url}")
        assert_no_secret_leak(json.dumps(wh))

        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))

        login_page = opener.open(BROKER_URL + "/login", timeout=10).read().decode("utf-8")
        lm = re.search(r'name="csrf_token"\s+value="([^"]+)"', login_page)
        check(lm is not None, "Extracted login CSRF token from GET /login")

        login_data = urllib.parse.urlencode({"token": APPROVER_TOKEN, "csrf_token": lm.group(1)}).encode("utf-8")
        opener.open(urllib.request.Request(BROKER_URL + "/login", data=login_data, method="POST"), timeout=10).read()
        check(len(list(cj)) >= 1, "Web UI POST /login issued signed session cookie")

        detail_html = opener.open(approval_url, timeout=10).read().decode("utf-8")
        check(req_id in detail_html and "E2E real billing verification" in detail_html, "Web UI GET /approvals/{id} displays request details")
        check(proc.poll() is None, "Link-preview-safe GET /approvals/{id} did NOT auto-approve request")

        m = re.search(r'name="csrf_token"\s+value="([^"]+)"', detail_html)
        check(m is not None, "Extracted CSRF token from Web UI approval form")

        approve_data = urllib.parse.urlencode({"csrf_token": m.group(1)}).encode("utf-8")
        approve_resp = opener.open(
            urllib.request.Request(f"{BROKER_URL}/approvals/{req_id}/approve", data=approve_data, method="POST"),
            timeout=10,
        )
        check(approve_resp.status == 200, f"Web UI POST /approvals/{req_id}/approve succeeded (HTTP {approve_resp.status})")

        stdout, stderr = proc.communicate(timeout=20)
        check(proc.returncode == 0, "Long-polled goatwarden run unblocked and exited 0")
        check(f"HASH_STRIPE={sha256_hex(SECRETS['STRIPE_API_KEY'])}" in stdout, "Child received exact real STRIPE_API_KEY from Infisical")
        check(f"HASH_BILLING={sha256_hex(SECRETS['BILLING_SIGNING_KEY'])}" in stdout, "Child received exact real BILLING_SIGNING_KEY from Infisical /billing folder")
        check("[REDACTED]" in stdout and "[REDACTED]" in stderr, "Special-char & billing secrets redacted in stdout & stderr")
        assert_no_secret_leak(stdout + "\n" + stderr)
        check(True, "Zero raw/URL-encoded/Base64 secret leakage for prod secrets")

        replay_status, replay_body = http_json("POST", f"/v1/requests/{req_id}/redeem", token=agent_key)
        check(replay_status == 409, f"One-shot grant replay rejected (HTTP {replay_status}: {replay_body})")
    finally:
        if proc.poll() is None:
            proc.kill()

    print("\n=== 8. Human Denial via Approver API -> exit 77 ===")
    deny_proc = subprocess.Popen(
        [BIN, "run", "-s", "prod/MAIN_DB_PASS", "-r", "E2E deny test", "--", "python3", "-c", "print('SHOULD_NOT_RUN')"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=env,
    )
    try:
        deny_req_id = None
        deadline = time.time() + 10
        while time.time() < deadline:
            _, pending = http_json("GET", "/v1/approvals?status=pending", token=APPROVER_TOKEN, expected_status=200)
            items = pending.get("requests") or pending.get("approvals") or (pending if isinstance(pending, list) else [])
            for item in items:
                if item.get("reason") == "E2E deny test":
                    deny_req_id = item["id"]
                    break
            if deny_req_id:
                break
            time.sleep(0.25)
        check(deny_req_id is not None, f"Found pending request to deny: {deny_req_id}")
        http_json("POST", f"/v1/approvals/{deny_req_id}/deny", {"reason": "Denied in E2E"}, token=APPROVER_TOKEN, expected_status=200)
        d_out, _ = deny_proc.communicate(timeout=15)
        check(deny_proc.returncode == 77, f"Denied goatwarden run exited 77 (got {deny_proc.returncode})")
        check("SHOULD_NOT_RUN" not in d_out, "Denied command was never executed")
    finally:
        if deny_proc.poll() is None:
            deny_proc.kill()

    print("\n=== 9. Audit Trail Verification (/v1/audit & Web UI /audit) ===")
    _, audit_resp = http_json("GET", "/v1/audit?limit=100", token=APPROVER_TOKEN, expected_status=200)
    events = audit_resp.get("events") or (audit_resp if isinstance(audit_resp, list) else [])
    event_types = {e["event_type"] for e in events}
    required_events = {
        "agent.created",
        "request.auto_approved",
        "request.created",
        "request.approved",
        "request.denied",
        "grant.redeemed",
        "command.completed",
    }
    missing = required_events - event_types
    check(not missing, f"All lifecycle audit events recorded ({sorted(event_types)})")
    assert_no_secret_leak(json.dumps(audit_resp))
    check(True, "Zero secret values in /v1/audit response")

    audit_html = opener.open(BROKER_URL + "/audit", timeout=10).read().decode("utf-8")
    check("grant.redeemed" in audit_html and "request.approved" in audit_html, "Web UI /audit renders recorded events")
    assert_no_secret_leak(audit_html)

    print("\n=== 10. Zero Secrets at Rest in SQLite Files & Broker Logs ===")
    db_files = [os.path.join(DATA_DIR, fn) for fn in os.listdir(DATA_DIR) if fn.startswith("goatwarden.db")]
    check(len(db_files) >= 1, f"Found SQLite files on disk: {[os.path.basename(p) for p in db_files]}")
    for dbp in db_files:
        with open(dbp, "rb") as f:
            raw_bytes = f.read()
        for name, val in SECRETS.items():
            check(val.encode("utf-8") not in raw_bytes, f"No plaintext {name} in {os.path.basename(dbp)}")
            b64 = base64.b64encode(val.encode("utf-8"))
            check(b64 not in raw_bytes, f"No base64 {name} in {os.path.basename(dbp)}")

    logs_proc = subprocess.run(
        ["docker", "compose", "-f", COMPOSE_FILE, "--profile", "broker", "logs", "--no-color", "goatwarden"],
        capture_output=True, text=True, timeout=15,
    )
    check(logs_proc.returncode == 0, "Read logs from Broker service via docker compose")
    assert_no_secret_leak(logs_proc.stdout + "\n" + logs_proc.stderr)
    check(True, "Zero secret values in Broker container debug logs")

    print("\n=== 11. Agent Revocation ===")
    res_rev = run_cli(["admin", "agents", "revoke", agent_id], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
    check(res_rev.returncode == 0, f"admin agents revoke exit=0 (stderr={res_rev.stderr.strip()})")
    res_after = run_cli(["list"], {"GOATWARDEN_TOKEN": agent_key})
    check(res_after.returncode != 0, f"Revoked agent immediately rejected on goatwarden list (exit={res_after.returncode})")

    print("\nALL 11 REAL E2E SUITES PASSED!")


if __name__ == "__main__":
    main()
