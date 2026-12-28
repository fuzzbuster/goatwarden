#!/usr/bin/env python3
"""End-to-end verification suite against a live Infisical OSS + Goatwarden Broker stack."""

import base64
import hashlib
import hmac
import http.cookiejar
import json
import os
import re
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
TMP_DIR = os.environ.get("E2E_TMP_DIR", os.path.join(SCRIPT_DIR, ".tmp"))
BIN = os.environ.get("E2E_GOATWARDEN_BIN", os.path.join(TMP_DIR, "goatwarden"))
INFISICAL_URL = os.environ.get("E2E_INFISICAL_URL", "http://127.0.0.1:18080").rstrip("/")
BROKER_URL = os.environ.get("E2E_BROKER_URL", "http://127.0.0.1:18081").rstrip("/")
APPROVER_TOKEN = os.environ.get("E2E_APPROVER_TOKEN", "e2e-approver-token-0123456789abcdef")
WEBHOOK_SECRET = os.environ.get("E2E_WEBHOOK_SECRET", "e2e-webhook-hmac-secret-0123456789")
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


def request_audit_events(request_id, event_type):
    query = urllib.parse.urlencode({"request_id": request_id, "event_type": event_type})
    _, audit = http_json("GET", f"/v1/audit?{query}", token=APPROVER_TOKEN, expected_status=200)
    assert_no_secret_leak(json.dumps(audit))
    return audit["events"]


def compose_command(*args):
    project = os.environ["COMPOSE_PROJECT_NAME"]
    return ["docker", "compose", "-p", project, "-f", COMPOSE_FILE, "--profile", "broker", *args]


def wait_for_http_ready(url):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except OSError:
            pass
        time.sleep(0.25)
    raise AssertionError(f"{url} did not become ready after restart")


def verify_infisical_recovery(agent_key):
    secret_ref = "dev/DEV_API_KEY"
    try:
        subprocess.run(compose_command("stop", "infisical"), check=True, timeout=20)
        _, access_request = http_json(
            "POST", "/v1/requests",
            {"secret_refs": [secret_ref], "mode": "api", "action": "Verify Infisical recovery"},
            token=agent_key, expected_status=201,
        )
        request_id = access_request["id"]
        grant = access_request["grant"]
        check(access_request["status"] == "approved" and grant["mode"] == "one_shot",
              "Broker issued a one-shot Grant while Infisical was stopped")

        redeem_path = f"/v1/requests/{request_id}/redeem"
        status, failure = http_json("POST", redeem_path, token=agent_key)
        assert_no_secret_leak(json.dumps(failure))
        check(status == 502 and failure.get("error") == "provider_error" and "secrets" not in failure,
              f"Redemption during the outage returned provider_error with no secrets (HTTP {status})")
        check(request_audit_events(request_id, "grant.redeemed") == [],
              "Failed redemption did not record a grant.redeemed Audit Event")
    finally:
        subprocess.run(compose_command("start", "infisical"), check=True, timeout=20)
    wait_for_http_ready(f"{INFISICAL_URL}/api/status")

    status, redeemed = http_json("POST", redeem_path, token=agent_key)
    check(status == 200 and redeemed == {"secrets": {secret_ref: SECRETS["DEV_API_KEY"]}},
          f"Retry of the same Access Request returned exactly the approved Infisical secret (HTTP {status})")
    status, replay = http_json("POST", redeem_path, token=agent_key)
    assert_no_secret_leak(json.dumps(replay))
    check(status == 409 and replay.get("error") == "grant_not_redeemable",
          f"Replay after successful redemption was rejected (HTTP {status})")
    events = request_audit_events(request_id, "grant.redeemed")
    check(len(events) == 1 and events[0]["request_id"] == request_id and events[0]["grant_id"] == grant["id"],
          "Audit Trail contains exactly one redemption for the original Grant")


def verify_broker_restart(agent_key):
    secret_ref = "dev/DEV_API_KEY"
    expected_redemption = {"secrets": {secret_ref: SECRETS["DEV_API_KEY"]}}
    requests = {}
    for state, remaining_uses in (("consumed", 0), ("approved", 1)):
        _, created = http_json(
            "POST", "/v1/requests",
            {"secret_refs": [secret_ref], "mode": "api", "action": f"Verify restart with {state} Grant"},
            token=agent_key, expected_status=201,
        )
        request_path = f"/v1/requests/{created['id']}"
        if state == "consumed":
            status, redeemed = http_json("POST", f"{request_path}/redeem", token=agent_key)
            check(status == 200 and redeemed == expected_redemption, "Redeemed the first Grant before restarting the Broker")
        _, request = http_json("GET", request_path, token=agent_key, expected_status=200)
        grant = request["grant"]
        check(request["status"] == state and grant["mode"] == "one_shot" and grant["remaining_uses"] == remaining_uses,
              f"Recorded the {state} one-shot Grant before restart ({remaining_uses} remaining uses)")
        requests[state] = (request_path, request)

    _, chain_before = http_json("GET", "/v1/audit/verify", token=APPROVER_TOKEN, expected_status=200)
    check(chain_before["valid"] is True and chain_before["checked_events"] == chain_before["total_events"]
          and chain_before["total_events"] >= 20 and len(chain_before["head_hash"]) == 64,
          "Verified the complete Audit Trail before restart")

    subprocess.run(compose_command("restart", "--no-deps", "goatwarden"), check=True, timeout=25)
    wait_for_http_ready(f"{BROKER_URL}/healthz")

    _, chain_restarted = http_json("GET", "/v1/audit/verify", token=APPROVER_TOKEN, expected_status=200)
    check(chain_restarted == chain_before, "Audit verification preserved the event count and chain head across restart")
    for state, (request_path, before) in requests.items():
        _, after = http_json("GET", request_path, token=agent_key, expected_status=200)
        check(after["status"] == state and after["grant"] == before["grant"],
              f"The {state} Grant kept its ID, lifecycle timestamps, and remaining uses across restart")

    consumed_path, _ = requests["consumed"]
    status, replay = http_json("POST", f"{consumed_path}/redeem", token=agent_key)
    assert_no_secret_leak(json.dumps(replay))
    check(status == 409 and replay.get("error") == "grant_not_redeemable",
          f"The Grant consumed before restart still rejected replay (HTTP {status})")

    approved_path, approved = requests["approved"]
    status, redeemed = http_json("POST", f"{approved_path}/redeem", token=agent_key)
    check(status == 200 and redeemed == expected_redemption, "The unspent Grant still redeemed the approved secret after restart")

    _, chain_extended = http_json("GET", "/v1/audit/verify", token=APPROVER_TOKEN, expected_status=200)
    events = request_audit_events(approved["id"], "grant.redeemed")
    check(chain_extended["valid"] is True and chain_extended["total_events"] == chain_before["total_events"] + 1
          and chain_extended["checked_events"] == chain_extended["total_events"] and len(events) == 1
          and events[0]["grant_id"] == approved["grant"]["id"] and events[0]["prev_hash"] == chain_before["head_hash"]
          and events[0]["event_hash"] == chain_extended["head_hash"],
          "The new redemption extended the audit chain from the exact pre-restart head")


def verify_browser_approval(agent_key):
    session = f"goatwarden-e2e-{uuid.uuid4().hex[:12]}"
    browser_env = dict(os.environ, AGENT_BROWSER_DEFAULT_TIMEOUT="10000")

    def browser(*args, input=None):
        result = subprocess.run(
            ["agent-browser", "--session", session, *args],
            env=browser_env, input=input, capture_output=True, text=True, timeout=25,
        )
        if result.returncode != 0:
            error = (result.stdout + result.stderr).replace(APPROVER_TOKEN, "[REDACTED]")
            raise AssertionError(f"agent-browser {args[0]} exited with {result.returncode}: {error.strip()}")

    observe_swaps = """
        window.goatwardenE2ESwaps = new Map();
        document.body.addEventListener('htmx:afterSwap', ({target}) => {
            window.goatwardenE2ESwaps.set(target.id, target);
        });
    """
    queue_swapped = "window.goatwardenE2ESwaps?.get('approval-queue') === document.getElementById('approval-queue')"
    note = "Approved by real-browser E2E"
    try:
        browser("tab", "new", "--label", "queue", f"{BROKER_URL}/login")
        browser("batch", "--bail", input=json.dumps([
            ["fill", "input[name=token]", APPROVER_TOKEN],
            ["find", "role", "button", "click", "--name", "Sign In"],
            ["wait", "#approval-queue"],
        ]))
        browser("eval", observe_swaps)
        check(True, "Chrome signed in and opened the Pending queue")

        _, request = http_json("POST", "/v1/requests", {
            "secret_refs": ["prod/MAIN_DB_PASS"],
            "mode": "cli",
            "command": ["python3", "-c", "print('browser approval')"],
            "reason": "Real browser queue and approval",
        }, token=agent_key, expected_status=201)
        check(request["status"] == "pending", "Created a new pending Access Request after opening the queue")
        detail_path = f"/approvals/{request['id']}"
        inspect_link = json.dumps(f'#approval-queue a.btn[href="{detail_path}"]')
        browser("wait", "--fn", f"{queue_swapped} && Boolean(document.querySelector({inspect_link}))")
        check(True, "An HTMX swap showed the new request in the open Pending queue")

        browser("tab", "new", "--label", "detail", f"{BROKER_URL}{detail_path}")
        browser("eval", observe_swaps)
        browser("fill", "#approve-note", note)
        browser("scrollintoview", "button.btn-approve")
        browser("find", "role", "button", "click", "--name", "Approve Access Request")
        browser("wait", "--fn", """
            window.goatwardenE2ESwaps?.get('approval-decision-panel')
                ?.querySelector('[role=status]')?.textContent.trim()
                === 'Access Request approved and one_shot Grant issued.'
        """)
        check(True, "Clicking Approve updated the decision panel in the same document")

        browser("tab", "queue")
        browser("wait", "--fn", f"{queue_swapped} && !document.querySelector({inspect_link})")
        check(True, "An HTMX swap removed the approved request from the already open Pending queue")

        _, approved = http_json("GET", f"/v1/requests/{request['id']}", token=agent_key, expected_status=200)
        check(approved["status"] == "approved" and approved["decision_note"] == note
              and approved["grant"]["mode"] == "one_shot",
              "The Broker recorded the browser's approval note and one-shot Grant")
    finally:
        browser("close")


def wait_for_webhook(start_count=0, timeout=15, event=None, request_id=None, reason=None):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(WEBHOOK_LOG):
            with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
                lines = [l.strip() for l in f if l.strip()]
            for line in lines[start_count:]:
                rec = json.loads(line)
                if event and rec.get("event") != event:
                    continue
                payload = rec.get("payload", {})
                if request_id and payload.get("request_id") != request_id:
                    continue
                if reason and payload.get("reason") != reason:
                    continue
                return rec
        time.sleep(0.2)
    raise AssertionError(f"Timed out waiting for webhook delivery (event={event}, request_id={request_id}, reason={reason})")


def webhook_log_count():
    if not os.path.exists(WEBHOOK_LOG):
        return 0
    with open(WEBHOOK_LOG, "r", encoding="utf-8") as f:
        return len([l for l in f if l.strip()])


def post_standard_webhook_callback(payload_dict, msg_id=None, bad_sig=False, challenge=None):
    headers = {"Content-Type": "application/json"}
    if challenge is not None:
        headers["webhook-challenge"] = challenge
        body = b""
    else:
        body = json.dumps(payload_dict).encode("utf-8")
        msg_id = msg_id or ("cb_" + str(uuid.uuid4()))
        ts = str(int(time.time()))
        key = base64.b64decode(WEBHOOK_SECRET[len("whsec_"):]) if WEBHOOK_SECRET.startswith("whsec_") else WEBHOOK_SECRET.encode("utf-8")
        signed = f"{msg_id}.{ts}.".encode("utf-8") + body
        sig = "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode("ascii")
        if bad_sig:
            sig = "v1," + base64.b64encode(b"invalid-signature-bytes-000000000").decode("ascii")
        headers["webhook-id"] = msg_id
        headers["webhook-timestamp"] = ts
        headers["webhook-signature"] = sig
    req = urllib.request.Request(BROKER_URL + "/v1/callbacks/webhook", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, dict(resp.headers), json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return e.code, dict(e.headers), parsed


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
    receipt = json.loads(res.stdout)
    check(receipt["approval_source"] == "policy" and receipt["grant_mode"] == "one_shot", "Receipt distinguishes policy approval and one-shot grant")
    check(f"HASH_DEV={sha256_hex(SECRETS['DEV_API_KEY'])}" in receipt["stdout"], "Child received exact real DEV_API_KEY from Infisical")
    check(f"HASH_REDIS={sha256_hex(SECRETS['REDIS_URL'])}" in receipt["stdout"], "Child received exact renamed CUSTOM_REDIS from Infisical")
    check("[REDACTED]" in receipt["stdout"] and "[REDACTED]" in receipt["stderr"], "Scrubber replaced leaked secrets with [REDACTED] in stdout & stderr")
    assert_no_secret_leak(receipt["stdout"] + receipt["stderr"])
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
    refusal = json.loads(res.stdout)
    check(refusal["request_id"] and refusal["status"] == "denied" and "exit_code" not in refusal, "Policy denial has a traceable ID and no child exit code")
    check(res.stderr.strip() == "goatwarden: access request denied by policy", f"Clean non-duplicated policy-deny stderr: {res.stderr.strip()!r}")
    assert_no_secret_leak(res.stdout + res.stderr)
    check(True, "Policy-denied command never leaked secrets")

    print("\n=== 7. Human Approval via Web UI Forms, Webhook Delivery, and CLI Wait ===")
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
            BIN, "run", "--stream",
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
        wh = wait_for_webhook(start_count=existing_webhooks, timeout=15, event="access_request.pending", reason="E2E real billing verification")
        check(wh["event"] == "access_request.pending", f"Webhook event={wh['event']}")
        check(wh["signature_valid"] is True, "Webhook HMAC-SHA256 signature verified valid")
        check(wh["standard_webhook_valid"] is True, "Webhook Standard Webhooks v1 signature verified valid")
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

    # Shared low-risk helper script for v2 suites
    helper_script = os.path.join(TMP_DIR, "e2e_helper.py")
    with open(helper_script, "w", encoding="utf-8") as hf:
        hf.write(
            "import base64, hashlib, os, sys, urllib.parse\n"
            "for var in sys.argv[1:]:\n"
            "    v = os.environ[var]\n"
            "    print(f'HASH_{var}=' + hashlib.sha256(v.encode()).hexdigest())\n"
            "    print(f'RAW_{var}=' + v)\n"
            "    print(f'URL_{var}=' + urllib.parse.quote(v, safe=''))\n"
            "    print(f'B64_{var}=' + base64.b64encode(v.encode()).decode())\n"
            "print(f'HAS_GW_TOKEN={\"GOATWARDEN_TOKEN\" in os.environ}')\n"
        )

    print("\n=== 10. Risk Scorer & max_risk Escalation (dev-strict agent) ===")
    strict_res = run_cli(
        ["admin", "agents", "create", "--name", f"e2e-strict-{int(time.time())}", "--tag", "dev-strict", "--json"],
        {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN},
    )
    check(strict_res.returncode == 0, "Created dev-strict agent for max_risk escalation test")
    strict_agent = json.loads(strict_res.stdout)
    strict_key = strict_agent["api_key"]
    try:
        r_low = run_cli(
            ["run", "-s", "dev/DEV_API_KEY", "-r", "Low-risk script", "--", "python3", helper_script, "DEV_API_KEY"],
            {"GOATWARDEN_TOKEN": strict_key},
        )
        check(r_low.returncode == 0 and f"HASH_DEV_API_KEY={sha256_hex(SECRETS['DEV_API_KEY'])}" in r_low.stdout, "Low-risk script auto-approved under max_risk=low")
        assert_no_secret_leak(r_low.stdout + "\n" + r_low.stderr)

        r_esc = run_cli(
            ["run", "-s", "dev/DEV_API_KEY", "--timeout", "2s", "-r", "Medium-risk escalation", "--", "python3", "-c", "print('inline')"],
            {"GOATWARDEN_TOKEN": strict_key},
        )
        check(r_esc.returncode == 124 and "risk=medium" in r_esc.stderr, f"Medium-risk python3 -c escalated to approval & timed out (exit={r_esc.returncode})")
    finally:
        run_cli(["admin", "agents", "revoke", strict_agent["id"]], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})

    print("\n=== 11. Reusable Lease Grants, Interpreter Scope, Risk Boundary & CLI/Web UI Revocation ===")
    lease_proc = subprocess.Popen(
        [BIN, "run", "-s", "prod/STRIPE_API_KEY", "-r", "E2E Lease batch 1", "--", "python3", helper_script, "STRIPE_API_KEY"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        lease_req_id = None
        deadline = time.time() + 10
        while time.time() < deadline:
            r_pend = run_cli(["approve", "list", "--json"], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
            for item in json.loads(r_pend.stdout).get("approvals", []):
                if item.get("reason") == "E2E Lease batch 1":
                    lease_req_id = item["id"]
                    break
            if lease_req_id:
                break
            time.sleep(0.2)
        check(lease_req_id is not None, f"Found pending lease candidate via CLI approve list: {lease_req_id}")

        r_show = run_cli(["approve", "show", lease_req_id], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
        check(r_show.returncode == 0 and "Risk:" in r_show.stdout and "LOW" in r_show.stdout, "CLI approve show displays risk assessment")

        r_allow = run_cli(
            ["approve", "allow", lease_req_id, "--lease", "10m", "--max-uses", "2", "--note", "E2E lease window", "--json"],
            {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN},
        )
        check(r_allow.returncode == 0, f"CLI approve allow --lease succeeded (stderr={r_allow.stderr.strip()})")
        approved_lease_view = json.loads(r_allow.stdout)
        lease_scope = approved_lease_view["grant"]["scope_command_pattern"]
        check(lease_scope.startswith("exact:python3 "), f"Interpreter Lease defaulted to tight exact: scope ({lease_scope})")

        l_out, l_err = lease_proc.communicate(timeout=15)
        check(lease_proc.returncode == 0 and f"HASH_STRIPE_API_KEY={sha256_hex(SECRETS['STRIPE_API_KEY'])}" in l_out, "Initial SSE Lease run succeeded with real STRIPE_API_KEY")
        assert_no_secret_leak(l_out + "\n" + l_err)
    finally:
        if lease_proc.poll() is None:
            lease_proc.kill()

    # Second identical run reuses active Lease without approval
    r_reuse = run_cli(
        ["run", "-s", "prod/STRIPE_API_KEY", "-r", "E2E Lease batch 2", "--timeout", "3s", "--", "python3", helper_script, "STRIPE_API_KEY"],
        {"GOATWARDEN_TOKEN": agent_key},
    )
    check(r_reuse.returncode == 0 and "approved via active lease" in r_reuse.stderr, "Second identical run auto-reused active Lease via CLI")
    reuse_receipt = json.loads(r_reuse.stdout)
    check(reuse_receipt["approval_source"] == "lease_reuse" and reuse_receipt["grant_mode"] == "lease", "Receipt identifies reuse independently of grant mode")
    assert_no_secret_leak(r_reuse.stdout + "\n" + r_reuse.stderr)

    # Third run exceeds max_uses=2 -> falls back to pending approval
    r_exhaust = run_cli(
        ["run", "-s", "prod/STRIPE_API_KEY", "-r", "E2E Lease exhausted", "--timeout", "2s", "--", "python3", helper_script, "STRIPE_API_KEY"],
        {"GOATWARDEN_TOKEN": agent_key},
    )
    check(r_exhaust.returncode == 124, "Third run after max_uses=2 exhaustion required fresh approval")

    # Medium-risk inline python3 -c must NOT reuse even an explicitly broad cmd:python3 low-risk Lease
    broad_proc = subprocess.Popen(
        [BIN, "run", "-s", "prod/STRIPE_API_KEY", "-r", "E2E Broad Lease", "--", "python3", helper_script, "STRIPE_API_KEY"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    broad_lease_id = None
    try:
        broad_req_id = None
        deadline = time.time() + 10
        while time.time() < deadline:
            r_pend = run_cli(["approve", "list", "--json"], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
            for item in json.loads(r_pend.stdout).get("approvals", []):
                if item.get("reason") == "E2E Broad Lease":
                    broad_req_id = item["id"]
                    break
            if broad_req_id:
                break
            time.sleep(0.2)
        check(broad_req_id is not None, "Created broad-scope low-risk lease candidate")
        r_broad_allow = run_cli(
            ["approve", "allow", broad_req_id, "--lease", "10m", "--max-uses", "5", "--scope", "cmd:python3", "--json"],
            {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN},
        )
        check(r_broad_allow.returncode == 0, "Approved explicit cmd:python3 low-risk lease")
        broad_lease_id = json.loads(r_broad_allow.stdout)["grant"]["id"]
        broad_proc.communicate(timeout=15)
        check(broad_proc.returncode == 0, "Broad lease initial run succeeded")

        r_med_block = run_cli(
            ["run", "-s", "prod/STRIPE_API_KEY", "-r", "Medium risk no escalation", "--timeout", "2s", "--", "python3", "-c", "print('NO_ESCALATE')"],
            {"GOATWARDEN_TOKEN": agent_key},
        )
        check(r_med_block.returncode == 124 and "NO_ESCALATE" not in r_med_block.stdout, "Medium-risk inline command blocked from reusing low-risk cmd:python3 Lease")

        leases_html = opener.open(BROKER_URL + "/leases", timeout=10).read().decode("utf-8")
        check(broad_lease_id in leases_html, "Web UI /leases displays active Lease")
        r_rev_lease = run_cli(["admin", "leases", "revoke", broad_lease_id], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
        check(r_rev_lease.returncode == 0, f"Revoked active Lease {broad_lease_id} via CLI admin leases revoke")
    finally:
        if broad_proc.poll() is None:
            broad_proc.kill()

    print("\n=== 12. Bidirectional Standard Webhooks Callback & Replay Protection ===")
    ch_status, ch_headers, _ = post_standard_webhook_callback(None, challenge="e2e_challenge_token")
    ch_resp = ch_headers.get("Webhook-Challenge-Response") or ch_headers.get("webhook-challenge-response")
    check(ch_status == 200 and bool(ch_resp), "Standard Webhooks endpoint challenge verification succeeded")

    wh_before = webhook_log_count()
    cb_proc = subprocess.Popen(
        [BIN, "run", "-s", "prod/STRIPE_API_KEY", "-r", "E2E Bidirectional Webhook", "--", "python3", helper_script, "STRIPE_API_KEY"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    )
    try:
        wh_pend = wait_for_webhook(start_count=wh_before, timeout=15, event="access_request.pending", reason="E2E Bidirectional Webhook")
        check(wh_pend["standard_webhook_valid"] is True, "Outbound pending webhook Standard Webhooks signature valid")
        cb_req_id = wh_pend["payload"]["request_id"]
        orig_wh_id = wh_pend["webhook_id"]

        st_bad, _, _ = post_standard_webhook_callback({"request_id": cb_req_id, "action": "approve", "approver_user_id": "ext_alice"}, bad_sig=True)
        check(st_bad == 401, f"Callback with invalid signature rejected (HTTP {st_bad})")

        st_unauth, _, body_unauth = post_standard_webhook_callback({"request_id": cb_req_id, "action": "approve", "approver_user_id": "unknown_user"})
        check(st_unauth == 403 and body_unauth.get("authorized") is False, f"Callback from unmapped user rejected with snake_case JSON (HTTP {st_unauth})")

        fixed_cb_id = "cb_e2e_" + str(uuid.uuid4())
        st_ok, _, body_ok = post_standard_webhook_callback(
            {"request_id": cb_req_id, "action": "approve", "approver_user_id": "ext_alice", "grant_mode": "one_shot", "note": "Approved via E2E callback"},
            msg_id=fixed_cb_id,
        )
        check(st_ok == 200 and body_ok.get("authorized") is True and body_ok.get("applied") is True, "Signed Standard Webhook callback approved request with snake_case JSON")

        st_rep, _, _ = post_standard_webhook_callback(
            {"request_id": cb_req_id, "action": "approve", "approver_user_id": "ext_alice", "grant_mode": "one_shot"},
            msg_id=fixed_cb_id,
        )
        check(st_rep == 409, f"Replayed callback webhook-id rejected (HTTP {st_rep})")

        cb_out, cb_err = cb_proc.communicate(timeout=15)
        check(cb_proc.returncode == 0 and f"HASH_STRIPE_API_KEY={sha256_hex(SECRETS['STRIPE_API_KEY'])}" in cb_out, "CLI unblocked via SSE after bidirectional callback")
        assert_no_secret_leak(cb_out + "\n" + cb_err)

        wh_term = wait_for_webhook(start_count=wh_before, timeout=15, event="access_request.approved", request_id=cb_req_id)
        check(wh_term["standard_webhook_valid"] is True and wh_term["payload"].get("original_webhook_id") == orig_wh_id, "Terminal access_request.approved webhook linked to original_webhook_id")
    finally:
        if cb_proc.poll() is None:
            cb_proc.kill()

    print("\n=== 13. Agent-Native Stdio MCP Server (goatwarden mcp) ===")
    mcp_work = os.path.join(TMP_DIR, "mcp_work")
    os.makedirs(mcp_work, exist_ok=True)
    with open(os.path.join(mcp_work, ".env.mcp"), "w", encoding="utf-8") as mf:
        mf.write("APP_TAG=e2e-mcp\nMCP_DEV_KEY=gw://dev/DEV_API_KEY\n")
    mcp_script = os.path.join(mcp_work, "run_check.sh")
    with open(mcp_script, "w", encoding="utf-8") as sf:
        sf.write("#!/bin/sh\npython3 " + helper_script + " MCP_DEV_KEY\nprintf 'APP_TAG=%s\\n' \"$APP_TAG\"\n")
    os.chmod(mcp_script, 0o755)

    mcp_proc = subprocess.Popen(
        [BIN, "mcp"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, env=env, bufsize=1,
    )
    def mcp_rpc(req_obj):
        mcp_proc.stdin.write(json.dumps(req_obj) + "\n")
        mcp_proc.stdin.flush()
        if "id" in req_obj:
            return json.loads(mcp_proc.stdout.readline())
        return None
    try:
        init_r = mcp_rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "e2e", "version": "1"}}})
        check(init_r["result"]["serverInfo"]["name"] == "goatwarden", "MCP initialize succeeded")
        mcp_rpc({"jsonrpc": "2.0", "method": "notifications/initialized"})

        ls_r = mcp_rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "goatwarden_list_secrets", "arguments": {}}})
        check(ls_r["result"]["structuredContent"]["count"] == 5, "MCP goatwarden_list_secrets returned 5 Infisical secrets")
        assert_no_secret_leak(json.dumps(ls_r))

        run_r = mcp_rpc({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "goatwarden_run_command", "arguments": {
            "env_files": [".env.mcp"],
            "command": ["./run_check.sh"],
            "working_dir": mcp_work,
            "reason": "E2E MCP working_dir run",
        }}})
        run_sc = run_r["result"]["structuredContent"]
        check(not run_r["result"].get("isError") and run_sc["exit_code"] == 0, f"MCP goatwarden_run_command with working_dir succeeded: {run_sc}")
        check(f"HASH_MCP_DEV_KEY={sha256_hex(SECRETS['DEV_API_KEY'])}" in run_sc["stdout"] and "APP_TAG=e2e-mcp" in run_sc["stdout"], "MCP child resolved relative env_file & script and received real Infisical secret")
        check("HAS_GW_TOKEN=False" in run_sc["stdout"], "MCP child did not inherit GOATWARDEN_TOKEN")
        assert_no_secret_leak(json.dumps(run_r))

        chk_r = mcp_rpc({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "goatwarden_check_request", "arguments": {"request_id": run_sc["request_id"]}}})
        check(chk_r["result"]["structuredContent"]["id"] == run_sc["request_id"], "MCP goatwarden_check_request returned request status")

        deny_r = mcp_rpc({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "goatwarden_run_command", "arguments": {
            "secrets": ["prod/STRIPE_API_KEY"],
            "command": ["env"],
        }}})
        check(deny_r["result"].get("isError") is True and deny_r["result"]["structuredContent"]["error_code"] == "policy_denied", "MCP policy_denied returned structured actionable guidance")

        leases_r = mcp_rpc({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "goatwarden_list_leases", "arguments": {}}})
        check(not leases_r["result"].get("isError") and "leases" in leases_r["result"]["structuredContent"], "MCP goatwarden_list_leases succeeded")

        child_code = (
            "import hashlib, os, sys\n"
            "key = os.environ['DEV_API_KEY']\n"
            "print(hashlib.sha256(key.encode()).hexdigest())\n"
            "print(key, file=sys.stderr)\n"
            "sys.exit(42)\n"
        )
        failed_r = mcp_rpc({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "goatwarden_run_command", "arguments": {
            "secrets": ["dev/DEV_API_KEY"],
            "command": ["python3", "-c", child_code],
        }}})
        assert_no_secret_leak(json.dumps(failed_r))
        failed_result = failed_r["result"]
        failed_sc = failed_result["structuredContent"]
        check(failed_result.get("isError") is True and failed_sc["status"] == "completed"
              and failed_sc["error_code"] == "command_failed" and failed_sc["exit_code"] == 42,
              "MCP returned command_failed with the child's exit code 42")
        check(failed_sc["stdout"] == sha256_hex(SECRETS["DEV_API_KEY"]) + "\n"
              and failed_sc["stderr"] == "[REDACTED]\n",
              "MCP preserved stdout and scrubbed the Infisical secret from stderr on failure")
        failed_request_id = failed_sc["request_id"]
        events = request_audit_events(failed_request_id, "command.completed")
        check(len(events) == 1 and events[0]["request_id"] == failed_request_id and events[0]["exit_code"] == 42,
              "Audit Trail contains exactly one command.completed event with exit code 42")
    finally:
        mcp_proc.stdin.close()
        mcp_proc.wait(timeout=5)

    print("\n=== 14. One-Shot Grant Redemption After Infisical Recovery ===")
    verify_infisical_recovery(agent_key)

    if os.environ.get("E2E_BROWSER") == "1":
        print("\n=== Real Browser Approval and HTMX Queue Updates ===")
        verify_browser_approval(agent_key)

    print("\n=== 15. Broker Restart, Grant Persistence, and Audit Hash Chain ===")
    verify_broker_restart(agent_key)

    print("\n=== 16. Zero Secrets at Rest in SQLite Files & Broker Logs ===")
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
        compose_command("logs", "--no-color", "goatwarden"),
        capture_output=True, text=True, timeout=15,
    )
    check(logs_proc.returncode == 0, "Read logs from Broker service via docker compose")
    assert_no_secret_leak(logs_proc.stdout + "\n" + logs_proc.stderr)
    check(True, "Zero secret values in Broker container debug logs")

    print("\n=== 17. Agent Revocation ===")
    res_rev = run_cli(["admin", "agents", "revoke", agent_id], {"GOATWARDEN_APPROVER_TOKEN": APPROVER_TOKEN})
    check(res_rev.returncode == 0, f"admin agents revoke exit=0 (stderr={res_rev.stderr.strip()})")
    res_after = run_cli(["list"], {"GOATWARDEN_TOKEN": agent_key})
    check(res_after.returncode != 0, f"Revoked agent immediately rejected on goatwarden list (exit={res_after.returncode})")

    print("\nALL 17 REAL E2E SUITES PASSED!")


if __name__ == "__main__":
    main()
