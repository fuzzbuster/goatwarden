#!/usr/bin/env python3
"""Exercise a real local-provider Broker without external services."""

import argparse
import base64
import datetime
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import sqlite3
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request


class LiveBroker:
    def __init__(self, binary, artifact_dir):
        self.binary = str(Path(binary).resolve())
        self.path = Path(artifact_dir)
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.token = secrets.token_hex(24)
        self.key = secrets.token_hex(32)
        self.secret_values = []
        self.process = None
        self.log = None
        self.passes = []
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.url = f"http://127.0.0.1:{self.port}"
        self.config = self.path / "broker.yaml"
        self.write_private("local.key", self.key)
        self.write_private("approver.token", self.token)
        self.config.write_text(f"""server:
  listen_addr: "127.0.0.1:{self.port}"
  external_url: "{self.url}"
database:
  path: "{self.path}/goatwarden.db"
web:
  session_secret: "{secrets.token_hex(32)}"
  cookie_secure: false
approvers:
  - id: "acceptance"
    token: "file:{self.path}/approver.token"
provider:
  type: "local"
  local:
    path: "{self.path}/local.db"
    key: "file:{self.path}/local.key"
  namespaces:
    dev: {{}}
    ops: {{}}
policy:
  rules:
    - name: "auto-dev"
      secret_refs: ["dev/*"]
      effect: "auto_approve"
    - name: "approve-ops"
      secret_refs: ["ops/*"]
      effect: "require_approval"
""")
        self.config.chmod(0o600)

    def write_private(self, name, content):
        path = self.path / name
        path.write_text(content)
        path.chmod(0o600)
        return path

    def start(self):
        self.log = open(self.path / "broker.log", "ab", buffering=0)
        self.process = subprocess.Popen(
            [self.binary, "server", "--config", str(self.config)],
            stdin=subprocess.DEVNULL, stdout=self.log, stderr=self.log,
            start_new_session=True,
        )
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise AssertionError("Broker exited before readiness; inspect private broker.log")
            try:
                self.request("GET", "/healthz", auth=None)
                self.write_private("broker.pid", str(self.process.pid))
                return
            except (urllib.error.URLError, TimeoutError, ConnectionError):
                time.sleep(0.1)
        raise AssertionError("Broker readiness timed out")

    def stop(self):
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(timeout=5)
        if self.log:
            self.log.close()

    def request(self, method, path, payload=None, expected=(200,), auth="admin", headers=None):
        req_headers = dict(headers or {})
        if auth is not None:
            req_headers["Authorization"] = "Bearer " + (self.token if auth == "admin" else auth)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode()
            req_headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.url + path, data=data, headers=req_headers, method=method)
        try:
            response = urllib.request.urlopen(req, timeout=10)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            body = response.read()
            if response.status not in expected:
                raise AssertionError(f"{method} {path.split('?')[0]} returned {response.status}, expected {expected}")
            parsed = json.loads(body) if body else {}
            return parsed, dict(response.headers)

    def check(self, condition, label):
        if not condition:
            raise AssertionError(label)
        self.passes.append(label)

    def item(self, ref):
        data, _ = self.request("GET", "/v1/admin/secrets/item?" + urllib.parse.urlencode({"ref": ref}))
        return data.get("entry", data.get("secret", data))

    def set_entry(self, ref, value, version=0, kind="secret", expected=(200, 201)):
        return self.request("PUT", "/v1/admin/secrets/item", {
            "secret_ref": ref, "kind": kind, "value": value, "expected_version": version,
        }, expected=expected)[0]

    def reveal(self, ref, purpose="view"):
        data, headers = self.request("POST", "/v1/admin/secrets/reveal", {
            "secret_ref": ref, "purpose": purpose,
        })
        self.check("no-store" in headers.get("Cache-Control", ""), "explicit reveal is non-cacheable")
        return data

    def assert_no_plaintext(self, data, label):
        encoded = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.check(all(value.encode() not in encoded for value in self.secret_values), label)

    def cli(self, *args, input_value=None):
        environment = dict(os.environ, GOATWARDEN_URL=self.url, GOATWARDEN_APPROVER_TOKEN=self.token)
        result = subprocess.run([self.binary, "admin", *args], input=input_value, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, timeout=15)
        with open(self.path / "cli.log", "a") as output:
            output.write(result.stdout + result.stderr)
        self.check(result.returncode == 0, f"CLI {' '.join(args[:2])} succeeds")
        self.assert_no_plaintext((result.stdout + result.stderr).encode(), f"CLI {' '.join(args[:2])} output omits secrets")
        return result.stdout

    def run(self):
        self.start()
        password = "local-live-password-" + secrets.token_hex(16)
        updated = "local-live-updated-" + secrets.token_hex(16)
        self.secret_values.extend([password, updated])
        ref = "dev/APP_PASSWORD"
        self.set_entry(ref, password)
        metadata = self.item(ref)
        version = metadata["version"]
        self.check(version > 0, "new entry has a persisted version")
        self.assert_no_plaintext(metadata, "metadata omits stored plaintext")
        listed, _ = self.request("GET", "/v1/admin/secrets?namespace=dev")
        self.assert_no_plaintext(listed, "list omits stored plaintext")
        self.check(self.reveal(ref)["value"] == password, "explicit reveal returns requested value")
        self.check(self.reveal(ref, "copy")["value"] == password, "copy-purpose request returns requested value")
        self.set_entry(ref, updated, version)
        new_version = self.item(ref)["version"]
        self.check(new_version > version, "changed entry advances version")
        self.set_entry(ref, updated, new_version)
        self.check(self.item(ref)["version"] == new_version, "same-value write preserves version")
        self.set_entry(ref, password, version, expected=(409,))
        self.check(self.reveal(ref)["value"] == updated, "stale CAS cannot overwrite newer value")
        self.set_entry("unconfigured/KEY", password, expected=(400, 404))
        self.request("GET", "/v1/admin/secrets", auth=None, expected=(401,))
        self.request("PUT", "/v1/admin/secrets/item", {
            "secret_ref": ref, "kind": "secret", "value": password, "expected_version": new_version,
        }, auth="invalid-test-token", expected=(401,))

        imported = "local-live-import-" + secrets.token_hex(16)
        self.secret_values.append(imported)
        entries = [{"secret_ref": "dev/IMPORTED", "kind": "secret", "value": imported}]
        preview, _ = self.request("POST", "/v1/admin/secrets/import", {"entries": entries, "dry_run": True})
        self.assert_no_plaintext(preview, "import preview omits plaintext")
        self.request("GET", "/v1/admin/secrets/item?ref=dev%2FIMPORTED", expected=(404,))
        self.request("POST", "/v1/admin/secrets/import", {"entries": entries, "dry_run": False})
        import_version = self.item("dev/IMPORTED")["version"]
        repeated, _ = self.request("POST", "/v1/admin/secrets/import", {"entries": entries, "dry_run": False})
        self.assert_no_plaintext(repeated, "import results omit plaintext")
        self.check(self.item("dev/IMPORTED")["version"] == import_version, "repeated import preserves version")
        self.check(self.reveal(ref)["value"] == updated, "incremental import preserves omitted entries")
        bad_batch = [
            {"secret_ref": "dev/MUST_NOT_EXIST", "kind": "secret", "value": imported},
            {"secret_ref": "dev/INVALID_TOTP", "kind": "totp", "value": "!invalid-seed!"},
        ]
        self.request("POST", "/v1/admin/secrets/import", {"entries": bad_batch}, expected=(400, 409))
        self.request("GET", "/v1/admin/secrets/item?ref=dev%2FMUST_NOT_EXIST", expected=(404,))

        seed = base64.b32encode(b"12345678901234567890").decode()
        uri = f"otpauth://totp/Acceptance?secret={seed}&period=60&digits=8"
        self.secret_values.extend([seed, uri])
        self.set_entry("dev/APP_TOTP", uri, kind="totp")
        code = self.reveal("dev/APP_TOTP")
        expiry = datetime.datetime.fromisoformat(code["valid_until"].replace("Z", "+00:00")).timestamp()
        counter = int((expiry - 1) // 60)
        digest = hmac.new(b"12345678901234567890", struct.pack(">Q", counter), hashlib.sha1).digest()
        offset = digest[-1] & 15
        expected_code = f"{(struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7fffffff) % 100000000:08d}"
        self.check(code["code"] == expected_code, "60-second TOTP matches independent RFC 6238 computation")
        self.assert_no_plaintext(code, "TOTP response omits seed")
        self.secret_values.append(expected_code)

        agent, _ = self.request("POST", "/v1/admin/agents", {"name": "local-acceptance", "tags": ["test"]}, expected=(201,))
        agent_token = agent["api_key"]
        self.request("GET", "/v1/admin/secrets", auth=agent_token, expected=(401, 403))
        discovery, _ = self.request("GET", "/v1/secrets", auth=agent_token)
        self.assert_no_plaintext(discovery, "Agent discovery omits secret values")
        self.check(ref in json.dumps(discovery), "authenticated Agent discovers local reference")
        request, _ = self.request("POST", "/v1/requests", {
            "secret_refs": [ref], "mode": "api", "action": "local acceptance",
        }, auth=agent_token, expected=(200, 201))
        request_id = request.get("request", request)["id"]
        self.stop()
        self.start()
        self.check(self.reveal(ref)["value"] == updated, "encrypted entry survives Broker restart")
        redeemed, _ = self.request("POST", f"/v1/requests/{request_id}/redeem", auth=agent_token)
        self.check(redeemed["secrets"][ref] == updated, "unused Grant survives restart and redeems local secret")
        self.request("POST", f"/v1/requests/{request_id}/redeem", auth=agent_token, expected=(409,))
        self.set_entry("ops/APP_PASSWORD", password)
        pending, _ = self.request("POST", "/v1/requests", {
            "secret_refs": ["ops/APP_PASSWORD"], "mode": "api", "action": "approval acceptance",
        }, auth=agent_token, expected=(200, 201))
        pending_id = pending.get("request", pending)["id"]
        self.request("POST", f"/v1/requests/{pending_id}/redeem", auth=agent_token, expected=(409,))
        self.request("POST", f"/v1/approvals/{pending_id}/approve", {})
        approved, _ = self.request("POST", f"/v1/requests/{pending_id}/redeem", auth=agent_token)
        self.check(approved["secrets"]["ops/APP_PASSWORD"] == password, "human-approved Grant redeems local secret")

        cli_value = "local-cli-password-" + secrets.token_hex(16)
        self.secret_values.append(cli_value)
        self.cli("secrets", "set", "dev/CLI_PASSWORD", "--expected-version", "0", input_value=cli_value)
        self.cli("secrets", "list", "--json")
        self.cli("secrets", "show", "dev/CLI_PASSWORD")
        self.check(self.reveal("dev/CLI_PASSWORD")["value"] == cli_value, "CLI stdin stores exact requested value")
        cli_json = self.write_private("cli-import.json", json.dumps({"entries": [{
            "secret_ref": "dev/CLI_JSON", "kind": "secret", "value": cli_value,
        }]}))
        self.cli("secrets", "import", "--file", str(cli_json), "--format", "json", "--dry-run")
        self.request("GET", "/v1/admin/secrets/item?ref=dev%2FCLI_JSON", expected=(404,))
        self.cli("secrets", "import", "--file", str(cli_json), "--format", "json")
        cli_env = self.write_private("cli-import.env", "CLI_ENV=" + cli_value + "\n")
        self.cli("secrets", "import", "--file", str(cli_env), "--format", "env", "--namespace", "dev")
        self.check(self.reveal("dev/CLI_ENV")["value"] == cli_value, "CLI dotenv import stores requested value")
        self.cli("secrets", "delete", "dev/CLI_PASSWORD", "--expected-version", str(self.item("dev/CLI_PASSWORD")["version"]))
        self.cli("audit", "list", "--json")
        query = urllib.parse.urlencode({"ref": "dev/IMPORTED", "expected_version": import_version})
        self.request("DELETE", "/v1/admin/secrets/item?" + query, expected=(200, 204))
        self.request("GET", "/v1/admin/secrets/item?ref=dev%2FIMPORTED", expected=(404,))
        audit, _ = self.request("GET", "/v1/audit?limit=200")
        self.assert_no_plaintext(audit, "audit omits values, seed, and import contents")
        events = audit.get("events", [])
        self.check(any(event["event_type"].startswith("secret.") for event in events), "existing audit API includes local operations")
        required_events = {
            "secret.initialized", "secret.unlocked", "secret.locked", "secret.listed", "secret.metadata",
            "secret.created", "secret.updated", "secret.unchanged", "secret.deleted", "secret.revealed",
            "secret.copy_requested", "secret.totp_generated", "secret.import_preview", "secret.imported",
            "secret.import_entry", "secret.access_rejected", "secret.operation_failed", "secret.redemption_failed",
        }
        observed_events = {event["event_type"] for event in events}
        missing_events = sorted(required_events - observed_events)
        self.check(not missing_events, "all exercised operation audits present" + (": " + ", ".join(missing_events) if missing_events else ""))
        self.check(any(event["event_type"] == "secret.listed" and event["actor_type"] == "agent" and event["actor_id"] == agent["id"] for event in events), "discovery audit preserves authenticated Agent identity")
        verified, _ = self.request("GET", "/v1/audit/verify")
        self.check(verified["valid"], "existing audit hash chain verifies after local operations and restart")
        self.scan_storage()
        self.stop()
        self.write_private("local.key", secrets.token_hex(32))
        wrong = subprocess.run([self.binary, "server", "--config", str(self.config)],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10)
        self.check(wrong.returncode != 0, "wrong key rejects startup without altering entries")
        self.assert_no_plaintext(wrong.stdout, "wrong-key startup error omits secrets")
        self.write_private("local.key", self.key)
        self.start()
        self.check(self.reveal(ref)["value"] == updated, "original key still unlocks unchanged data")
        with sqlite3.connect(self.path / "local.db") as database:
            ciphertext = database.execute("SELECT ciphertext FROM entries WHERE secret_ref = ?", (ref,)).fetchone()[0]
            database.execute("UPDATE entries SET ciphertext = ? WHERE secret_ref = ?", (bytes([ciphertext[0] ^ 1]) + ciphertext[1:], ref))
        failure, _ = self.request("POST", "/v1/admin/secrets/reveal", {"secret_ref": ref, "purpose": "view"}, expected=(502, 503))
        self.assert_no_plaintext(failure, "damaged-ciphertext response omits plaintext")
        retry_request, _ = self.request("POST", "/v1/requests", {
            "secret_refs": [ref], "mode": "api", "action": "ciphertext recovery acceptance",
        }, auth=agent_token, expected=(200, 201))
        retry_id = retry_request.get("request", retry_request)["id"]
        self.request("POST", f"/v1/requests/{retry_id}/redeem", auth=agent_token, expected=(502,))
        with sqlite3.connect(self.path / "local.db") as database:
            database.execute("UPDATE entries SET ciphertext = ? WHERE secret_ref = ?", (ciphertext, ref))
        recovered, _ = self.request("POST", f"/v1/requests/{retry_id}/redeem", auth=agent_token)
        self.check(recovered["secrets"][ref] == updated, "ciphertext failure leaves Grant available for successful retry")
        verification, _ = self.request("GET", "/v1/audit/verify")
        self.check(verification["valid"], "hash chain verifies after ciphertext failure and retry")
        final_audit, _ = self.request("GET", "/v1/audit?limit=200")
        self.assert_no_plaintext(final_audit, "final audit still omits values and TOTP code")
        self.scan_storage()
        receipt = {
            "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
            "binary_sha256": hashlib.sha256(Path(self.binary).read_bytes()).hexdigest(),
            "url": self.url, "checks": self.passes, "status": "passed",
        }
        (self.path / "acceptance.json").write_text(json.dumps(receipt, indent=2) + "\n")
        self.write_private("connection.json", json.dumps({"url": self.url, "approver_id": "acceptance", "token": self.token}))
        print(json.dumps({"status": "passed", "checks": len(self.passes), "artifacts": str(self.path), "url": self.url}))

    def scan_storage(self):
        files = [path for path in self.path.iterdir() if path.name.startswith(("goatwarden.db", "local.db")) or path.name in ("broker.log", "cli.log")]
        for path in files:
            self.assert_no_plaintext(path.read_bytes(), f"{path.name} contains no test secret plaintext")
        self.check((self.path / "local.db").stat().st_mode & 0o077 == 0, "secret database permissions restrict other users")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--artifact-dir")
    parser.add_argument("--keep", action="store_true")
    args = parser.parse_args()
    artifact_dir = args.artifact_dir or tempfile.mkdtemp(prefix="goatwarden-local-e2e-")
    broker = LiveBroker(args.binary, artifact_dir)
    try:
        broker.run()
    except Exception as error:
        (broker.path / "failure.json").write_text(json.dumps({
            "status": "failed", "error_type": type(error).__name__,
            "stage": str(error) if isinstance(error, AssertionError) else "unexpected exception",
            "passed_checks": broker.passes,
            "source_sha": subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip(),
        }, indent=2) + "\n")
        broker.stop()
        raise
    finally:
        if not args.keep:
            broker.stop()


if __name__ == "__main__":
    main()
