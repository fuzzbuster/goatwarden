#!/usr/bin/env python3
"""Local HTTP receiver verifying Goatwarden Standard Webhooks and legacy HMAC-SHA256 deliveries."""

import base64
import hashlib
import hmac
import http.server
import json
import os
import sys

SECRET = os.environ.get("E2E_WEBHOOK_SECRET", "e2e-webhook-hmac-secret-0123456789")
OUT_FILE = os.environ.get("E2E_WEBHOOK_LOG", "webhooks.jsonl")
PORT = int(os.environ.get("E2E_WEBHOOK_PORT", "18082"))


def decode_whsec(secret: str) -> bytes:
    if secret.startswith("whsec_"):
        return base64.b64decode(secret[len("whsec_"):])
    return secret.encode("utf-8")


def verify_standard_webhook(headers, body: bytes, secret: str) -> bool:
    msg_id = headers.get("webhook-id", "")
    ts = headers.get("webhook-timestamp", "")
    sig_header = headers.get("webhook-signature", "")
    if not (msg_id and ts and sig_header):
        return False
    signed = f"{msg_id}.{ts}.".encode("utf-8") + body
    expected = base64.b64encode(hmac.new(decode_whsec(secret), signed, hashlib.sha256).digest()).decode("ascii")
    for part in sig_header.split():
        if part.startswith("v1,") and hmac.compare_digest(part[3:], expected):
            return True
    return False


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        sig = self.headers.get("X-Goatwarden-Signature-256", "")
        expected = "sha256=" + hmac.new(SECRET.encode(), body, hashlib.sha256).hexdigest()
        sig_valid = hmac.compare_digest(sig, expected)
        std_valid = verify_standard_webhook(self.headers, body, SECRET)
        record = {
            "path": self.path,
            "event": self.headers.get("X-Goatwarden-Event", ""),
            "webhook_id": self.headers.get("webhook-id", ""),
            "signature": sig,
            "signature_valid": sig_valid,
            "standard_webhook_valid": std_valid,
            "source_header": self.headers.get("X-Source", ""),
            "payload": json.loads(body.decode("utf-8")),
        }
        with open(OUT_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
            f.flush()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def log_message(self, fmt, *args):
        sys.stderr.write(f"[webhook] {fmt % args}\n")


if __name__ == "__main__":
    server = http.server.ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"[webhook] listening on 0.0.0.0:{PORT}", flush=True)
    server.serve_forever()
