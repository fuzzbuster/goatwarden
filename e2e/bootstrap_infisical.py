#!/usr/bin/env python3
"""Headless Infisical OSS bootstrap and Goatwarden Broker config generator for real E2E tests."""

import json
import os
import sys
import urllib.error
import urllib.request

INFISICAL_URL = os.environ.get("E2E_INFISICAL_URL", "http://127.0.0.1:18080").rstrip("/")
BROKER_URL = os.environ.get("E2E_BROKER_URL", "http://127.0.0.1:18081").rstrip("/")
WEBHOOK_PORT = os.environ.get("E2E_WEBHOOK_PORT", "18082")
APPROVER_TOKEN = os.environ.get("E2E_APPROVER_TOKEN", "e2e-approver-token-0123456789abcdef")
WEBHOOK_SECRET = os.environ.get("E2E_WEBHOOK_SECRET", "e2e-webhook-hmac-secret-0123456789")
TMP_DIR = os.environ.get("E2E_TMP_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), ".tmp"))

SECRETS_TO_SEED = [
    ("dev", "/", "REDIS_URL", "redis://e2e-dev-redis:6379/0"),
    ("dev", "/", "DEV_API_KEY", "gw_e2e_dev_secret_alpha_987654321"),
    ("prod", "/", "STRIPE_API_KEY", "sk_live_e2e_super_secret_001+slash/eq=end"),
    ("prod", "/", "MAIN_DB_PASS", "pg_e2e_secret_pass_xyz789"),
    ("prod", "/billing", "BILLING_SIGNING_KEY", "whsec_e2e_billing_secret_445566"),
]


def api(method, path, body=None, token=None):
    url = INFISICAL_URL + path
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(body).encode("utf-8")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="replace")
        print(f"HTTP {e.code} {method} {path}: {raw}", file=sys.stderr)
        raise


def render_broker_yaml(workspace_id, client_id, client_secret):
    return f"""server:
  listen_addr: ":8080"
  external_url: "{BROKER_URL}"
  request_default_ttl: 5m
  request_max_ttl: 30m
  grant_ttl: 60s
  lease_default_ttl: 10m
  lease_max_ttl: 30m
  lease_default_max_uses: 10
  max_pending_per_agent: 5

database:
  path: "/data/goatwarden.db"

log:
  level: "debug"

web:
  session_secret: "e2e-session-secret-0123456789abcdef0123456789abcdef"
  cookie_secure: false
  session_ttl: 12h

approvers:
  - id: "alice"
    token: "{APPROVER_TOKEN}"

provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "{client_id}"
    client_secret: "{client_secret}"
  namespaces:
    dev:
      workspace_id: "{workspace_id}"
      environment: "dev"
      secret_path: "/"
    prod:
      workspace_id: "{workspace_id}"
      environment: "prod"
      secret_path: "/"
    prod/billing:
      workspace_id: "{workspace_id}"
      environment: "prod"
      secret_path: "/billing"

policy:
  rules:
    - name: "deny-prod-env-dump"
      secret_refs:
        - "prod/**"
      modes:
        - "cli"
      command_regex: "(^|[;&|\\\\s])(env|printenv|set|echo\\\\s+\\\\$)"
      effect: "deny"

    - name: "auto-approve-dev-strict"
      agent_tags:
        - "dev-strict"
      secret_refs:
        - "dev/*"
      modes:
        - "cli"
        - "api"
      max_risk: "low"
      effect: "auto_approve"

    - name: "auto-approve-dev"
      agent_tags:
        - "dev"
      secret_refs:
        - "dev/*"
      modes:
        - "cli"
        - "api"
      effect: "auto_approve"

    - name: "require-approval-prod-billing-cli"
      agent_tags:
        - "billing"
      secret_refs:
        - "prod/billing/*"
      modes:
        - "cli"
      command_regex: "^(python3|sh|./scripts/billing-)"
      allow_lease: false
      effect: "require_approval"

    - name: "require-approval-prod"
      agent_tags:
        - "prod"
      secret_refs:
        - "prod/*"
      modes:
        - "cli"
      allow_lease: true
      max_lease_ttl: 20m
      effect: "require_approval"

notifiers:
  timeout: 5s
  lease_presets: [10m, 20m]
  webhooks:
    - name: "e2e-webhook"
      url: "http://host.docker.internal:{WEBHOOK_PORT}/webhook"
      secret: "{WEBHOOK_SECRET}"
      events: ["all"]
      headers:
        X-Source: "goatwarden-e2e-broker"
      timeout: 5s
  webhook_callback:
    secret: "{WEBHOOK_SECRET}"
    allowed_users:
      ext_alice: "alice"
"""


def main():
    os.makedirs(TMP_DIR, exist_ok=True)

    _, boot = api("POST", "/api/v1/admin/bootstrap", {
        "email": "admin@goatwarden.e2e.local",
        "password": "E2eStrongPassword!2026",
        "organization": "Goatwarden E2E Org",
    })
    admin_token = boot["identity"]["credentials"]["token"]
    org_id = boot["organization"]["id"]
    print(f"[bootstrap] org_id={org_id}")

    _, proj_resp = api("POST", "/api/v2/workspace", {
        "projectName": "goatwarden-e2e",
        "type": "secret-manager",
    }, token=admin_token)
    project = proj_resp.get("project") or proj_resp.get("workspace") or proj_resp
    workspace_id = project["id"]
    print(f"[bootstrap] workspace_id={workspace_id}")

    api("POST", "/api/v1/folders", {
        "workspaceId": workspace_id,
        "environment": "prod",
        "name": "billing",
        "path": "/",
    }, token=admin_token)

    for env, path, key, val in SECRETS_TO_SEED:
        api("POST", f"/api/v3/secrets/raw/{key}", {
            "workspaceId": workspace_id,
            "environment": env,
            "secretPath": path,
            "secretValue": val,
            "type": "shared",
        }, token=admin_token)
    print(f"[bootstrap] seeded {len(SECRETS_TO_SEED)} secrets across dev:/, prod:/, prod:/billing")

    _, id_resp = api("POST", "/api/v1/identities", {
        "name": "goatwarden-broker",
        "organizationId": org_id,
        "role": "member",
    }, token=admin_token)
    identity_id = id_resp["identity"]["id"]

    _, ua_resp = api("POST", f"/api/v1/auth/universal-auth/identities/{identity_id}", {
        "clientSecretTrustedIps": [{"ipAddress": "0.0.0.0/0"}, {"ipAddress": "::/0"}],
        "accessTokenTrustedIps": [{"ipAddress": "0.0.0.0/0"}, {"ipAddress": "::/0"}],
        "accessTokenTTL": 2592000,
        "accessTokenMaxTTL": 2592000,
        "accessTokenNumUsesLimit": 0,
    }, token=admin_token)
    client_id = ua_resp["identityUniversalAuth"]["clientId"]

    _, cs_resp = api("POST", f"/api/v1/auth/universal-auth/identities/{identity_id}/client-secrets", {
        "description": "goatwarden-e2e-broker",
        "numUsesLimit": 0,
        "ttl": 0,
    }, token=admin_token)
    client_secret = cs_resp["clientSecret"]

    api("POST", f"/api/v2/workspace/{workspace_id}/identity-memberships/{identity_id}", {
        "role": "viewer",
    }, token=admin_token)
    print(f"[bootstrap] created read-only Universal Auth Machine Identity {identity_id}")

    # Sanity-check Universal Auth login + /api/v3/secrets/raw directly
    _, login_resp = api("POST", "/api/v1/auth/universal-auth/login", {
        "clientId": client_id,
        "clientSecret": client_secret,
    })
    ua_token = login_resp["accessToken"]
    _, fetched = api(
        "GET",
        f"/api/v3/secrets/raw?workspaceId={workspace_id}&environment=prod&secretPath=/",
        token=ua_token,
    )
    keys = sorted(s["secretKey"] for s in fetched["secrets"])
    if keys != ["MAIN_DB_PASS", "STRIPE_API_KEY"]:
        raise RuntimeError(f"unexpected prod keys from Infisical: {keys}")

    state = {
        "org_id": org_id,
        "workspace_id": workspace_id,
        "identity_id": identity_id,
        "client_id": client_id,
        "client_secret": client_secret,
        "secrets": {key: val for _, _, key, val in SECRETS_TO_SEED},
    }
    state_path = os.path.join(TMP_DIR, "infisical_state.json")
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)

    cfg_path = os.path.join(TMP_DIR, "goatwarden.yaml")
    with open(cfg_path, "w", encoding="utf-8") as f:
        f.write(render_broker_yaml(workspace_id, client_id, client_secret))

    print(f"[bootstrap] wrote {cfg_path} and {state_path}")


if __name__ == "__main__":
    main()
