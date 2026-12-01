package config_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/config"
)

func TestLoadYAMLConfigWithDefaultsAndValidation(t *testing.T) {
	yamlContent := `
server:
  listen_addr: "127.0.0.1:9090"
  grant_ttl: 45s
database:
  path: "/tmp/test-goatwarden.db"
approvers:
  - id: "alice"
    token: "secret-approver-token"
provider:
  type: "memory"
  static:
    prod:
      STRIPE_KEY: "sk_test_123"
`
	cfgPath := filepath.Join(t.TempDir(), "broker.yaml")
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if cfg.Server.ListenAddr != "127.0.0.1:9090" {
		t.Fatalf("expected listen_addr 127.0.0.1:9090, got %q", cfg.Server.ListenAddr)
	}
	if cfg.Server.RequestDefaultTTL != 5*time.Minute {
		t.Fatalf("expected default request_default_ttl 5m, got %s", cfg.Server.RequestDefaultTTL)
	}
	if cfg.Server.RequestMaxTTL != 30*time.Minute {
		t.Fatalf("expected default request_max_ttl 30m, got %s", cfg.Server.RequestMaxTTL)
	}
	if cfg.Server.GrantTTL != 45*time.Second {
		t.Fatalf("expected grant_ttl 45s, got %s", cfg.Server.GrantTTL)
	}
	if len(cfg.Approvers) != 1 || cfg.Approvers[0].ID != "alice" {
		t.Fatalf("unexpected approvers: %+v", cfg.Approvers)
	}
}

func TestParseYAMLConfigRejectsInvalidTTLAndDuplicateApprover(t *testing.T) {
	_, err := config.Parse([]byte(`
server:
  request_default_ttl: 40m
  request_max_ttl: 30m
`))
	if err == nil {
		t.Fatalf("expected error when request_default_ttl > request_max_ttl")
	}

	_, err = config.Parse([]byte(`
approvers:
  - id: "alice"
    token: "t1"
  - id: "alice"
    token: "t2"
`))
	if err == nil {
		t.Fatalf("expected error for duplicate approver id")
	}
}

func TestParseYAMLConfigRejectsAmbiguousConfiguration(t *testing.T) {
	for name, raw := range map[string]string{
		"unknown field":  "web:\n  cookies_secure: false\n",
		"extra document": "web: {}\n---\napprovers: []\n",
		"shared approver token": `
approvers:
  - id: alice
    token: shared-token
  - id: bob
    token: shared-token
`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := config.Parse([]byte(raw)); err == nil {
				t.Fatal("expected configuration to be rejected")
			}
		})
	}
}

func TestParseYAMLConfigValidatesPolicyRules(t *testing.T) {
	validYAML := `
policy:
  rules:
    - name: "allow-dev"
      agent_tags: ["dev"]
      secret_refs: ["dev/*"]
      modes: ["cli", "api"]
      effect: "auto_approve"
    - name: "prod-psql"
      agents: ["ops-agent"]
      secret_refs: ["prod/**"]
      modes: ["cli"]
      command_regex: "^psql\\b"
      effect: "require_approval"
`
	cfg, err := config.Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("expected valid policy config to parse, got error: %v", err)
	}
	if _, err := cfg.Policy.BuildEngine(); err != nil {
		t.Fatalf("expected BuildEngine to succeed, got error: %v", err)
	}

	invalidCases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid effect",
			yaml: `
policy:
  rules:
    - name: "bad-effect"
      secret_refs: ["dev/*"]
      effect: "allow"
`,
		},
		{
			name: "empty secret_refs",
			yaml: `
policy:
  rules:
    - name: "missing-refs"
      effect: "auto_approve"
`,
		},
		{
			name: "invalid glob pattern",
			yaml: `
policy:
  rules:
    - name: "bad-glob"
      secret_refs: ["prod/[unclosed"]
      effect: "deny"
`,
		},
		{
			name: "invalid mode",
			yaml: `
policy:
  rules:
    - name: "bad-mode"
      secret_refs: ["dev/*"]
      modes: ["ssh"]
      effect: "auto_approve"
`,
		},
		{
			name: "invalid command_regex",
			yaml: `
policy:
  rules:
    - name: "bad-regex"
      secret_refs: ["prod/*"]
      modes: ["cli"]
      command_regex: "[invalid("
      effect: "require_approval"
`,
		},
		{
			name: "command_regex with api-only mode",
			yaml: `
policy:
  rules:
    - name: "regex-on-api-only"
      secret_refs: ["prod/*"]
      modes: ["api"]
      command_regex: "^psql"
      effect: "require_approval"
`,
		},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected config.Parse error for case %q, got nil", tc.name)
			}
		})
	}
}

func TestParseYAMLConfigInfisicalProviderAndNamespaces(t *testing.T) {
	cfg, err := config.Parse([]byte(`
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080/"
    client_id: "cid-abc"
    client_secret: "csec-xyz"
  namespaces:
    prod/billing:
      workspace_id: "ws-prod"
      environment: "prod"
      secret_path: "/billing"
    dev:
      workspace_id: "ws-dev"
      environment: "dev"
`))
	if err != nil {
		t.Fatalf("Parse infisical config failed: %v", err)
	}
	if cfg.Provider.Type != "infisical" {
		t.Fatalf("expected provider.type infisical, got %q", cfg.Provider.Type)
	}
	if cfg.Provider.Infisical.BaseURL != "http://infisical:8080/" {
		t.Fatalf("unexpected base_url: %q", cfg.Provider.Infisical.BaseURL)
	}
	if got := cfg.Provider.Namespaces["prod/billing"]; got.WorkspaceID != "ws-prod" || got.Environment != "prod" || got.SecretPath != "/billing" {
		t.Fatalf("unexpected prod/billing namespace config: %+v", got)
	}
	if got := cfg.Provider.Namespaces["dev"]; got.SecretPath != "/" {
		t.Fatalf("expected dev namespace secret_path to default to '/', got %q", got.SecretPath)
	}
	gotNamespaces := cfg.Provider.ConfiguredNamespaces()
	wantNamespaces := []string{"dev", "prod/billing"}
	if len(gotNamespaces) != len(wantNamespaces) || gotNamespaces[0] != wantNamespaces[0] || gotNamespaces[1] != wantNamespaces[1] {
		t.Fatalf("expected infisical configured namespaces %v, got %v", wantNamespaces, gotNamespaces)
	}
}

func TestParseYAMLConfigRejectsInvalidInfisicalAndProviderConfig(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "unsupported provider type",
			yaml: `
provider:
  type: "unknown-backend"
`,
		},
		{
			name: "infisical missing base_url",
			yaml: `
provider:
  type: "infisical"
  infisical:
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    prod:
      workspace_id: "ws-1"
      environment: "prod"
`,
		},
		{
			name: "infisical invalid base_url scheme",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "ftp://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    prod:
      workspace_id: "ws-1"
      environment: "prod"
`,
		},
		{
			name: "infisical missing client_secret",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
  namespaces:
    prod:
      workspace_id: "ws-1"
      environment: "prod"
`,
		},
		{
			name: "infisical missing namespaces",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
`,
		},
		{
			name: "infisical namespace missing workspace_id",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    prod:
      environment: "prod"
`,
		},
		{
			name: "infisical namespace missing environment",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    prod:
      workspace_id: "ws-1"
`,
		},
		{
			name: "infisical namespace secret_path without leading slash",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    prod:
      workspace_id: "ws-1"
      environment: "prod"
      secret_path: "billing"
`,
		},
		{
			name: "infisical malformed namespace name",
			yaml: `
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "cid"
    client_secret: "csec"
  namespaces:
    "/prod":
      workspace_id: "ws-1"
      environment: "prod"
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestConfiguredNamespacesCollectsAndSortsNamespaces(t *testing.T) {
	cfg, err := config.Parse([]byte(`
provider:
  type: "memory"
  namespaces:
    prod/billing:
      workspace_id: "ws-1"
      environment: "prod"
      secret_path: "/billing"
  static:
    dev:
      REDIS_URL: "redis://dev"
    prod/billing:
      STRIPE_API_KEY: "sk_test"
`))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	got := cfg.Provider.ConfiguredNamespaces()
	want := []string{"dev", "prod/billing"}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("expected configured namespaces %v, got %v", want, got)
	}
}

func TestParseYAMLConfigWebDefaultsAndOverrides(t *testing.T) {
	cfg, err := config.Parse([]byte(`
server:
  listen_addr: ":8080"
`))
	if err != nil {
		t.Fatalf("parse default config: %v", err)
	}
	if !cfg.Web.IsCookieSecure() {
		t.Fatalf("expected web.cookie_secure to default to true")
	}
	if cfg.Web.SessionTTL != 12*time.Hour {
		t.Fatalf("expected default web.session_ttl 12h, got %s", cfg.Web.SessionTTL)
	}

	override, err := config.Parse([]byte(`
web:
  session_secret: "my-super-secret-signing-key"
  cookie_secure: false
  session_ttl: 2h
`))
	if err != nil {
		t.Fatalf("parse web override config: %v", err)
	}
	if override.Web.SessionSecret != "my-super-secret-signing-key" {
		t.Fatalf("unexpected web.session_secret: %q", override.Web.SessionSecret)
	}
	if override.Web.IsCookieSecure() {
		t.Fatalf("expected web.cookie_secure=false to be respected")
	}
	if override.Web.SessionTTL != 2*time.Hour {
		t.Fatalf("expected web.session_ttl 2h, got %s", override.Web.SessionTTL)
	}

	if _, err := config.Parse([]byte(`
web:
  session_ttl: -5m
`)); err == nil {
		t.Fatalf("expected error for negative web.session_ttl")
	}
}

func TestParseYAMLConfigNotifiersAndExternalURL(t *testing.T) {
	cfg, err := config.Parse([]byte(`
server:
  external_url: "https://gw.example.com/"
notifiers:
  timeout: 4s
  webhooks:
    - name: "ops-hook"
      url: "https://hooks.example.com/gw"
      secret: "whsec_123"
      headers:
        X-Source: "goatwarden"
  telegram:
    bot_token: "123456:BOT_TOKEN"
    chat_id: "1001"
    chat_ids: ["1002", "1001"]
  feishu:
    webhook_url: "https://open.feishu.cn/open-apis/bot/v2/hook/abc"
    secret: "feishu-secret"
`))
	if err != nil {
		t.Fatalf("Parse notifiers config failed: %v", err)
	}
	if cfg.Server.ExternalURL != "https://gw.example.com" {
		t.Fatalf("server.external_url = %q, want https://gw.example.com", cfg.Server.ExternalURL)
	}
	if cfg.Notifiers.Timeout != 4*time.Second {
		t.Fatalf("notifiers.timeout = %s, want 4s", cfg.Notifiers.Timeout)
	}
	if len(cfg.Notifiers.Webhooks) != 1 || cfg.Notifiers.Webhooks[0].Name != "ops-hook" || cfg.Notifiers.Webhooks[0].Headers["X-Source"] != "goatwarden" {
		t.Fatalf("unexpected webhooks config: %+v", cfg.Notifiers.Webhooks)
	}
	if cfg.Notifiers.Telegram == nil {
		t.Fatalf("expected telegram config to be non-nil")
	}
	if cfg.Notifiers.Telegram.APIBaseURL != "https://api.telegram.org" {
		t.Fatalf("expected default telegram api_base_url, got %q", cfg.Notifiers.Telegram.APIBaseURL)
	}
	if len(cfg.Notifiers.Telegram.ChatIDs) != 2 || cfg.Notifiers.Telegram.ChatIDs[0] != "1001" || cfg.Notifiers.Telegram.ChatIDs[1] != "1002" {
		t.Fatalf("unexpected merged telegram chat_ids: %v", cfg.Notifiers.Telegram.ChatIDs)
	}
	if cfg.Notifiers.Feishu == nil || cfg.Notifiers.Feishu.WebhookURL != "https://open.feishu.cn/open-apis/bot/v2/hook/abc" || cfg.Notifiers.Feishu.Secret != "feishu-secret" {
		t.Fatalf("unexpected feishu config: %+v", cfg.Notifiers.Feishu)
	}
}

func TestParseYAMLConfigRejectsInvalidNotifiersAndExternalURL(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{
			name: "invalid server.external_url",
			yaml: `
server:
  external_url: "ftp://gw.example.com"
`,
		},
		{
			name: "negative notifiers.timeout",
			yaml: `
notifiers:
  timeout: -1s
`,
		},
		{
			name: "webhook missing url",
			yaml: `
notifiers:
  webhooks:
    - name: "missing-url"
`,
		},
		{
			name: "webhook invalid url",
			yaml: `
notifiers:
  webhooks:
    - url: "not-a-url"
`,
		},
		{
			name: "telegram missing bot_token",
			yaml: `
notifiers:
  telegram:
    chat_ids: ["1001"]
`,
		},
		{
			name: "telegram missing chat_ids",
			yaml: `
notifiers:
  telegram:
    bot_token: "123:ABC"
`,
		},
		{
			name: "telegram invalid api_base_url",
			yaml: `
notifiers:
  telegram:
    bot_token: "123:ABC"
    chat_ids: ["1001"]
    api_base_url: "ssh://bad"
`,
		},
		{
			name: "feishu missing webhook_url",
			yaml: `
notifiers:
  feishu:
    secret: "only-secret"
`,
		},
		{
			name: "feishu invalid webhook_url",
			yaml: `
notifiers:
  feishu:
    webhook_url: "ftp://open.feishu.cn/hook"
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := config.Parse([]byte(tc.yaml)); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}
