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
