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
