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
