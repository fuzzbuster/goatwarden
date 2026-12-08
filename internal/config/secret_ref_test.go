package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goatwarden/goatwarden/internal/config"
)

func TestSecretRefIndirectionEnvAndFile(t *testing.T) {
	t.Setenv("GW_TEST_SESSION_SECRET", "env-session-secret-0123456789")
	t.Setenv("GW_TEST_APPROVER_TOKEN", "env-approver-token-0123456789")
	t.Setenv("GW_TEST_TG_BOT_TOKEN", "123456:ENV_TELEGRAM_TOKEN")

	dir := t.TempDir()
	clientIDFile := filepath.Join(dir, "infisical_client_id")
	clientSecretFile := filepath.Join(dir, "infisical_client_secret")
	webhookSecretFile := filepath.Join(dir, "webhook_secret")
	if err := os.WriteFile(clientIDFile, []byte("file-client-id\n"), 0o600); err != nil {
		t.Fatalf("write client id file: %v", err)
	}
	if err := os.WriteFile(clientSecretFile, []byte("file-client-secret\r\n"), 0o600); err != nil {
		t.Fatalf("write client secret file: %v", err)
	}
	if err := os.WriteFile(webhookSecretFile, []byte("whsec_from_file\n"), 0o600); err != nil {
		t.Fatalf("write webhook secret file: %v", err)
	}

	raw := `
server:
  max_pending_per_agent: 15
  request_rate_limit_per_minute: 90
  request_rate_limit_burst: 30
  login_rate_limit_per_minute: 10
  login_rate_limit_burst: 5
web:
  session_secret: "env:GW_TEST_SESSION_SECRET"
approvers:
  - id: "alice"
    token: "env:GW_TEST_APPROVER_TOKEN"
provider:
  type: "infisical"
  infisical:
    base_url: "http://infisical:8080"
    client_id: "file:` + clientIDFile + `"
    client_secret: "file:` + clientSecretFile + `"
  namespaces:
    prod:
      workspace_id: "ws-1"
      environment: "prod"
notifiers:
  webhooks:
    - url: "https://hooks.example.test/gw"
      secret: "file:` + webhookSecretFile + `"
      headers:
        X-API-Key: "env:GW_TEST_APPROVER_TOKEN"
  telegram:
    bot_token: "env:GW_TEST_TG_BOT_TOKEN"
    chat_ids: ["12345"]
`
	cfg, err := config.Parse([]byte(raw))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}
	if cfg.Web.SessionSecret != "env-session-secret-0123456789" {
		t.Fatalf("unexpected resolved session_secret: %q", cfg.Web.SessionSecret)
	}
	if cfg.Approvers[0].Token != "env-approver-token-0123456789" {
		t.Fatalf("unexpected resolved approver token: %q", cfg.Approvers[0].Token)
	}
	if cfg.Provider.Infisical.ClientID != "file-client-id" || cfg.Provider.Infisical.ClientSecret != "file-client-secret" {
		t.Fatalf("unexpected resolved infisical creds: %+v", cfg.Provider.Infisical)
	}
	if cfg.Notifiers.Webhooks[0].Secret != "whsec_from_file" || cfg.Notifiers.Webhooks[0].Headers["X-API-Key"] != "env-approver-token-0123456789" {
		t.Fatalf("unexpected resolved webhook secrets: %+v", cfg.Notifiers.Webhooks[0])
	}
	if cfg.Notifiers.Telegram.BotToken != "123456:ENV_TELEGRAM_TOKEN" {
		t.Fatalf("unexpected resolved telegram token: %q", cfg.Notifiers.Telegram.BotToken)
	}
	if cfg.Server.MaxPendingPerAgent != 15 || cfg.Server.RequestRateLimitPerMinute != 90 || cfg.Server.LoginRateLimitBurst != 5 {
		t.Fatalf("unexpected rate limit config: %+v", cfg.Server)
	}
}

func TestSecretRefIndirectionErrorsOnMissingEnvOrFile(t *testing.T) {
	if _, err := config.Parse([]byte(`
approvers:
  - id: "alice"
    token: "env:GW_DEFINITELY_UNSET_VAR_999"
`)); err == nil || !strings.Contains(err.Error(), "GW_DEFINITELY_UNSET_VAR_999") {
		t.Fatalf("expected missing env var error, got %v", err)
	}

	if _, err := config.Parse([]byte(`
web:
  session_secret: "file:/nonexistent/path/to/secret"
`)); err == nil || !strings.Contains(err.Error(), "read secret file") {
		t.Fatalf("expected missing file error, got %v", err)
	}

	emptyFile := filepath.Join(t.TempDir(), "empty")
	if err := os.WriteFile(emptyFile, []byte("  \n"), 0o600); err != nil {
		t.Fatalf("write empty file: %v", err)
	}
	if _, err := config.Parse([]byte(`
web:
  session_secret: "file:` + emptyFile + `"
`)); err == nil || !strings.Contains(err.Error(), "empty") {
		t.Fatalf("expected empty secret file error, got %v", err)
	}
}

func TestSecretRefIndirectionBitwardenCredentials(t *testing.T) {
	t.Setenv("GW_TEST_BW_CLIENT_ID", "user.env-client-id")
	t.Setenv("GW_TEST_BW_CLIENT_SECRET", "env-bw-secret")

	mpFile := filepath.Join(t.TempDir(), "master_password")
	if err := os.WriteFile(mpFile, []byte("file-master-password\n"), 0o600); err != nil {
		t.Fatalf("write master password file: %v", err)
	}

	cfg, err := config.Parse([]byte(`
provider:
  type: "bitwarden"
  bitwarden:
    base_url: "http://vaultwarden:80"
    client_id: "env:GW_TEST_BW_CLIENT_ID"
    client_secret: "env:GW_TEST_BW_CLIENT_SECRET"
    master_password: "file:` + mpFile + `"
  namespaces:
    dev:
      folder: "dev"
`))
	if err != nil {
		t.Fatalf("config.Parse bitwarden secret refs failed: %v", err)
	}
	if cfg.Provider.Bitwarden.ClientID != "user.env-client-id" ||
		cfg.Provider.Bitwarden.ClientSecret != "env-bw-secret" ||
		cfg.Provider.Bitwarden.MasterPassword != "file-master-password" {
		t.Fatalf("unexpected resolved bitwarden creds: %+v", cfg.Provider.Bitwarden)
	}
}
