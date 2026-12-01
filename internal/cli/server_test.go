package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
)

func TestBuildSecretProviderSelectsInfisicalFromYAMLConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/universal-auth/login":
			var req struct {
				ClientID     string `json:"clientId"`
				ClientSecret string `json:"clientSecret"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.ClientID != "cid-wire" || req.ClientSecret != "csec-wire" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"accessToken":"wired-token","expiresIn":3600,"tokenType":"Bearer"}`))
		case "/api/v3/secrets/raw":
			if r.Header.Get("Authorization") != "Bearer wired-token" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			q := r.URL.Query()
			if q.Get("workspaceId") != "ws-wired" || q.Get("environment") != "prod" || q.Get("secretPath") != "/billing" {
				http.Error(w, "wrong location", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"secrets":[{"secretKey":"STRIPE_KEY","secretValue":"sk_wired_123","secretPath":"/billing"},{"secretKey":"OTHER","secretValue":"nope","secretPath":"/billing"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rawYAML := fmt.Sprintf(`
provider:
  type: "infisical"
  infisical:
    base_url: %q
    client_id: "cid-wire"
    client_secret: "csec-wire"
  namespaces:
    prod/billing:
      workspace_id: "ws-wired"
      environment: "prod"
      secret_path: "/billing"
`, srv.URL)

	cfg, err := config.Parse([]byte(rawYAML))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	sp, err := cli.BuildSecretProvider(cfg.Provider, clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatalf("BuildSecretProvider failed: %v", err)
	}

	keys, err := sp.ListSecrets(context.Background(), "prod/billing")
	if err != nil {
		t.Fatalf("ListSecrets failed: %v", err)
	}
	if !slices.Equal(keys, []string{"OTHER", "STRIPE_KEY"}) {
		t.Fatalf("ListSecrets = %v, want [OTHER STRIPE_KEY]", keys)
	}

	vals, err := sp.FetchSecrets(context.Background(), "prod/billing", []string{"STRIPE_KEY"})
	if err != nil {
		t.Fatalf("FetchSecrets failed: %v", err)
	}
	if len(vals) != 1 || vals["STRIPE_KEY"] != "sk_wired_123" {
		t.Fatalf("unexpected fetched values: %v", vals)
	}
}

func TestBuildSecretProviderMemoryAndUnsupportedTypes(t *testing.T) {
	cfg, err := config.Parse([]byte(`
provider:
  type: "memory"
  static:
    dev:
      REDIS_URL: "redis://localhost:6379"
`))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}
	sp, err := cli.BuildSecretProvider(cfg.Provider, clock.RealClock{})
	if err != nil {
		t.Fatalf("BuildSecretProvider(memory) failed: %v", err)
	}
	vals, err := sp.FetchSecrets(context.Background(), "dev", []string{"REDIS_URL"})
	if err != nil || vals["REDIS_URL"] != "redis://localhost:6379" {
		t.Fatalf("unexpected memory provider result: vals=%v err=%v", vals, err)
	}

	if _, err := cli.BuildSecretProvider(config.ProviderConfig{Type: "bitwarden"}, clock.RealClock{}); err == nil {
		t.Fatalf("expected error for unsupported provider type")
	}
}
