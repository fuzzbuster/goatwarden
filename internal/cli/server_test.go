package cli_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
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

func TestBuildBrokerRegistersEmbeddedWebUI(t *testing.T) {
	cfg, err := config.Parse([]byte(`
approvers:
  - id: "alice"
    token: "approver-server-wire-token"
web:
  session_secret: "server-wire-session-secret"
  cookie_secure: false
provider:
  type: "memory"
  static:
    dev:
      REDIS_URL: "redis://localhost:6379"
`))
	if err != nil {
		t.Fatalf("config.Parse: %v", err)
	}

	st, err := entstore.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "server-wire.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	apiSrv, err := cli.BuildServer(cfg, st, clock.RealClock{}, logger)
	if err != nil {
		t.Fatalf("BuildServer: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	noRedirect := &http.Client{
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, tc := range []struct {
		path   string
		status int
	}{
		{"/healthz", http.StatusOK},
		{"/static/htmx.min.js", http.StatusOK},
		{"/login", http.StatusOK},
		{"/approvals", http.StatusSeeOther},
	} {
		resp, err := noRedirect.Get(srv.URL + tc.path)
		if err != nil {
			t.Fatalf("GET %s: %v", tc.path, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.status {
			t.Fatalf("GET %s status=%d, want %d", tc.path, resp.StatusCode, tc.status)
		}
	}
}

func TestBuildPendingNotifierWiresAllAdaptersFromYAMLConfig(t *testing.T) {
	var webhookHits, telegramHits, feishuHits atomic.Int32
	var gotWebhookURL, gotTelegramText, gotFeishuBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/webhook":
			webhookHits.Add(1)
			var p struct {
				ApprovalURL string `json:"approval_url"`
			}
			_ = json.Unmarshal(body, &p)
			gotWebhookURL = p.ApprovalURL
			w.WriteHeader(http.StatusOK)
		case strings.HasPrefix(r.URL.Path, "/bot"):
			telegramHits.Add(1)
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(body, &p)
			gotTelegramText = p.Text
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"ok":true}`))
		case r.URL.Path == "/feishu":
			feishuHits.Add(1)
			gotFeishuBody = string(body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Empty notifiers config yields nil dispatcher.
	emptyCfg, err := config.Parse([]byte(``))
	if err != nil {
		t.Fatalf("parse empty config: %v", err)
	}
	nilNotifier, err := cli.BuildPendingNotifier(emptyCfg.Notifiers, emptyCfg.Server.ExternalURL, clock.RealClock{}, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("BuildPendingNotifier(empty): %v", err)
	}
	if nilNotifier != nil {
		t.Fatalf("expected nil PendingNotifier when no notifiers configured")
	}

	rawYAML := fmt.Sprintf(`
server:
  external_url: "https://gw.internal.example"
notifiers:
  timeout: 2s
  webhooks:
    - url: %q
      secret: "whsec_wired"
  telegram:
    bot_token: "111:WIRED_TOKEN"
    chat_ids: ["55555"]
    api_base_url: %q
  feishu:
    webhook_url: %q
    secret: "feishu_wired_secret"
`, srv.URL+"/webhook", srv.URL, srv.URL+"/feishu")

	cfg, err := config.Parse([]byte(rawYAML))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	pn, err := cli.BuildPendingNotifier(cfg.Notifiers, cfg.Server.ExternalURL, clk, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("BuildPendingNotifier failed: %v", err)
	}
	if pn == nil {
		t.Fatalf("expected non-nil PendingNotifier")
	}

	if err := pn.NotifyPending(context.Background(), broker.PendingRequestEvent{
		RequestID:  "req-wired-99",
		AgentID:    "ag-1",
		AgentName:  "release-agent",
		SecretRefs: []string{"prod/DEPLOY_KEY"},
		Mode:       "cli",
		Command:    []string{"./deploy.sh"},
		ExpiresAt:  clk.Now().Add(5 * time.Minute),
		CreatedAt:  clk.Now(),
	}); err != nil {
		t.Fatalf("NotifyPending failed: %v", err)
	}

	if webhookHits.Load() != 1 || telegramHits.Load() != 1 || feishuHits.Load() != 1 {
		t.Fatalf("expected 1 hit each (webhook=%d telegram=%d feishu=%d)", webhookHits.Load(), telegramHits.Load(), feishuHits.Load())
	}
	wantURL := "https://gw.internal.example/approvals/req-wired-99"
	if gotWebhookURL != wantURL {
		t.Fatalf("webhook approval_url = %q, want %q", gotWebhookURL, wantURL)
	}
	if !strings.Contains(gotTelegramText, wantURL) {
		t.Fatalf("telegram text missing approval url %q: %s", wantURL, gotTelegramText)
	}
	if !strings.Contains(gotFeishuBody, wantURL) || !strings.Contains(gotFeishuBody, `"timestamp":"1796119200"`) {
		t.Fatalf("feishu body missing approval url or deterministic timestamp: %s", gotFeishuBody)
	}
}
