package cli_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/cli"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider/bitwarden"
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

	if _, err := cli.BuildSecretProvider(config.ProviderConfig{Type: "unknown-provider"}, clock.RealClock{}); err == nil {
		t.Fatalf("expected error for unsupported provider type")
	}
	if _, err := cli.BuildSecretProvider(config.ProviderConfig{Type: "bitwarden"}, clock.RealClock{}); err == nil {
		t.Fatalf("expected error for unconfigured bitwarden provider")
	}
}

func TestBuildSecretProviderSelectsBitwardenFromYAMLConfig(t *testing.T) {
	const (
		email          = "bw-wire@example.com"
		masterPassword = "wire-master-password"
		clientID       = "user.wired-client-id"
		clientSecret   = "wired-client-secret"
	)
	kdf := bitwarden.KDFConfig{
		Type:       bitwarden.KDFPBKDF2SHA256,
		Iterations: 5000,
	}
	masterKey, err := bitwarden.DeriveMasterKey(masterPassword, email, kdf)
	if err != nil {
		t.Fatalf("DeriveMasterKey: %v", err)
	}
	stretched, err := bitwarden.StretchMasterKey(masterKey)
	if err != nil {
		t.Fatalf("StretchMasterKey: %v", err)
	}
	rawUserKey := make([]byte, 64)
	for i := range rawUserKey {
		rawUserKey[i] = byte(i + 1)
	}
	userSymKey, err := bitwarden.ParseSymmetricKey(rawUserKey)
	if err != nil {
		t.Fatalf("ParseSymmetricKey: %v", err)
	}
	protectedKey, err := bitwarden.EncryptBytes(rawUserKey, stretched, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt protected key: %v", err)
	}
	encFolder, err := bitwarden.EncryptBytes([]byte("prod"), userSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt folder: %v", err)
	}
	encItemName, err := bitwarden.EncryptBytes([]byte("STRIPE_KEY"), userSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt item name: %v", err)
	}
	encSecretVal, err := bitwarden.EncryptBytes([]byte("sk_bw_wired_789"), userSymKey, bitwarden.EncTypeAesCbc256HmacSha256B64)
	if err != nil {
		t.Fatalf("encrypt secret val: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/connect/token":
			if err := r.ParseForm(); err != nil || r.FormValue("client_id") != clientID || r.FormValue("client_secret") != clientSecret {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token":  "bw-wired-tok",
				"expires_in":    3600,
				"token_type":    "Bearer",
				"Key":           protectedKey,
				"Kdf":           kdf.Type,
				"KdfIterations": kdf.Iterations,
			})
		case "/api/sync":
			if r.Header.Get("Authorization") != "Bearer bw-wired-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			folderID := "fld-prod"
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(bitwarden.SyncResponse{
				Profile: bitwarden.SyncProfile{
					ID:    "u-1",
					Email: email,
					Key:   protectedKey,
				},
				Folders: []bitwarden.SyncFolder{
					{ID: folderID, Name: encFolder},
				},
				Ciphers: []bitwarden.SyncCipher{
					{
						ID:       "c-1",
						Type:     bitwarden.CipherTypeSecureNote,
						FolderID: &folderID,
						Name:     encItemName,
						Notes:    &encSecretVal,
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	rawYAML := fmt.Sprintf(`
provider:
  type: "bitwarden"
  bitwarden:
    base_url: %q
    client_id: %q
    client_secret: %q
    master_password: %q
  namespaces:
    prod:
      folder: "prod"
      mode: "item"
`, srv.URL, clientID, clientSecret, masterPassword)

	cfg, err := config.Parse([]byte(rawYAML))
	if err != nil {
		t.Fatalf("config.Parse failed: %v", err)
	}

	sp, err := cli.BuildSecretProvider(cfg.Provider, clock.NewFake(time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)))
	if err != nil {
		t.Fatalf("BuildSecretProvider(bitwarden) failed: %v", err)
	}
	if closer, ok := sp.(io.Closer); ok {
		defer func() { _ = closer.Close() }()
	}

	keys, err := sp.ListSecrets(context.Background(), "prod")
	if err != nil {
		t.Fatalf("ListSecrets failed: %v", err)
	}
	if !slices.Equal(keys, []string{"STRIPE_KEY"}) {
		t.Fatalf("ListSecrets = %v, want [STRIPE_KEY]", keys)
	}

	vals, err := sp.FetchSecrets(context.Background(), "prod", []string{"STRIPE_KEY"})
	if err != nil {
		t.Fatalf("FetchSecrets failed: %v", err)
	}
	if len(vals) != 1 || vals["STRIPE_KEY"] != "sk_bw_wired_789" {
		t.Fatalf("unexpected fetched values: %v", vals)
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

func TestServerShutdownClosesApprovalStream(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	const token = "test-shutdown-approver-token"
	dir := t.TempDir()
	configPath := filepath.Join(dir, "broker.yaml")
	cfg := fmt.Sprintf("server: {listen_addr: %q}\ndatabase: {path: %q}\napprovers: [{id: alice, token: %q}]\n",
		addr, filepath.Join(dir, "broker.db"), token)
	if err := os.WriteFile(configPath, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	serverDone := make(chan struct{})
	var serverErr error
	go func() {
		_, _, serverErr = runCLI(ctx, "server", "--config", configPath)
		close(serverDone)
	}()
	defer func() {
		cancel()
		<-serverDone
	}()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/v1/approvals/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	client := &http.Client{Timeout: 15 * time.Second}
	startupDeadline := time.NewTimer(5 * time.Second)
	defer startupDeadline.Stop()
	retry := time.NewTicker(20 * time.Millisecond)
	defer retry.Stop()

	var resp *http.Response
	for {
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		select {
		case <-serverDone:
			t.Fatalf("Broker exited before serving SSE: %v", serverErr)
		case <-startupDeadline.C:
			t.Fatalf("Broker did not start serving SSE: %v", err)
		case <-retry.C:
		}
	}
	defer resp.Body.Close()
	stream := bufio.NewReader(resp.Body)
	if line, err := stream.ReadString('\n'); resp.StatusCode != http.StatusOK || err != nil || line != "event: connected\n" {
		t.Fatalf("approval SSE returned HTTP %d, first line %q, error %v", resp.StatusCode, line, err)
	}

	cancel()
	select {
	case <-serverDone:
		if serverErr != nil {
			t.Fatalf("Broker shutdown with active SSE: %v", serverErr)
		}
	case <-time.After(12 * time.Second):
		t.Fatal("Broker did not shut down with active SSE")
	}
	if _, err := io.Copy(io.Discard, stream); err != nil {
		t.Fatalf("approval SSE did not end cleanly: %v", err)
	}
}

func TestBuildServerWiresAllChannelsFromYAMLConfig(t *testing.T) {
	var (
		mu                                       sync.Mutex
		webhookHits, telegramHits, feishuHits    atomic.Int32
		gotWebhookURL, gotTelegramText, gotFeishu string
		allDelivered                             = make(chan struct{}, 1)
	)
	checkDone := func() {
		if webhookHits.Load() >= 1 && telegramHits.Load() >= 1 && feishuHits.Load() >= 1 {
			select {
			case allDelivered <- struct{}{}:
			default:
			}
		}
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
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
			_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":10}}`))
		case r.URL.Path == "/feishu":
			feishuHits.Add(1)
			gotFeishu = string(body)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
		default:
			http.NotFound(w, r)
		}
		mu.Unlock()
		checkDone()
	}))
	defer srv.Close()

	rawYAML := fmt.Sprintf(`
server:
  external_url: "https://gw.internal.example"
web:
  session_secret: "0123456789abcdef0123456789abcdef"
  cookie_secure: false
approvers:
  - id: "alice"
    token: "tok-alice"
provider:
  type: "memory"
  static:
    prod:
      DEPLOY_KEY: "secret-val"
policy:
  rules:
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      effect: "require_approval"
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

	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "wired.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	apiSrv, err := cli.BuildServer(cfg, st, clk, slog.New(slog.NewJSONHandler(io.Discard, nil)))
	if err != nil {
		t.Fatalf("BuildServer failed: %v", err)
	}

	svc := apiSrv.Service()
	createdAg, err := svc.CreateAgent(ctx, broker.CreateAgentInput{Name: "release-agent", ApproverID: "alice"})
	if err != nil {
		t.Fatalf("CreateAgent: %v", err)
	}
	ag, err := svc.AuthenticateAgent(ctx, createdAg.APIKey)
	if err != nil {
		t.Fatalf("AuthenticateAgent: %v", err)
	}
	req, err := svc.CreateRequest(ctx, ag, broker.CreateRequestInput{
		SecretRefs: []string{"prod/DEPLOY_KEY"},
		Mode:       "cli",
		Command:    []string{"./deploy.sh"},
		ClientIP:   "127.0.0.1",
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}

	select {
	case <-allDelivered:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for all channels (webhook=%d telegram=%d feishu=%d)", webhookHits.Load(), telegramHits.Load(), feishuHits.Load())
	}

	wantURL := "https://gw.internal.example/approvals/" + req.ID
	mu.Lock()
	defer mu.Unlock()
	if gotWebhookURL != wantURL {
		t.Fatalf("webhook approval_url = %q, want %q", gotWebhookURL, wantURL)
	}
	if !strings.Contains(gotTelegramText, wantURL) {
		t.Fatalf("telegram text missing approval url %q: %s", wantURL, gotTelegramText)
	}
	if !strings.Contains(gotFeishu, wantURL) || !strings.Contains(gotFeishu, `"timestamp":"1796119200"`) {
		t.Fatalf("feishu body missing approval url or deterministic timestamp: %s", gotFeishu)
	}
}
