package provider_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/provider"
)

type fakeInfisicalSecret struct {
	SecretKey   string `json:"secretKey"`
	SecretValue string `json:"secretValue"`
	SecretPath  string `json:"secretPath"`
}

type fakeInfisicalServer struct {
	server *httptest.Server

	mu            sync.Mutex
	expectedCID   string
	expectedCSec  string
	validTokens   map[string]bool
	nextTokenSeq  int
	tokenTTLSec   int
	secretsByLoc  map[string][]fakeInfisicalSecret // key: workspaceId|env|secretPath
	loginStatus   int
	secretsStatus int
	loginDelay    time.Duration
	lastQuery     map[string]string

	loginCalls   atomic.Int32
	secretsCalls atomic.Int32
}

func newFakeInfisicalServer(t *testing.T, clientID, clientSecret string) *fakeInfisicalServer {
	t.Helper()
	f := &fakeInfisicalServer{
		expectedCID:   clientID,
		expectedCSec:  clientSecret,
		validTokens:   make(map[string]bool),
		tokenTTLSec:   3600,
		secretsByLoc:  make(map[string][]fakeInfisicalSecret),
		loginStatus:   http.StatusOK,
		secretsStatus: http.StatusOK,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/auth/universal-auth/login", f.handleLogin)
	mux.HandleFunc("/api/v3/secrets/raw", f.handleRawSecrets)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func locKey(workspaceID, env, secretPath string) string {
	return workspaceID + "|" + env + "|" + secretPath
}

func (f *fakeInfisicalServer) setSecrets(workspaceID, env, secretPath string, secrets []fakeInfisicalSecret) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secretsByLoc[locKey(workspaceID, env, secretPath)] = secrets
}

func (f *fakeInfisicalServer) revokeAllTokens() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.validTokens = make(map[string]bool)
}

func (f *fakeInfisicalServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f.loginCalls.Add(1)

	var body struct {
		ClientID     string `json:"clientId"`
		ClientSecret string `json:"clientSecret"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		http.Error(w, "bad json", http.StatusBadRequest)
		return
	}

	f.mu.Lock()
	delay := f.loginDelay
	f.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if f.loginStatus != http.StatusOK {
		http.Error(w, "login error", f.loginStatus)
		return
	}
	if body.ClientID != f.expectedCID || body.ClientSecret != f.expectedCSec {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}

	f.nextTokenSeq++
	tok := fmt.Sprintf("infisical-access-token-%d", f.nextTokenSeq)
	f.validTokens[tok] = true

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"accessToken":       tok,
		"expiresIn":         f.tokenTTLSec,
		"accessTokenMaxTTL": 43200,
		"tokenType":         "Bearer",
	})
}

func (f *fakeInfisicalServer) handleRawSecrets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	f.secretsCalls.Add(1)

	f.mu.Lock()
	defer f.mu.Unlock()

	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || auth[:len(prefix)] != prefix || !f.validTokens[auth[len(prefix):]] {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	if f.secretsStatus != http.StatusOK {
		http.Error(w, "infisical error", f.secretsStatus)
		return
	}

	q := r.URL.Query()
	ws := q.Get("workspaceId")
	env := q.Get("environment")
	sp := q.Get("secretPath")
	f.lastQuery = map[string]string{
		"workspaceId": ws,
		"environment": env,
		"secretPath":  sp,
	}

	items := f.secretsByLoc[locKey(ws, env, sp)]
	if items == nil {
		items = []fakeInfisicalSecret{}
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"secrets": items,
	})
}

func TestInfisicalProviderListSecretsAndNamespaceMapping(t *testing.T) {
	fake := newFakeInfisicalServer(t, "cid-123", "csec-456")
	fake.setSecrets("ws-prod-1", "prod", "/billing", []fakeInfisicalSecret{
		{SecretKey: "STRIPE_KEY", SecretValue: "sk_live_secret", SecretPath: "/billing"},
		{SecretKey: "DB_PASS", SecretValue: "super_secret_pw", SecretPath: "/billing"},
		{SecretKey: "WEBHOOK_SECRET", SecretValue: "whsec_abc", SecretPath: "/billing"},
	})

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
		BaseURL:      fake.server.URL,
		ClientID:     "cid-123",
		ClientSecret: "csec-456",
		Namespaces: map[string]provider.InfisicalNamespace{
			"prod/billing": {
				WorkspaceID: "ws-prod-1",
				Environment: "prod",
				SecretPath:  "/billing",
			},
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewInfisicalProvider failed: %v", err)
	}

	var sp provider.SecretProvider = p
	keys, err := sp.ListSecrets(context.Background(), "prod/billing")
	if err != nil {
		t.Fatalf("ListSecrets failed: %v", err)
	}
	want := []string{"DB_PASS", "STRIPE_KEY", "WEBHOOK_SECRET"}
	if !slices.Equal(keys, want) {
		t.Fatalf("ListSecrets = %v, want %v", keys, want)
	}

	// Verify logical Namespace mapped to Infisical workspaceId/environment/secretPath.
	fake.mu.Lock()
	gotQuery := fake.lastQuery
	fake.mu.Unlock()
	if gotQuery["workspaceId"] != "ws-prod-1" || gotQuery["environment"] != "prod" || gotQuery["secretPath"] != "/billing" {
		t.Fatalf("unexpected Infisical query params: %+v", gotQuery)
	}

	// Second call reuses cached access token (no second login).
	keys2, err := sp.ListSecrets(context.Background(), "prod/billing")
	if err != nil {
		t.Fatalf("second ListSecrets failed: %v", err)
	}
	if !slices.Equal(keys2, want) {
		t.Fatalf("second ListSecrets = %v, want %v", keys2, want)
	}
	if got := fake.loginCalls.Load(); got != 1 {
		t.Fatalf("expected 1 Universal Auth login call (cached token), got %d", got)
	}

	// Unconfigured Namespace fails with ErrNamespaceNotFound without calling Infisical.
	beforeCalls := fake.secretsCalls.Load()
	_, err = sp.ListSecrets(context.Background(), "unknown/ns")
	if !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("expected ErrNamespaceNotFound, got %v", err)
	}
	if fake.secretsCalls.Load() != beforeCalls {
		t.Fatalf("expected no Infisical HTTP call for unknown Namespace")
	}
}

func TestInfisicalProviderFetchSecretsFilteringAndErrors(t *testing.T) {
	fake := newFakeInfisicalServer(t, "cid-123", "csec-456")
	fake.setSecrets("ws-secret-id", "production", "/internal/stripe-v2", []fakeInfisicalSecret{
		{SecretKey: "STRIPE_KEY", SecretValue: "sk_live_999", SecretPath: "/internal/stripe-v2"},
		{SecretKey: "DB_PASS", SecretValue: "unapproved_secret", SecretPath: "/internal/stripe-v2"},
		{SecretKey: "WEBHOOK_SECRET", SecretValue: "whsec_unapproved", SecretPath: "/internal/stripe-v2"},
		{SecretKey: "EMPTY_VAL", SecretValue: "", SecretPath: "/internal/stripe-v2"},
	})

	p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
		BaseURL:      fake.server.URL,
		ClientID:     "cid-123",
		ClientSecret: "csec-456",
		Namespaces: map[string]provider.InfisicalNamespace{
			"prod/payments": {
				WorkspaceID: "ws-secret-id",
				Environment: "production",
				SecretPath:  "/internal/stripe-v2",
			},
		},
		Clock: clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("NewInfisicalProvider failed: %v", err)
	}

	got, err := p.FetchSecrets(context.Background(), "prod/payments", []string{"STRIPE_KEY", "EMPTY_VAL"})
	if err != nil {
		t.Fatalf("FetchSecrets failed: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("expected strictly 2 filtered keys, got %d (%v)", len(got), got)
	}
	if got["STRIPE_KEY"] != "sk_live_999" {
		t.Fatalf("unexpected STRIPE_KEY value: %q", got["STRIPE_KEY"])
	}
	val, ok := got["EMPTY_VAL"]
	if !ok || val != "" {
		t.Fatalf("expected EMPTY_VAL present with empty string, got ok=%v val=%q", ok, val)
	}
	if _, leaked := got["DB_PASS"]; leaked {
		t.Fatalf("unapproved secret DB_PASS was leaked into fetched map")
	}
	if _, leaked := got["WEBHOOK_SECRET"]; leaked {
		t.Fatalf("unapproved secret WEBHOOK_SECRET was leaked into fetched map")
	}

	// Missing key returns ErrSecretNotFound and does not expose Infisical workspaceId/environment/secretPath.
	_, err = p.FetchSecrets(context.Background(), "prod/payments", []string{"STRIPE_KEY", "MISSING_KEY"})
	if !errors.Is(err, provider.ErrSecretNotFound) {
		t.Fatalf("expected ErrSecretNotFound, got %v", err)
	}
	if strings.Contains(err.Error(), "ws-secret-id") || strings.Contains(err.Error(), "production") || strings.Contains(err.Error(), "/internal/stripe-v2") {
		t.Fatalf("error leaked Infisical internals: %v", err)
	}

	// Unknown Namespace returns ErrNamespaceNotFound.
	_, err = p.FetchSecrets(context.Background(), "staging", []string{"STRIPE_KEY"})
	if !errors.Is(err, provider.ErrNamespaceNotFound) {
		t.Fatalf("expected ErrNamespaceNotFound, got %v", err)
	}

	// Empty key request on valid Namespace returns empty map without error.
	empty, err := p.FetchSecrets(context.Background(), "prod/payments", nil)
	if err != nil {
		t.Fatalf("FetchSecrets(nil) failed: %v", err)
	}
	if len(empty) != 0 {
		t.Fatalf("expected empty map, got %v", empty)
	}
}

func TestInfisicalProviderProactiveTokenRefreshBeforeExpiry(t *testing.T) {
	fake := newFakeInfisicalServer(t, "cid-1", "csec-1")
	fake.mu.Lock()
	fake.tokenTTLSec = 120 // 2m TTL; with default 30s skew, refreshes at +90s
	fake.mu.Unlock()
	fake.setSecrets("ws-1", "dev", "/", []fakeInfisicalSecret{
		{SecretKey: "API_KEY", SecretValue: "val-1", SecretPath: "/"},
	})

	clk := clock.NewFake(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
		BaseURL:      fake.server.URL,
		ClientID:     "cid-1",
		ClientSecret: "csec-1",
		Namespaces: map[string]provider.InfisicalNamespace{
			"dev": {WorkspaceID: "ws-1", Environment: "dev"},
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewInfisicalProvider failed: %v", err)
	}

	if _, err := p.FetchSecrets(context.Background(), "dev", []string{"API_KEY"}); err != nil {
		t.Fatalf("initial fetch failed: %v", err)
	}
	if got := fake.loginCalls.Load(); got != 1 {
		t.Fatalf("expected 1 login call, got %d", got)
	}

	// Still outside refresh skew window (89s elapsed of 120s TTL -> 31s remaining).
	clk.Advance(89 * time.Second)
	if _, err := p.FetchSecrets(context.Background(), "dev", []string{"API_KEY"}); err != nil {
		t.Fatalf("cached fetch failed: %v", err)
	}
	if got := fake.loginCalls.Load(); got != 1 {
		t.Fatalf("expected cached token reuse (1 login call), got %d", got)
	}

	// Cross into the 30s proactive refresh window (91s elapsed -> 29s remaining).
	clk.Advance(2 * time.Second)
	if _, err := p.FetchSecrets(context.Background(), "dev", []string{"API_KEY"}); err != nil {
		t.Fatalf("post-expiry refresh fetch failed: %v", err)
	}
	if got := fake.loginCalls.Load(); got != 2 {
		t.Fatalf("expected proactive refresh (2 login calls), got %d", got)
	}
}

func TestInfisicalProviderRefreshesOnceOn401(t *testing.T) {
	fake := newFakeInfisicalServer(t, "cid-1", "csec-1")
	fake.setSecrets("ws-1", "prod", "/", []fakeInfisicalSecret{
		{SecretKey: "TOKEN", SecretValue: "secret-abc", SecretPath: "/"},
	})

	clk := clock.NewFake(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))
	p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
		BaseURL:      fake.server.URL,
		ClientID:     "cid-1",
		ClientSecret: "csec-1",
		Namespaces: map[string]provider.InfisicalNamespace{
			"prod": {WorkspaceID: "ws-1", Environment: "prod"},
		},
		Clock: clk,
	})
	if err != nil {
		t.Fatalf("NewInfisicalProvider failed: %v", err)
	}

	// Prime cached access token.
	got, err := p.FetchSecrets(context.Background(), "prod", []string{"TOKEN"})
	if err != nil || got["TOKEN"] != "secret-abc" {
		t.Fatalf("initial fetch failed: got=%v err=%v", got, err)
	}
	if fake.loginCalls.Load() != 1 {
		t.Fatalf("expected 1 login call, got %d", fake.loginCalls.Load())
	}

	// Revoke token server-side before local expiry so the next call receives 401.
	fake.revokeAllTokens()

	got, err = p.FetchSecrets(context.Background(), "prod", []string{"TOKEN"})
	if err != nil {
		t.Fatalf("fetch after 401 refresh failed: %v", err)
	}
	if got["TOKEN"] != "secret-abc" {
		t.Fatalf("unexpected TOKEN after 401 refresh: %q", got["TOKEN"])
	}
	if fake.loginCalls.Load() != 2 {
		t.Fatalf("expected 2 login calls after 401 refresh, got %d", fake.loginCalls.Load())
	}

	// Persistent 401 on raw secrets should retry at most once and return an error.
	fake.mu.Lock()
	fake.secretsStatus = http.StatusUnauthorized
	fake.mu.Unlock()
	beforeLogins := fake.loginCalls.Load()
	beforeSecretCalls := fake.secretsCalls.Load()

	if _, err := p.ListSecrets(context.Background(), "prod"); err == nil {
		t.Fatalf("expected error on persistent 401")
	}
	if gotLogins := fake.loginCalls.Load() - beforeLogins; gotLogins != 1 {
		t.Fatalf("expected exactly 1 refresh login on persistent 401, got %d", gotLogins)
	}
	if gotSecretCalls := fake.secretsCalls.Load() - beforeSecretCalls; gotSecretCalls != 2 {
		t.Fatalf("expected initial attempt + 1 retry (2 secret calls), got %d", gotSecretCalls)
	}
}

func TestInfisicalProviderConcurrentSingleFlightRefresh(t *testing.T) {
	fake := newFakeInfisicalServer(t, "cid-concurrent", "csec-concurrent")
	fake.mu.Lock()
	fake.loginDelay = 25 * time.Millisecond
	fake.mu.Unlock()
	fake.setSecrets("ws-1", "prod", "/", []fakeInfisicalSecret{
		{SecretKey: "SHARED_KEY", SecretValue: "shared-val", SecretPath: "/"},
	})

	p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
		BaseURL:      fake.server.URL,
		ClientID:     "cid-concurrent",
		ClientSecret: "csec-concurrent",
		Namespaces: map[string]provider.InfisicalNamespace{
			"prod": {WorkspaceID: "ws-1", Environment: "prod"},
		},
		Clock: clock.NewFake(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)),
	})
	if err != nil {
		t.Fatalf("NewInfisicalProvider failed: %v", err)
	}

	const workers = 16
	runBurst := func() {
		t.Helper()
		var wg sync.WaitGroup
		errCh := make(chan error, workers)
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res, fetchErr := p.FetchSecrets(context.Background(), "prod", []string{"SHARED_KEY"})
				if fetchErr != nil {
					errCh <- fetchErr
					return
				}
				if res["SHARED_KEY"] != "shared-val" {
					errCh <- fmt.Errorf("unexpected value %q", res["SHARED_KEY"])
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for err := range errCh {
			t.Fatalf("concurrent FetchSecrets failed: %v", err)
		}
	}

	// Cold start: 16 concurrent calls should coalesce into 1 Universal Auth login.
	runBurst()
	if got := fake.loginCalls.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced login on cold start, got %d", got)
	}

	// Revoke token server-side: 16 concurrent 401s should coalesce into 1 refresh login.
	fake.revokeAllTokens()
	runBurst()
	if got := fake.loginCalls.Load(); got != 2 {
		t.Fatalf("expected 1 coalesced refresh login on concurrent 401s (total 2), got %d", got)
	}
}

func TestInfisicalProviderErrorCases(t *testing.T) {
	t.Run("login failure does not leak client secret", func(t *testing.T) {
		fake := newFakeInfisicalServer(t, "right-id", "right-secret")
		p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      fake.server.URL,
			ClientID:     "right-id",
			ClientSecret: "wrong-super-secret",
			Namespaces: map[string]provider.InfisicalNamespace{
				"prod": {WorkspaceID: "ws-1", Environment: "prod"},
			},
		})
		if err != nil {
			t.Fatalf("NewInfisicalProvider failed: %v", err)
		}
		_, err = p.ListSecrets(context.Background(), "prod")
		if err == nil {
			t.Fatalf("expected error on invalid Universal Auth credentials")
		}
		if strings.Contains(err.Error(), "wrong-super-secret") {
			t.Fatalf("error leaked client_secret: %v", err)
		}
	})

	t.Run("secrets endpoint 500 does not fail silently", func(t *testing.T) {
		fake := newFakeInfisicalServer(t, "cid", "csec")
		fake.mu.Lock()
		fake.secretsStatus = http.StatusInternalServerError
		fake.mu.Unlock()

		p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      fake.server.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Namespaces: map[string]provider.InfisicalNamespace{
				"prod": {WorkspaceID: "ws-1", Environment: "prod"},
			},
		})
		if err != nil {
			t.Fatalf("NewInfisicalProvider failed: %v", err)
		}
		if _, err := p.ListSecrets(context.Background(), "prod"); err == nil {
			t.Fatalf("expected ListSecrets to fail on HTTP 500")
		}
		if _, err := p.FetchSecrets(context.Background(), "prod", []string{"KEY"}); err == nil {
			t.Fatalf("expected FetchSecrets to fail on HTTP 500")
		}
	})

	t.Run("non-JSON or malformed 200 response from raw secrets returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/auth/universal-auth/login":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accessToken":"tok-ok","expiresIn":3600}`))
			case "/api/v3/secrets/raw":
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`<html><body>unexpected error page</body></html>`))
			}
		}))
		defer srv.Close()

		p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Namespaces: map[string]provider.InfisicalNamespace{
				"prod": {WorkspaceID: "ws-1", Environment: "prod"},
			},
		})
		if err != nil {
			t.Fatalf("NewInfisicalProvider failed: %v", err)
		}
		if _, err := p.ListSecrets(context.Background(), "prod"); err == nil {
			t.Fatalf("expected ListSecrets to fail on non-JSON 200 response instead of returning empty list")
		}
	})

	t.Run("200 JSON response missing secrets field returns error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/api/v1/auth/universal-auth/login":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"accessToken":"tok-ok","expiresIn":3600}`))
			case "/api/v3/secrets/raw":
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"message":"unexpected payload"}`))
			}
		}))
		defer srv.Close()

		p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      srv.URL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Namespaces: map[string]provider.InfisicalNamespace{
				"prod": {WorkspaceID: "ws-1", Environment: "prod"},
			},
		})
		if err != nil {
			t.Fatalf("NewInfisicalProvider failed: %v", err)
		}
		if _, err := p.ListSecrets(context.Background(), "prod"); err == nil {
			t.Fatalf("expected ListSecrets to fail when secrets field is missing")
		}
	})

	t.Run("unreachable Infisical server returns error", func(t *testing.T) {
		closedSrv := httptest.NewServer(http.NewServeMux())
		closedURL := closedSrv.URL
		closedSrv.Close()

		p, err := provider.NewInfisicalProvider(provider.InfisicalOptions{
			BaseURL:      closedURL,
			ClientID:     "cid",
			ClientSecret: "csec",
			Namespaces: map[string]provider.InfisicalNamespace{
				"prod": {WorkspaceID: "ws-1", Environment: "prod"},
			},
		})
		if err != nil {
			t.Fatalf("NewInfisicalProvider failed: %v", err)
		}
		if _, err := p.FetchSecrets(context.Background(), "prod", []string{"KEY"}); err == nil {
			t.Fatalf("expected FetchSecrets to fail when Infisical is unreachable")
		}
	})
}
