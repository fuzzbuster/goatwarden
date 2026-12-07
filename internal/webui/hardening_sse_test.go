package webui_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"github.com/goatwarden/goatwarden/internal/webui"
)

func TestWebLoginBruteForceRateLimitAndRefill(t *testing.T) {
	st, err := entstore.OpenSQLite(context.Background(), filepath.Join(t.TempDir(), "login-rl.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	clk := clock.NewFake(time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	svc, err := broker.New(broker.Options{
		Store:    st,
		Provider: provider.NewMemoryProvider(nil),
		Clock:    clk,
		Logger:   logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverAliceToken},
		},
	})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("api.New: %v", err)
	}
	cookieSecure := false
	if err := webui.Register(apiSrv, webui.Options{
		SessionSecret:           testSessionSecret,
		CookieSecure:            &cookieSecure,
		LoginRateLimitPerMinute: 30,
		LoginRateLimitBurst:     2,
		Logger:                  logger,
	}); err != nil {
		t.Fatalf("webui.Register: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	h := &webHarness{t: t, server: srv, broker: svc, clock: clk}
	client := h.newBrowserClient(false)

	// Fetch login page to obtain CSRF token + cookie.
	resp, err := client.Get(srv.URL + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := extractCSRFToken(t, string(body))

	postLogin := func(token string) *http.Response {
		form := url.Values{}
		form.Set("csrf_token", csrf)
		form.Set("token", token)
		r, err := client.PostForm(srv.URL+"/login", form)
		if err != nil {
			t.Fatalf("POST /login: %v", err)
		}
		return r
	}

	// 2 failed attempts consume the burst.
	for i := range 2 {
		r := postLogin("wrong-token")
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, r.StatusCode)
		}
	}

	// 3rd attempt (even with valid token) is throttled with 429 + Retry-After.
	r := postLogin(testApproverAliceToken)
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("3rd login attempt expected 429, got %d: %s", r.StatusCode, string(b))
	}
	if r.Header.Get("Retry-After") == "" {
		t.Fatalf("expected Retry-After header on 429 login response")
	}

	// Advance clock by 3 seconds (at 30/min = 0.5 token/sec -> 1.5 tokens refilled) -> valid login succeeds!
	clk.Advance(3 * time.Second)
	r = postLogin(testApproverAliceToken)
	r.Body.Close()
	if r.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect after rate-limit refill, got %d", r.StatusCode)
	}
}

func TestWebApprovalsSSEEndpointAuthAndLiveEvents(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)

	// Unauthenticated request to /approvals/events redirects to /login.
	anon := h.newBrowserClient(false)
	resp, err := anon.Get(h.server.URL + "/approvals/events")
	if err != nil {
		t.Fatalf("GET /approvals/events anon: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect for unauthenticated /approvals/events, got %d", resp.StatusCode)
	}

	// Authenticated browser connects to /approvals/events and receives live updates.
	browser := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, browser, testApproverAliceToken, "/approvals")
	loginResp.Body.Close()
	_, agentKey := h.createAgent("web-sse-agent", []string{"prod"})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.server.URL+"/approvals/events", nil)
	sseResp, err := browser.Do(req)
	if err != nil {
		t.Fatalf("GET /approvals/events authed: %v", err)
	}
	defer sseResp.Body.Close()
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("unexpected web SSE response: status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}

	reader := bufio.NewReader(sseResp.Body)
	// First event is connected.
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "event: connected") {
		t.Fatalf("expected event: connected, got %q (err=%v)", line, err)
	}
	_, _ = reader.ReadString('\n') // data
	_, _ = reader.ReadString('\n') // blank

	// Create a pending request -> Web SSE emits approval_update.
	reqID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"./sync.sh"},
		"reason":      "live sse",
	})
	evLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(evLine, "event: approval_update") {
		t.Fatalf("expected event: approval_update, got %q (err=%v)", evLine, err)
	}
	dataLine, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(dataLine, reqID) {
		t.Fatalf("expected request id %q in SSE data, got %q (err=%v)", reqID, dataLine, err)
	}
}
