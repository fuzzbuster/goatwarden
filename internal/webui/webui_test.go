package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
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

const (
	testApproverAliceToken = "appr_alice_webui_token_123456"
	testApproverBobToken   = "appr_bob_webui_token_654321"
	testSessionSecret      = "test-webui-hmac-session-secret-0123456789"
)

const defaultWebPolicyYAML = `
policy:
  rules:
    - name: "deny-root"
      secret_refs: ["prod/ROOT_*"]
      effect: "deny"
    - name: "prod-approval"
      secret_refs: ["prod/*"]
      modes: ["cli", "api"]
      effect: "require_approval"
    - name: "dev-auto"
      secret_refs: ["dev/*"]
      modes: ["cli", "api"]
      effect: "auto_approve"
`

type webHarness struct {
	t      *testing.T
	server *httptest.Server
	broker *broker.Service
	clock  *clock.FakeClock
}

func newWebHarness(t *testing.T, cookieSecure bool, sessionTTL time.Duration) *webHarness {
	t.Helper()

	cfg, err := config.Parse([]byte(defaultWebPolicyYAML))
	if err != nil {
		t.Fatalf("parse policy yaml: %v", err)
	}
	engine, err := cfg.Policy.BuildEngine()
	if err != nil {
		t.Fatalf("build policy engine: %v", err)
	}

	dbPath := filepath.Join(t.TempDir(), "goatwarden-webui.db")
	st, err := entstore.OpenSQLite(context.Background(), dbPath)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	secrets := map[string]map[string]string{
		"prod": {
			"STRIPE_API_KEY": "sk_live_SUPER_SECRET_VALUE_99999",
			"DB_PASSWORD":    "pg_live_ULTRA_SECRET_VALUE_88888",
		},
		"dev": {
			"REDIS_URL": "redis://dev-secret-token-77777@localhost:6379",
		},
	}
	namespaces := make([]string, 0, len(secrets))
	for ns := range secrets {
		namespaces = append(namespaces, ns)
	}
	slices.Sort(namespaces)

	clk := clock.NewFake(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	svc, err := broker.New(broker.Options{
		Store:      st,
		Provider:   provider.NewMemoryProvider(secrets),
		Policy:     engine,
		Namespaces: namespaces,
		Clock:      clk,
		Logger:     logger,
		Approvers: []config.ApproverConfig{
			{ID: "alice", Token: testApproverAliceToken},
			{ID: "bob", Token: testApproverBobToken},
		},
		RequestDefaultTTL: 5 * time.Minute,
		RequestMaxTTL:     30 * time.Minute,
		GrantTTL:          60 * time.Second,
	})
	if err != nil {
		t.Fatalf("create broker: %v", err)
	}

	apiSrv, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatalf("create api server: %v", err)
	}

	if err := webui.Register(apiSrv, webui.Options{
		SessionSecret: testSessionSecret,
		CookieSecure:  &cookieSecure,
		SessionTTL:    sessionTTL,
		Logger:        logger,
	}); err != nil {
		t.Fatalf("register webui: %v", err)
	}

	srv := httptest.NewServer(apiSrv.Handler())
	t.Cleanup(srv.Close)

	return &webHarness{
		t:      t,
		server: srv,
		broker: svc,
		clock:  clk,
	}
}

func (h *webHarness) newBrowserClient(followRedirects bool) *http.Client {
	h.t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		h.t.Fatalf("create cookie jar: %v", err)
	}
	client := &http.Client{Jar: jar}
	if !followRedirects {
		client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func (h *webHarness) createAgent(name string, tags []string) (id, apiKey string) {
	h.t.Helper()
	body, _ := json.Marshal(map[string]any{"name": name, "tags": tags})
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/admin/agents", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+testApproverAliceToken)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("create agent request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("create agent status=%d body=%s", resp.StatusCode, string(raw))
	}
	var out struct {
		ID     string `json:"id"`
		APIKey string `json:"api_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		h.t.Fatalf("decode agent response: %v", err)
	}
	return out.ID, out.APIKey
}

func (h *webHarness) createAccessRequest(agentKey string, payload map[string]any) string {
	h.t.Helper()
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+agentKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		h.t.Fatalf("create access request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		raw, _ := io.ReadAll(resp.Body)
		h.t.Fatalf("create access request status=%d body=%s", resp.StatusCode, string(raw))
	}
	var out struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		h.t.Fatalf("decode access request response: %v", err)
	}
	return out.ID
}

func TestEmbeddedStaticAssetsServedWithoutExternalCDN(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)

	resp, err := http.Get(h.server.URL + "/static/htmx.min.js")
	if err != nil {
		t.Fatalf("GET /static/htmx.min.js: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /static/htmx.min.js, got %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Fatalf("expected javascript content-type for htmx.min.js, got %q", ct)
	}
	jsBytes, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(jsBytes), "htmx") || len(jsBytes) < 10_000 {
		t.Fatalf("expected vendored htmx.min.js content, got %d bytes", len(jsBytes))
	}

	cssResp, err := http.Get(h.server.URL + "/static/style.css")
	if err != nil {
		t.Fatalf("GET /static/style.css: %v", err)
	}
	defer cssResp.Body.Close()
	if cssResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /static/style.css, got %d", cssResp.StatusCode)
	}
	if ct := cssResp.Header.Get("Content-Type"); !strings.Contains(ct, "text/css") {
		t.Fatalf("expected text/css content-type for style.css, got %q", ct)
	}
	cssBytes, _ := io.ReadAll(cssResp.Body)
	if len(cssBytes) == 0 {
		t.Fatalf("expected non-empty style.css")
	}
}

var (
	csrfInputRe = regexp.MustCompile(`name="csrf_token"\s+value="([^"]+)"`)
	csrfMetaRe  = regexp.MustCompile(`<meta\s+name="csrf-token"\s+content="([^"]+)"`)
	extAssetRe  = regexp.MustCompile(`<(?:script|link)\b[^>]+(?:src|href)="https?://`)
)

func extractCSRFToken(tb testing.TB, htmlBody string) string {
	tb.Helper()
	if m := csrfInputRe.FindStringSubmatch(htmlBody); len(m) == 2 {
		return m[1]
	}
	if m := csrfMetaRe.FindStringSubmatch(htmlBody); len(m) == 2 {
		return m[1]
	}
	tb.Fatalf("could not find csrf token in HTML:\n%s", htmlBody)
	return ""
}

func assertNoExternalCDN(tb testing.TB, htmlBody string) {
	tb.Helper()
	if extAssetRe.MatchString(htmlBody) {
		tb.Fatalf("HTML references external CDN asset:\n%s", htmlBody)
	}
}

func (h *webHarness) loginClient(tb testing.TB, client *http.Client, approverToken, nextPath string) (csrfToken string, loginResp *http.Response) {
	tb.Helper()
	loginURL := h.server.URL + "/login"
	if nextPath != "" {
		loginURL += "?next=" + url.QueryEscape(nextPath)
	}
	getResp, err := client.Get(loginURL)
	if err != nil {
		tb.Fatalf("GET /login: %v", err)
	}
	bodyBytes, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		tb.Fatalf("GET /login status=%d body=%s", getResp.StatusCode, string(bodyBytes))
	}
	assertNoExternalCDN(tb, string(bodyBytes))
	loginCSRF := extractCSRFToken(tb, string(bodyBytes))

	form := url.Values{}
	form.Set("token", approverToken)
	form.Set("csrf_token", loginCSRF)
	if nextPath != "" {
		form.Set("next", nextPath)
	}
	postReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/login", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResp, err := client.Do(postReq)
	if err != nil {
		tb.Fatalf("POST /login: %v", err)
	}
	return loginCSRF, postResp
}

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestApproverLoginCookieAttributesAndRedirectBack(t *testing.T) {
	// 1. Default Secure=true cookie behavior (production behind HTTPS/Caddy).
	hSecure := newWebHarness(t, true, 12*time.Hour)
	clientSecure := hSecure.newBrowserClient(false)

	// Unauthenticated visit to notification link redirects to /login?next=...
	unauthResp, err := clientSecure.Get(hSecure.server.URL + "/approvals/req-abc-123")
	if err != nil {
		t.Fatalf("GET /approvals/req-abc-123: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on unauthenticated detail visit, got %d", unauthResp.StatusCode)
	}
	if loc := unauthResp.Header.Get("Location"); loc != "/login?next=%2Fapprovals%2Freq-abc-123" {
		t.Fatalf("unexpected redirect location: %q", loc)
	}

	// Invalid Approver Token returns 401 and sets no session cookie.
	getLoginResp, err := clientSecure.Get(hSecure.server.URL + "/login?next=%2Fapprovals%2Freq-abc-123")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	loginHTMLBytes, _ := io.ReadAll(getLoginResp.Body)
	getLoginResp.Body.Close()
	loginCSRF := extractCSRFToken(t, string(loginHTMLBytes))
	loginCSRFCookie := findCookie(getLoginResp.Cookies(), "gw_login_csrf")
	if loginCSRFCookie == nil || !loginCSRFCookie.Secure || !loginCSRFCookie.HttpOnly || loginCSRFCookie.SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected HttpOnly+SameSite=Lax+Secure gw_login_csrf cookie, got %+v", loginCSRFCookie)
	}

	badForm := url.Values{}
	badForm.Set("token", "wrong-approver-token")
	badForm.Set("csrf_token", loginCSRF)
	badForm.Set("next", "/approvals/req-abc-123")
	badReq, _ := http.NewRequest(http.MethodPost, hSecure.server.URL+"/login", strings.NewReader(badForm.Encode()))
	badReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badReq.AddCookie(loginCSRFCookie)
	badResp, err := clientSecure.Do(badReq)
	if err != nil {
		t.Fatalf("POST /login invalid token: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for invalid approver token, got %d", badResp.StatusCode)
	}
	if sc := findCookie(badResp.Cookies(), "gw_session"); sc != nil {
		t.Fatalf("did not expect gw_session cookie on failed login, got %+v", sc)
	}

	// Valid Approver Token returns 303 redirect back to /approvals/req-abc-123 and sets Secure HttpOnly SameSite=Lax cookie.
	goodForm := url.Values{}
	goodForm.Set("token", testApproverAliceToken)
	goodForm.Set("csrf_token", loginCSRF)
	goodForm.Set("next", "/approvals/req-abc-123")
	goodReq, _ := http.NewRequest(http.MethodPost, hSecure.server.URL+"/login", strings.NewReader(goodForm.Encode()))
	goodReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodReq.AddCookie(loginCSRFCookie)
	goodResp, err := clientSecure.Do(goodReq)
	if err != nil {
		t.Fatalf("POST /login valid token: %v", err)
	}
	goodResp.Body.Close()
	if goodResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on valid login, got %d", goodResp.StatusCode)
	}
	if loc := goodResp.Header.Get("Location"); loc != "/approvals/req-abc-123" {
		t.Fatalf("expected redirect back to /approvals/req-abc-123, got %q", loc)
	}
	sessCookie := findCookie(goodResp.Cookies(), "gw_session")
	if sessCookie == nil {
		t.Fatalf("expected gw_session cookie on valid login")
	}
	if !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode || !sessCookie.Secure {
		t.Fatalf("expected HttpOnly, SameSite=Lax, Secure session cookie, got %+v", sessCookie)
	}

	// 2. Local HTTP dev mode (CookieSecure=false) omits Secure attribute so plain HTTP cookiejar works.
	hHTTP := newWebHarness(t, false, 12*time.Hour)
	clientHTTP := hHTTP.newBrowserClient(false)
	_, respHTTP := hHTTP.loginClient(t, clientHTTP, testApproverAliceToken, "/approvals/req-xyz")
	respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusSeeOther || respHTTP.Header.Get("Location") != "/approvals/req-xyz" {
		t.Fatalf("unexpected local HTTP login redirect: status=%d loc=%q", respHTTP.StatusCode, respHTTP.Header.Get("Location"))
	}
	httpCookie := findCookie(respHTTP.Cookies(), "gw_session")
	if httpCookie == nil || !httpCookie.HttpOnly || httpCookie.SameSite != http.SameSiteLaxMode || httpCookie.Secure {
		t.Fatalf("expected HttpOnly, SameSite=Lax, Secure=false cookie for local HTTP dev, got %+v", httpCookie)
	}
}

func TestOpenRedirectGuardOnLoginNext(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	maliciousTargets := []string{
		"https://evil.example/steal",
		"http://evil.example/steal",
		"//evil.example/steal",
		`/\evil.example`,
		"javascript:alert(1)",
		"evil.example/approvals",
		"/login",
		"/logout",
	}

	for _, nextTarget := range maliciousTargets {
		t.Run(nextTarget, func(t *testing.T) {
			client := h.newBrowserClient(false)
			_, resp := h.loginClient(t, client, testApproverAliceToken, nextTarget)
			resp.Body.Close()
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("expected 303 redirect, got %d", resp.StatusCode)
			}
			if loc := resp.Header.Get("Location"); loc != "/approvals" {
				t.Fatalf("open redirect guard failed for %q: redirected to %q instead of /approvals", nextTarget, loc)
			}
		})
	}
}

func TestLoginLogoutCSRFAndSessionExpiry(t *testing.T) {
	h := newWebHarness(t, false, 1*time.Hour)
	client := h.newBrowserClient(false)

	// POST /login without CSRF token is rejected with 403 Forbidden.
	noCSRFForm := url.Values{"token": {testApproverAliceToken}}
	resp, err := client.PostForm(h.server.URL+"/login", noCSRFForm)
	if err != nil {
		t.Fatalf("POST /login without CSRF: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /login without CSRF, got %d", resp.StatusCode)
	}

	// Sign in properly.
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on login, got %d", loginResp.StatusCode)
	}

	// Fetch CSRF token from authenticated page (/approvals).
	pageResp, err := client.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatalf("GET /approvals: %v", err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated GET /approvals, got %d", pageResp.StatusCode)
	}
	sessionCSRF := extractCSRFToken(t, string(pageBody))

	// POST /logout without CSRF -> 403 Forbidden.
	badLogout, err := client.PostForm(h.server.URL+"/logout", url.Values{})
	if err != nil {
		t.Fatalf("POST /logout without CSRF: %v", err)
	}
	badLogout.Body.Close()
	if badLogout.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /logout without CSRF, got %d", badLogout.StatusCode)
	}

	// POST /logout with wrong CSRF -> 403 Forbidden.
	wrongLogout, err := client.PostForm(h.server.URL+"/logout", url.Values{"csrf_token": {"invalid-csrf"}})
	if err != nil {
		t.Fatalf("POST /logout with wrong CSRF: %v", err)
	}
	wrongLogout.Body.Close()
	if wrongLogout.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /logout with wrong CSRF, got %d", wrongLogout.StatusCode)
	}

	// POST /logout with valid CSRF -> 303 to /login and session cookie cleared.
	okLogout, err := client.PostForm(h.server.URL+"/logout", url.Values{"csrf_token": {sessionCSRF}})
	if err != nil {
		t.Fatalf("POST /logout with valid CSRF: %v", err)
	}
	okLogout.Body.Close()
	if okLogout.StatusCode != http.StatusSeeOther || okLogout.Header.Get("Location") != "/login" {
		t.Fatalf("expected 303 to /login on logout, got status=%d loc=%q", okLogout.StatusCode, okLogout.Header.Get("Location"))
	}
	cleared := findCookie(okLogout.Cookies(), "gw_session")
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected cleared gw_session cookie with MaxAge<0, got %+v", cleared)
	}

	// Subsequent GET /approvals redirects to /login.
	afterLogout, err := client.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatalf("GET /approvals after logout: %v", err)
	}
	afterLogout.Body.Close()
	if afterLogout.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 after logout, got %d", afterLogout.StatusCode)
	}

	// Tampered session cookie is rejected.
	tamperReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/approvals", nil)
	tamperReq.AddCookie(&http.Cookie{Name: "gw_session", Value: "tampered.signature"})
	tamperResp, err := h.newBrowserClient(false).Do(tamperReq)
	if err != nil {
		t.Fatalf("GET /approvals tampered cookie: %v", err)
	}
	tamperResp.Body.Close()
	if tamperResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 on tampered cookie, got %d", tamperResp.StatusCode)
	}

	// Expired session cookie is rejected once clock advances past SessionTTL.
	expClient := h.newBrowserClient(false)
	_, expLogin := h.loginClient(t, expClient, testApproverAliceToken, "")
	expLogin.Body.Close()
	h.clock.Advance(61 * time.Minute)
	expResp, err := expClient.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatalf("GET /approvals after session expiry: %v", err)
	}
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 after session expiry, got %d", expResp.StatusCode)
	}
}

func TestAdminRESTEndpointsAcceptWebSessionCookieAndCSRF(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	_, agentKey := h.createAgent("rest-session-agent", []string{"prod"})
	reqID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "charges", "list"},
		"reason":      "verify billing webhook",
	})

	client := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()

	// Grab CSRF token from authenticated Web page.
	pageResp, err := client.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatalf("GET /approvals: %v", err)
	}
	pageBody, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	csrfToken := extractCSRFToken(t, string(pageBody))

	// GET /v1/approvals works with Web session cookie.
	listResp, err := client.Get(h.server.URL + "/v1/approvals")
	if err != nil {
		t.Fatalf("GET /v1/approvals with cookie: %v", err)
	}
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /v1/approvals with session cookie, got %d", listResp.StatusCode)
	}

	// POST /v1/approvals/{id}/approve with session cookie but missing CSRF -> 403.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/approvals/"+reqID+"/approve", strings.NewReader(`{"note":"no csrf"}`))
	noCSRFReq.Header.Set("Content-Type", "application/json")
	noCSRFResp, err := client.Do(noCSRFReq)
	if err != nil {
		t.Fatalf("POST approve without CSRF: %v", err)
	}
	noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when POSTing Admin REST endpoint with session cookie and no CSRF, got %d", noCSRFResp.StatusCode)
	}

	// POST /v1/approvals/{id}/approve with session cookie and wrong CSRF -> 403.
	badCSRFReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/approvals/"+reqID+"/approve", strings.NewReader(`{"note":"wrong csrf"}`))
	badCSRFReq.Header.Set("Content-Type", "application/json")
	badCSRFReq.Header.Set("X-CSRF-Token", "bogus-token")
	badCSRFResp, err := client.Do(badCSRFReq)
	if err != nil {
		t.Fatalf("POST approve with wrong CSRF: %v", err)
	}
	badCSRFResp.Body.Close()
	if badCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 with wrong X-CSRF-Token, got %d", badCSRFResp.StatusCode)
	}

	// POST /v1/approvals/{id}/approve with session cookie and valid CSRF -> 200 OK.
	okReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/approvals/"+reqID+"/approve", strings.NewReader(`{"note":"approved via web session"}`))
	okReq.Header.Set("Content-Type", "application/json")
	okReq.Header.Set("X-CSRF-Token", csrfToken)
	okResp, err := client.Do(okReq)
	if err != nil {
		t.Fatalf("POST approve with valid CSRF: %v", err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(okResp.Body)
		t.Fatalf("expected 200 on POST approve with session cookie + CSRF, got %d: %s", okResp.StatusCode, string(raw))
	}
	var approved broker.AccessRequestView
	if err := json.NewDecoder(okResp.Body).Decode(&approved); err != nil {
		t.Fatalf("decode approved view: %v", err)
	}
	if approved.Status != "approved" || approved.ApproverID == nil || *approved.ApproverID != "alice" {
		t.Fatalf("unexpected approved view: %+v", approved)
	}
}

func TestApprovalsQueueRendersPendingRequestsAndHTMXPollingPartial(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	_, agentKey := h.createAgent("billing-agent", []string{"prod"})
	req1ID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "refunds", "create"},
		"reason":      "customer refund #42",
	})

	// Unauthenticated HTMX polling receives 401 + HX-Redirect.
	unauthHTMXReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/approvals", nil)
	unauthHTMXReq.Header.Set("HX-Request", "true")
	unauthHTMXResp, err := h.newBrowserClient(false).Do(unauthHTMXReq)
	if err != nil {
		t.Fatalf("unauthenticated HTMX GET /approvals: %v", err)
	}
	unauthHTMXResp.Body.Close()
	if unauthHTMXResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated HTMX request, got %d", unauthHTMXResp.StatusCode)
	}
	if redir := unauthHTMXResp.Header.Get("HX-Redirect"); redir != "/login?next=%2Fapprovals" {
		t.Fatalf("expected HX-Redirect /login?next=%%2Fapprovals, got %q", redir)
	}

	client := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()

	// Full page GET /approvals renders layout + live-polling HTMX attributes + pending request.
	resp, err := client.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatalf("GET /approvals: %v", err)
	}
	fullBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	fullHTML := string(fullBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for GET /approvals, got %d", resp.StatusCode)
	}
	assertNoExternalCDN(t, fullHTML)
	for _, want := range []string{
		"<!DOCTYPE html>",
		`/static/htmx.min.js`,
		`hx-get="/approvals?status=pending"`,
		`hx-trigger="every `,
		"billing-agent",
		"prod/STRIPE_API_KEY",
		"stripe refunds create",
		"customer refund #42",
		"/approvals/" + req1ID,
		"5m",
	} {
		if !strings.Contains(fullHTML, want) {
			t.Fatalf("expected full /approvals HTML to contain %q, got:\n%s", want, fullHTML)
		}
	}

	// Submit a second Access Request and verify HTMX partial poll returns only the fragment with both requests.
	req2ID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASSWORD"},
		"mode":        "api",
		"action":      "run read-only reconciliation query",
		"reason":      "daily balance check",
	})

	pollReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/approvals?status=pending", nil)
	pollReq.Header.Set("HX-Request", "true")
	pollResp, err := client.Do(pollReq)
	if err != nil {
		t.Fatalf("HTMX GET /approvals: %v", err)
	}
	partialBytes, _ := io.ReadAll(pollResp.Body)
	pollResp.Body.Close()
	partialHTML := string(partialBytes)
	if pollResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for HTMX GET /approvals, got %d", pollResp.StatusCode)
	}
	if strings.Contains(partialHTML, "<!DOCTYPE html>") || strings.Contains(partialHTML, "<html") {
		t.Fatalf("expected HTMX partial without full document wrapper, got:\n%s", partialHTML)
	}
	for _, want := range []string{
		"/approvals/" + req1ID,
		"/approvals/" + req2ID,
		"prod/STRIPE_API_KEY",
		"prod/DB_PASSWORD",
		"run read-only reconciliation query",
	} {
		if !strings.Contains(partialHTML, want) {
			t.Fatalf("expected HTMX /approvals fragment to contain %q, got:\n%s", want, partialHTML)
		}
	}

	// Advance clock past TTL (5m) -> pending queue becomes empty; expired tab lists expired requests.
	h.clock.Advance(6 * time.Minute)
	emptyPollReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/approvals?status=pending", nil)
	emptyPollReq.Header.Set("HX-Request", "true")
	emptyPollResp, err := client.Do(emptyPollReq)
	if err != nil {
		t.Fatalf("HTMX GET /approvals after expiry: %v", err)
	}
	emptyHTMLBytes, _ := io.ReadAll(emptyPollResp.Body)
	emptyPollResp.Body.Close()
	if strings.Contains(string(emptyHTMLBytes), req1ID) || strings.Contains(string(emptyHTMLBytes), req2ID) {
		t.Fatalf("expected expired requests to leave pending queue, got:\n%s", string(emptyHTMLBytes))
	}

	expTabReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/approvals?status=expired", nil)
	expTabReq.Header.Set("HX-Request", "true")
	expTabResp, err := client.Do(expTabReq)
	if err != nil {
		t.Fatalf("HTMX GET /approvals?status=expired: %v", err)
	}
	expTabBytes, _ := io.ReadAll(expTabResp.Body)
	expTabResp.Body.Close()
	if !strings.Contains(string(expTabBytes), req1ID) || !strings.Contains(string(expTabBytes), "expired") {
		t.Fatalf("expected expired tab to show expired request %s, got:\n%s", req1ID, string(expTabBytes))
	}
}

func TestApprovalDetailGETNeverMutatesAndDisplaysFullMetadata(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	agentID, agentKey := h.createAgent("deploy-agent", []string{"prod", "ci"})
	reqID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY", "prod/DB_PASSWORD"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
		"reason":      "verify prod db connectivity",
	})

	// Simulate unauthenticated IM link-preview crawler hitting detail and action URLs via GET.
	crawler := h.newBrowserClient(false)
	for _, path := range []string{
		"/approvals/" + reqID,
		"/approvals/" + reqID + "/approve",
		"/approvals/" + reqID + "/deny",
	} {
		r, err := crawler.Get(h.server.URL + path)
		if err != nil {
			t.Fatalf("crawler GET %s: %v", path, err)
		}
		r.Body.Close()
	}

	// Authenticate as alice and hit GET /approvals/{id} twice.
	client := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()

	var detailHTML string
	for i := 0; i < 2; i++ {
		resp, err := client.Get(h.server.URL + "/approvals/" + reqID)
		if err != nil {
			t.Fatalf("GET /approvals/%s: %v", reqID, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected 200 on GET /approvals/%s, got %d: %s", reqID, resp.StatusCode, string(bodyBytes))
		}
		detailHTML = string(bodyBytes)
	}
	assertNoExternalCDN(t, detailHTML)
	for _, want := range []string{
		"deploy-agent",
		agentID,
		"prod/STRIPE_API_KEY",
		"prod/DB_PASSWORD",
		"psql -c SELECT 1",
		"verify prod db connectivity",
		"127.0.0.1",
		"pending",
		"5m 0s remaining",
		`action="/approvals/` + reqID + `/approve"`,
		`hx-post="/approvals/` + reqID + `/approve"`,
		`action="/approvals/` + reqID + `/deny"`,
		`hx-post="/approvals/` + reqID + `/deny"`,
		`name="csrf_token"`,
	} {
		if !strings.Contains(detailHTML, want) {
			t.Fatalf("expected detail HTML to contain %q, got:\n%s", want, detailHTML)
		}
	}

	// Confirm GET requests never mutated the Access Request state.
	view, err := h.broker.GetApproval(context.Background(), reqID)
	if err != nil {
		t.Fatalf("GetApproval: %v", err)
	}
	if view.Status != "pending" || view.Grant != nil {
		t.Fatalf("expected GET never to mutate state, got status=%s grant=%+v", view.Status, view.Grant)
	}

	// Unknown ID returns 404.
	notFoundResp, err := client.Get(h.server.URL + "/approvals/non-existent-id")
	if err != nil {
		t.Fatalf("GET unknown approval: %v", err)
	}
	notFoundResp.Body.Close()
	if notFoundResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown approval ID, got %d", notFoundResp.StatusCode)
	}
}

func TestApprovalHTMXAndPlainFormApproveDenyCSRFAndConflicts(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	_, agentKey := h.createAgent("ops-agent", []string{"prod"})

	reqApproveID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "events", "list"},
		"reason":      "check webhook delivery",
	})
	reqDenyID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASSWORD"},
		"mode":        "cli",
		"command":     []string{"env"},
		"reason":      "suspicious env dump",
	})
	reqExpireID := h.createAccessRequest(agentKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "api",
		"action":      "fetch invoice summary",
	})

	aliceClient := h.newBrowserClient(false)
	_, aliceLogin := h.loginClient(t, aliceClient, testApproverAliceToken, "")
	aliceLogin.Body.Close()

	bobClient := h.newBrowserClient(false)
	_, bobLogin := h.loginClient(t, bobClient, testApproverBobToken, "")
	bobLogin.Body.Close()

	getCSRF := func(client *http.Client, path string) string {
		r, err := client.Get(h.server.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		return extractCSRFToken(t, string(b))
	}
	aliceCSRF := getCSRF(aliceClient, "/approvals/"+reqApproveID)
	bobCSRF := getCSRF(bobClient, "/approvals/"+reqApproveID)

	// Missing and invalid CSRF tokens are rejected with 403 and do not mutate state.
	for _, tc := range []struct {
		name      string
		path      string
		csrfField string
	}{
		{"approve missing csrf", "/approvals/" + reqApproveID + "/approve", ""},
		{"approve wrong csrf", "/approvals/" + reqApproveID + "/approve", "wrong-csrf"},
		{"deny missing csrf", "/approvals/" + reqDenyID + "/deny", ""},
	} {
		form := url.Values{}
		if tc.csrfField != "" {
			form.Set("csrf_token", tc.csrfField)
		}
		req, _ := http.NewRequest(http.MethodPost, h.server.URL+tc.path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("HX-Request", "true")
		resp, err := aliceClient.Do(req)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d", tc.name, resp.StatusCode)
		}
	}

	// HTMX Approve flow: returns 200 HTML decision fragment and issues real one_shot Grant.
	approveForm := url.Values{"csrf_token": {aliceCSRF}, "note": {"verified command"}}
	approveReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/approvals/"+reqApproveID+"/approve", strings.NewReader(approveForm.Encode()))
	approveReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	approveReq.Header.Set("HX-Request", "true")
	approveReq.Header.Set("X-CSRF-Token", aliceCSRF)
	approveResp, err := aliceClient.Do(approveReq)
	if err != nil {
		t.Fatalf("HTMX POST approve: %v", err)
	}
	approveBytes, _ := io.ReadAll(approveResp.Body)
	approveResp.Body.Close()
	approveHTML := string(approveBytes)
	if approveResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on HTMX approve, got %d: %s", approveResp.StatusCode, approveHTML)
	}
	if strings.Contains(approveHTML, "<!DOCTYPE html>") {
		t.Fatalf("expected partial fragment on HTMX approve, got full document:\n%s", approveHTML)
	}
	for _, want := range []string{"approved", "alice", "verified command", "one_shot"} {
		if !strings.Contains(approveHTML, want) {
			t.Fatalf("expected HTMX approve fragment to contain %q, got:\n%s", want, approveHTML)
		}
	}
	if strings.Contains(approveHTML, "/approve\"") {
		t.Fatalf("did not expect pending approve button after approval:\n%s", approveHTML)
	}

	// Agent redeems the approved Grant to verify end-to-end Broker CAS + Grant issuance.
	redeemReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests/"+reqApproveID+"/redeem", nil)
	redeemReq.Header.Set("Authorization", "Bearer "+agentKey)
	redeemResp, err := http.DefaultClient.Do(redeemReq)
	if err != nil {
		t.Fatalf("redeem approved request: %v", err)
	}
	redeemResp.Body.Close()
	if redeemResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Agent redeem after Web UI approval, got %d", redeemResp.StatusCode)
	}

	// Bob races/attempts HTMX deny on already-decided request -> 409 Conflict HTML fragment.
	raceForm := url.Values{"csrf_token": {bobCSRF}, "note": {"late deny"}}
	raceReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/approvals/"+reqApproveID+"/deny", strings.NewReader(raceForm.Encode()))
	raceReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	raceReq.Header.Set("HX-Request", "true")
	raceResp, err := bobClient.Do(raceReq)
	if err != nil {
		t.Fatalf("HTMX racing deny: %v", err)
	}
	raceBytes, _ := io.ReadAll(raceResp.Body)
	raceResp.Body.Close()
	raceHTML := string(raceBytes)
	if raceResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on already-decided HTMX POST, got %d: %s", raceResp.StatusCode, raceHTML)
	}
	if strings.Contains(raceHTML, "<!DOCTYPE html>") {
		t.Fatalf("expected partial fragment on HTMX 409 conflict, got:\n%s", raceHTML)
	}
	if !strings.Contains(strings.ToLower(raceHTML), "conflict") || !strings.Contains(raceHTML, "consumed") {
		t.Fatalf("expected 409 fragment to describe conflict and current consumed status, got:\n%s", raceHTML)
	}

	// Plain HTML form POST deny (non-HTMX) degrades cleanly via 303 See Other to detail page.
	denyForm := url.Values{"csrf_token": {aliceCSRF}, "note": {"exfiltration command blocked"}}
	denyReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/approvals/"+reqDenyID+"/deny", strings.NewReader(denyForm.Encode()))
	denyReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denyResp, err := aliceClient.Do(denyReq)
	if err != nil {
		t.Fatalf("plain form POST deny: %v", err)
	}
	denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusSeeOther || denyResp.Header.Get("Location") != "/approvals/"+reqDenyID {
		t.Fatalf("expected 303 redirect to /approvals/%s on plain form deny, got status=%d loc=%q", reqDenyID, denyResp.StatusCode, denyResp.Header.Get("Location"))
	}
	afterDenyResp, err := aliceClient.Get(h.server.URL + "/approvals/" + reqDenyID)
	if err != nil {
		t.Fatalf("GET /approvals/%s after deny: %v", reqDenyID, err)
	}
	afterDenyBytes, _ := io.ReadAll(afterDenyResp.Body)
	afterDenyResp.Body.Close()
	for _, want := range []string{"denied", "alice", "exfiltration command blocked"} {
		if !strings.Contains(string(afterDenyBytes), want) {
			t.Fatalf("expected detail page after deny to contain %q, got:\n%s", want, string(afterDenyBytes))
		}
	}

	// Plain HTML form POST approve on already-denied request -> 409 Conflict full page.
	dupPlainForm := url.Values{"csrf_token": {aliceCSRF}}
	dupPlainReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/approvals/"+reqDenyID+"/approve", strings.NewReader(dupPlainForm.Encode()))
	dupPlainReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	dupPlainResp, err := aliceClient.Do(dupPlainReq)
	if err != nil {
		t.Fatalf("plain form conflict approve: %v", err)
	}
	dupPlainBytes, _ := io.ReadAll(dupPlainResp.Body)
	dupPlainResp.Body.Close()
	if dupPlainResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on plain form conflict, got %d", dupPlainResp.StatusCode)
	}
	if !strings.Contains(string(dupPlainBytes), "<!DOCTYPE html>") || !strings.Contains(strings.ToLower(string(dupPlainBytes)), "conflict") {
		t.Fatalf("expected full HTML conflict page on non-HTMX conflict, got:\n%s", string(dupPlainBytes))
	}

	// Expired Access Request returns 409 Conflict on HTMX approve.
	h.clock.Advance(6 * time.Minute)
	expForm := url.Values{"csrf_token": {aliceCSRF}}
	expReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/approvals/"+reqExpireID+"/approve", strings.NewReader(expForm.Encode()))
	expReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	expReq.Header.Set("HX-Request", "true")
	expResp, err := aliceClient.Do(expReq)
	if err != nil {
		t.Fatalf("HTMX approve on expired request: %v", err)
	}
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on approving expired request, got %d: %s", expResp.StatusCode, string(expBytes))
	}
	if !strings.Contains(string(expBytes), "expired") {
		t.Fatalf("expected 409 expired conflict fragment to show expired status, got:\n%s", string(expBytes))
	}
}

func TestAuditViewerFilteringPaginationHTMXAndZeroSecrets(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	_, alphaKey := h.createAgent("alpha-agent", []string{"prod"})
	_, betaKey := h.createAgent("beta-agent", []string{"dev", "prod"})

	// 1. Alpha requests prod/STRIPE_API_KEY -> approved -> redeemed -> completed.
	alphaReqID := h.createAccessRequest(alphaKey, map[string]any{
		"secret_refs": []string{"prod/STRIPE_API_KEY"},
		"mode":        "cli",
		"command":     []string{"stripe", "charges", "list"},
		"reason":      "audit test stripe",
	})
	if _, err := h.broker.ApproveRequest(context.Background(), alphaReqID, "alice", "approved for audit test", "127.0.0.1", broker.ApproveOptions{}); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	redeemReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests/"+alphaReqID+"/redeem", nil)
	redeemReq.Header.Set("Authorization", "Bearer "+alphaKey)
	redeemResp, err := http.DefaultClient.Do(redeemReq)
	if err != nil {
		t.Fatalf("redeem alpha: %v", err)
	}
	redeemResp.Body.Close()
	if redeemResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 redeeming alpha request, got %d", redeemResp.StatusCode)
	}
	compReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests/"+alphaReqID+"/complete", strings.NewReader(`{"exit_code":0,"duration_ms":420}`))
	compReq.Header.Set("Authorization", "Bearer "+alphaKey)
	compReq.Header.Set("Content-Type", "application/json")
	compResp, err := http.DefaultClient.Do(compReq)
	if err != nil {
		t.Fatalf("complete alpha: %v", err)
	}
	compResp.Body.Close()

	h.clock.Advance(10 * time.Second)

	// 2. Beta requests dev/REDIS_URL (auto-approved) and redeems.
	betaAutoID := h.createAccessRequest(betaKey, map[string]any{
		"secret_refs": []string{"dev/REDIS_URL"},
		"mode":        "cli",
		"command":     []string{"redis-cli", "ping"},
	})
	redeemBetaReq, _ := http.NewRequest(http.MethodPost, h.server.URL+"/v1/requests/"+betaAutoID+"/redeem", nil)
	redeemBetaReq.Header.Set("Authorization", "Bearer "+betaKey)
	redeemBetaResp, err := http.DefaultClient.Do(redeemBetaReq)
	if err != nil {
		t.Fatalf("redeem beta: %v", err)
	}
	redeemBetaResp.Body.Close()

	h.clock.Advance(10 * time.Second)

	// 3. Beta requests prod/DB_PASSWORD -> denied by alice.
	betaDenyID := h.createAccessRequest(betaKey, map[string]any{
		"secret_refs": []string{"prod/DB_PASSWORD"},
		"mode":        "cli",
		"command":     []string{"psql", "-c", "SELECT 1"},
	})
	if _, err := h.broker.DenyRequest(context.Background(), betaDenyID, "alice", "denied in audit test", "127.0.0.1", broker.DenyOptions{}); err != nil {
		t.Fatalf("DenyRequest: %v", err)
	}

	client := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()

	assertNoSecretLeak := func(label, htmlBody string) {
		t.Helper()
		for _, secret := range []string{
			"sk_live_SUPER_SECRET_VALUE_99999",
			"pg_live_ULTRA_SECRET_VALUE_88888",
			"redis://dev-secret-token-77777@localhost:6379",
		} {
			if strings.Contains(htmlBody, secret) {
				t.Fatalf("%s leaked plaintext secret %q!", label, secret)
			}
		}
	}

	// Full GET /audit renders filter form, HTMX attributes, audit events, and zero secrets.
	fullResp, err := client.Get(h.server.URL + "/audit")
	if err != nil {
		t.Fatalf("GET /audit: %v", err)
	}
	fullBytes, _ := io.ReadAll(fullResp.Body)
	fullResp.Body.Close()
	fullHTML := string(fullBytes)
	if fullResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for GET /audit, got %d: %s", fullResp.StatusCode, fullHTML)
	}
	assertNoExternalCDN(t, fullHTML)
	assertNoSecretLeak("GET /audit", fullHTML)
	for _, want := range []string{
		"<!DOCTYPE html>",
		`hx-get="/audit"`,
		`hx-target="#audit-results"`,
		`hx-push-url="true"`,
		"grant.redeemed",
		"command.completed",
		"request.denied",
		"prod/STRIPE_API_KEY",
		"dev/REDIS_URL",
		"prod/DB_PASSWORD",
		"420ms",
	} {
		if !strings.Contains(fullHTML, want) {
			t.Fatalf("expected full /audit HTML to contain %q, got:\n%s", want, fullHTML)
		}
	}

	// HTMX filter by agent + event_type returns partial only matching alpha-agent's grant.redeemed.
	filtReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/audit?agent=alpha-agent&event_type=grant.redeemed", nil)
	filtReq.Header.Set("HX-Request", "true")
	filtResp, err := client.Do(filtReq)
	if err != nil {
		t.Fatalf("HTMX filtered GET /audit: %v", err)
	}
	filtBytes, _ := io.ReadAll(filtResp.Body)
	filtResp.Body.Close()
	filtHTML := string(filtBytes)
	if filtResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for filtered HTMX /audit, got %d", filtResp.StatusCode)
	}
	if strings.Contains(filtHTML, "<!DOCTYPE html>") {
		t.Fatalf("expected partial fragment for HTMX /audit, got full page")
	}
	assertNoSecretLeak("HTMX filtered /audit", filtHTML)
	if !strings.Contains(filtHTML, "prod/STRIPE_API_KEY") || !strings.Contains(filtHTML, "grant.redeemed") {
		t.Fatalf("expected filtered audit to contain alpha grant.redeemed for prod/STRIPE_API_KEY, got:\n%s", filtHTML)
	}
	if strings.Contains(filtHTML, "dev/REDIS_URL") || strings.Contains(filtHTML, "request.denied") {
		t.Fatalf("did not expect unrelated events in filtered audit, got:\n%s", filtHTML)
	}

	// HTMX filter by secret_ref glob (prod/*).
	globReq, _ := http.NewRequest(http.MethodGet, h.server.URL+"/audit?secret_ref=prod/*", nil)
	globReq.Header.Set("HX-Request", "true")
	globResp, err := client.Do(globReq)
	if err != nil {
		t.Fatalf("HTMX glob GET /audit: %v", err)
	}
	globBytes, _ := io.ReadAll(globResp.Body)
	globResp.Body.Close()
	globHTML := string(globBytes)
	if !strings.Contains(globHTML, "prod/STRIPE_API_KEY") || !strings.Contains(globHTML, "prod/DB_PASSWORD") {
		t.Fatalf("expected prod/* glob audit filter to include prod secrets, got:\n%s", globHTML)
	}
	if strings.Contains(globHTML, "dev/REDIS_URL") {
		t.Fatalf("did not expect dev/REDIS_URL in prod/* audit filter, got:\n%s", globHTML)
	}

	// HTMX pagination: limit=2&offset=0 has Next link (offset=2), limit=2&offset=2 has Previous link (offset=0).
	page1Req, _ := http.NewRequest(http.MethodGet, h.server.URL+"/audit?limit=2&offset=0", nil)
	page1Req.Header.Set("HX-Request", "true")
	page1Resp, err := client.Do(page1Req)
	if err != nil {
		t.Fatalf("HTMX /audit page 1: %v", err)
	}
	page1Bytes, _ := io.ReadAll(page1Resp.Body)
	page1Resp.Body.Close()
	page1HTML := string(page1Bytes)
	if !strings.Contains(page1HTML, "offset=2") || !strings.Contains(page1HTML, `hx-target="#audit-results"`) {
		t.Fatalf("expected page 1 to include HTMX Next pagination link to offset=2, got:\n%s", page1HTML)
	}

	page2Req, _ := http.NewRequest(http.MethodGet, h.server.URL+"/audit?limit=2&offset=2", nil)
	page2Req.Header.Set("HX-Request", "true")
	page2Resp, err := client.Do(page2Req)
	if err != nil {
		t.Fatalf("HTMX /audit page 2: %v", err)
	}
	page2Bytes, _ := io.ReadAll(page2Resp.Body)
	page2Resp.Body.Close()
	page2HTML := string(page2Bytes)
	if !strings.Contains(page2HTML, "offset=0") {
		t.Fatalf("expected page 2 to include Previous pagination link to offset=0, got:\n%s", page2HTML)
	}

	// Verify approvals list and detail views also leak zero secret values.
	for _, p := range []string{"/approvals?status=all", "/approvals/" + alphaReqID} {
		r, err := client.Get(h.server.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		b, _ := io.ReadAll(r.Body)
		r.Body.Close()
		assertNoSecretLeak("GET "+p, string(b))
	}
}

func TestHTMXConfigSwaps400And409AndAuditInvalidTimeRendersErrorPartial(t *testing.T) {
	h := newWebHarness(t, false, 12*time.Hour)
	client := h.newBrowserClient(false)
	_, loginResp := h.loginClient(t, client, testApproverAliceToken, "")
	loginResp.Body.Close()

	// Full page layout must configure HTMX responseHandling to swap 400 and 409 before the [45].. fallback rule.
	pageResp, err := client.Get(h.server.URL + "/audit")
	if err != nil {
		t.Fatalf("GET /audit: %v", err)
	}
	pageBytes, _ := io.ReadAll(pageResp.Body)
	pageResp.Body.Close()
	pageHTML := string(pageBytes)
	if pageResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on GET /audit, got %d", pageResp.StatusCode)
	}

	idx400 := strings.Index(pageHTML, `{"code":"400","swap":true}`)
	idx409 := strings.Index(pageHTML, `{"code":"409","swap":true}`)
	idx45 := strings.Index(pageHTML, `{"code":"[45]..","swap":false,"error":true}`)
	if idx400 < 0 {
		t.Fatalf("expected layout htmx-config to allow 400 swap, got:\n%s", pageHTML)
	}
	if idx409 < 0 {
		t.Fatalf("expected layout htmx-config to allow 409 swap, got:\n%s", pageHTML)
	}
	if idx45 < 0 || idx400 >= idx45 || idx409 >= idx45 {
		t.Fatalf("expected 400 and 409 swap rules before [45].. fallback rule (400=%d 409=%d [45]..=%d)", idx400, idx409, idx45)
	}

	// HTMX GET /audit with invalid from/to returns HTTP 400 partial containing FilterError.
	for _, tc := range []struct {
		query   string
		wantErr string
	}{
		{"from=not-a-timestamp", "invalid from time"},
		{"to=still-bad", "invalid to time"},
	} {
		req, _ := http.NewRequest(http.MethodGet, h.server.URL+"/audit?"+tc.query, nil)
		req.Header.Set("HX-Request", "true")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("HTMX GET /audit?%s: %v", tc.query, err)
		}
		bodyBytes, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		body := string(bodyBytes)
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 400 for /audit?%s, got %d: %s", tc.query, resp.StatusCode, body)
		}
		if strings.Contains(body, "<!DOCTYPE html>") {
			t.Fatalf("expected partial fragment for HTMX /audit?%s, got full page", tc.query)
		}
		if !strings.Contains(body, tc.wantErr) {
			t.Fatalf("expected FilterError %q in /audit?%s partial, got:\n%s", tc.wantErr, tc.query, body)
		}
	}
}
