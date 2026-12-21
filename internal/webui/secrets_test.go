package webui_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/api"
	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/config"
	"github.com/goatwarden/goatwarden/internal/provider/local"
	"github.com/goatwarden/goatwarden/internal/store/entstore"
	"github.com/goatwarden/goatwarden/internal/webui"
)

func newLocalWebHarness(t *testing.T) *webHarness {
	t.Helper()
	ctx := context.Background()
	st, err := entstore.OpenSQLite(ctx, filepath.Join(t.TempDir(), "approvals.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := clock.NewFake(time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC))
	p, err := local.Open(ctx, local.Options{Path: filepath.Join(t.TempDir(), "secrets.db"), Key: bytes.Repeat([]byte{7}, 32), Namespaces: []string{"dev", "prod"}, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))
	svc, err := broker.New(broker.Options{Store: st, Provider: p, Namespaces: []string{"dev", "prod"}, Clock: clk, Logger: logger, Approvers: []config.ApproverConfig{{ID: "alice", Token: testApproverAliceToken}}})
	if err != nil {
		t.Fatal(err)
	}
	server, err := api.New(svc, api.Options{Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	secure := false
	if err := webui.Register(server, webui.Options{SessionSecret: testSessionSecret, CookieSecure: &secure, Logger: logger}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(server.Handler())
	t.Cleanup(srv.Close)
	return &webHarness{t: t, server: srv, broker: svc, clock: clk}
}

func secretsLogin(t *testing.T, h *webHarness) (*http.Client, string) {
	t.Helper()
	client := h.newBrowserClient(false)
	_, response := h.loginClient(t, client, testApproverAliceToken, "/secrets")
	response.Body.Close()
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("login status=%d", response.StatusCode)
	}
	page, err := client.Get(h.server.URL + "/secrets")
	if err != nil {
		t.Fatal(err)
	}
	body := secretsBody(t, page, http.StatusOK)
	return client, extractCSRFToken(t, body)
}

func secretsBody(t *testing.T, response *http.Response, status int, absent ...string) string {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		t.Fatalf("status=%d want=%d body=%s", response.StatusCode, status, body)
	}
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("cache policy=%q", response.Header.Get("Cache-Control"))
	}
	for _, value := range absent {
		if strings.Contains(string(body), value) {
			t.Fatalf("response contains sensitive input %q", value)
		}
	}
	return string(body)
}

func secretPost(t *testing.T, h *webHarness, client *http.Client, route string, fields url.Values, jsonResponse bool) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+route, strings.NewReader(fields.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("HX-Request", "true")
	req.Header.Set("X-Goatwarden-Source", "forged-source")
	if jsonResponse {
		req.Header.Set("Accept", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func secretImport(t *testing.T, h *webHarness, client *http.Client, route, csrf, format, payload string) *http.Response {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("csrf_token", csrf)
	_ = writer.WriteField("format", format)
	_ = writer.WriteField("namespace", "dev")
	file, _ := writer.CreateFormFile("file", "secrets."+format)
	_, _ = io.WriteString(file, payload)
	_ = writer.Close()
	req, _ := http.NewRequest(http.MethodPost, h.server.URL+route, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	req.Header.Set("HX-Request", "true")
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return response
}

func TestRejectedSecretUploadsDoNotCreatePlaintextTemporaryFiles(t *testing.T) {
	h := newLocalWebHarness(t)
	client, csrf := secretsLogin(t, h)
	privateTmp := t.TempDir()
	t.Setenv("TMPDIR", privateTmp)
	for _, test := range []struct {
		size   int
		token  string
		status int
	}{
		{2 << 20, csrf, http.StatusBadRequest},
		{3 << 20, "invalid-csrf", http.StatusForbidden},
		{9 << 20, csrf, http.StatusForbidden},
	} {
		response := secretImport(t, h, client, "/secrets/import/preview", test.token, "env", strings.Repeat("temporary-plaintext-marker", test.size/26+1))
		secretsBody(t, response, test.status, "temporary-plaintext-marker")
		files, err := os.ReadDir(privateTmp)
		if err != nil {
			t.Fatal(err)
		}
		if len(files) != 0 {
			t.Fatalf("rejected upload created temporary files: %v", files)
		}
	}
}

func TestLocalSecretsWebSessionCSRFAndSafeAudit(t *testing.T) {
	h := newLocalWebHarness(t)
	anonymous := h.newBrowserClient(false)
	response, err := anonymous.Get(h.server.URL + "/secrets/edit?ref=unsafe-input-marker")
	if err != nil {
		t.Fatal(err)
	}
	secretsBody(t, response, http.StatusSeeOther, "unsafe-input-marker")
	if strings.Contains(response.Header.Get("Location"), "unsafe-input-marker") {
		t.Fatal("redirect contains rejected reference")
	}
	response = secretPost(t, h, anonymous, "/secrets/save", url.Values{"value": {"body-secret-marker"}}, false)
	secretsBody(t, response, http.StatusUnauthorized, "body-secret-marker")
	client, _ := secretsLogin(t, h)
	response = secretPost(t, h, client, "/secrets/save", url.Values{"value": {"csrf-secret-marker"}, "csrf_token": {"wrong"}}, false)
	secretsBody(t, response, http.StatusForbidden, "csrf-secret-marker")
	for _, route := range []string{"/secrets/new", "/secrets/import", "/secrets/edit?ref=invalid-input-marker", "/secrets/delete?ref=invalid-input-marker"} {
		response, err = client.Get(h.server.URL + route)
		if err != nil {
			t.Fatal(err)
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("route %s missing no-store", route)
		}
		response.Body.Close()
	}
	response, err = client.Get(h.server.URL + "/secrets?q=" + url.QueryEscape("rejected-query-marker\n"))
	if err != nil {
		t.Fatal(err)
	}
	secretsBody(t, response, http.StatusBadRequest, "rejected-query-marker")
	response, err = client.Get(h.server.URL + "/secrets/not-a-route")
	if err != nil {
		t.Fatal(err)
	}
	secretsBody(t, response, http.StatusNotFound)
	audit, err := h.broker.QueryAuditEvents(context.Background(), broker.AuditFilter{EventType: "secret.access_rejected", Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(audit.Events) != 3 {
		t.Fatalf("rejection count=%d want=3", len(audit.Events))
	}
	for _, event := range audit.Events {
		if event.Metadata["source"] != "web" {
			t.Fatalf("source=%v", event.Metadata["source"])
		}
		encoded, _ := json.Marshal(event)
		for _, value := range []string{"unsafe-input-marker", "body-secret-marker", "csrf-secret-marker", "forged-source"} {
			if bytes.Contains(encoded, []byte(value)) {
				t.Fatalf("audit contains submitted data %s", value)
			}
		}
	}
}

func TestLocalSecretsWebCRUDRevealTOTPAndMetadataOnly(t *testing.T) {
	h := newLocalWebHarness(t)
	client, csrf := secretsLogin(t, h)
	const initial = "ordinary-secret-web-marker"
	fields := url.Values{"csrf_token": {csrf}, "namespace": {"dev"}, "key": {"API_KEY"}, "kind": {"secret"}, "value": {initial}, "expected_version": {"0"}}
	response := secretPost(t, h, client, "/secrets/save", fields, false)
	secretsBody(t, response, http.StatusNoContent, initial)
	if response.Header.Get("HX-Redirect") != "/secrets/edit?ref=dev%2FAPI_KEY" {
		t.Fatalf("redirect=%q", response.Header.Get("HX-Redirect"))
	}
	for _, route := range []string{"/secrets", "/secrets?namespace=dev&q=API", "/secrets/edit?ref=dev%2FAPI_KEY", "/secrets/delete?ref=dev%2FAPI_KEY"} {
		response, err := client.Get(h.server.URL + route)
		if err != nil {
			t.Fatal(err)
		}
		body := secretsBody(t, response, http.StatusOK, initial)
		if !strings.Contains(body, "dev/API_KEY") {
			t.Fatalf("metadata missing for %s", route)
		}
		if route == "/secrets/edit?ref=dev%2FAPI_KEY" && !strings.Contains(body, `name="expected_version" value="1"`) {
			t.Fatal("edit did not retain version")
		}
	}
	fields = url.Values{"csrf_token": {csrf}, "secret_ref": {"dev/API_KEY"}, "kind": {"secret"}, "value": {"replacement-secret-marker"}, "expected_version": {"1"}}
	secretsBody(t, secretPost(t, h, client, "/secrets/save", fields, false), http.StatusNoContent, initial, "replacement-secret-marker")
	fields.Set("value", "conflicting-secret-marker")
	secretsBody(t, secretPost(t, h, client, "/secrets/save", fields, false), http.StatusConflict, initial, "replacement-secret-marker", "conflicting-secret-marker")
	for _, purpose := range []string{"view", "copy"} {
		response = secretPost(t, h, client, "/secrets/reveal", url.Values{"csrf_token": {csrf}, "secret_ref": {"dev/API_KEY"}, "purpose": {purpose}}, true)
		body := secretsBody(t, response, http.StatusOK)
		var result struct {
			local.RevealResult
			Purpose string `json:"purpose"`
		}
		if err := json.Unmarshal([]byte(body), &result); err != nil {
			t.Fatal(err)
		}
		if result.Value != "replacement-secret-marker" || result.Purpose != purpose || result.Version != 2 {
			t.Fatalf("unexpected reveal %s", body)
		}
	}
	const seed = "JBSWY3DPEHPK3PXP"
	fields = url.Values{"csrf_token": {csrf}, "namespace": {"dev"}, "key": {"AUTH_CODE"}, "kind": {"totp"}, "value": {seed}, "expected_version": {"0"}}
	secretsBody(t, secretPost(t, h, client, "/secrets/save", fields, false), http.StatusNoContent, seed)
	response = secretPost(t, h, client, "/secrets/reveal", url.Values{"csrf_token": {csrf}, "secret_ref": {"dev/AUTH_CODE"}, "purpose": {"view"}}, true)
	body := secretsBody(t, response, http.StatusOK, seed)
	var result local.RevealResult
	if err := json.Unmarshal([]byte(body), &result); err != nil {
		t.Fatal(err)
	}
	if len(result.Code) != 6 || result.ValidUntil == nil || result.Value != "" {
		t.Fatalf("TOTP response=%s", body)
	}
	fields = url.Values{"csrf_token": {csrf}, "secret_ref": {"dev/API_KEY"}, "expected_version": {"2"}}
	secretsBody(t, secretPost(t, h, client, "/secrets/delete", fields, false), http.StatusBadRequest, "replacement-secret-marker")
	fields.Set("confirm", "delete")
	fields.Set("expected_version", "1")
	secretsBody(t, secretPost(t, h, client, "/secrets/delete", fields, false), http.StatusConflict, "replacement-secret-marker")
	fields.Set("expected_version", "2")
	secretsBody(t, secretPost(t, h, client, "/secrets/delete", fields, false), http.StatusNoContent, "replacement-secret-marker")
	response, err := client.Get(h.server.URL + "/secrets/edit?ref=dev%2FAPI_KEY")
	if err != nil {
		t.Fatal(err)
	}
	secretsBody(t, response, http.StatusNotFound, "replacement-secret-marker")
	audit, err := h.broker.QueryAuditEvents(context.Background(), broker.AuditFilter{Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	encoded, _ := json.Marshal(audit)
	for _, value := range []string{initial, "replacement-secret-marker", "conflicting-secret-marker", seed, result.Code} {
		if bytes.Contains(encoded, []byte(value)) {
			t.Fatalf("audit contains secret %q", value)
		}
	}
}

func TestLocalSecretsWebImportPreviewApplyAndAtomicFailure(t *testing.T) {
	h := newLocalWebHarness(t)
	client, csrf := secretsLogin(t, h)
	const payload = `{"entries":[{"secret_ref":"dev/IMPORTED","kind":"secret","value":"import-secret-marker","expected_version":0}]}`
	body := secretsBody(t, secretImport(t, h, client, "/secrets/import/preview", csrf, "json", payload), http.StatusOK, "import-secret-marker")
	if !strings.Contains(body, "Import preview") || !strings.Contains(body, "1 created") || !strings.Contains(body, "No secret changes were made") {
		t.Fatalf("preview=%s", body)
	}
	response, err := client.Get(h.server.URL + "/secrets")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(secretsBody(t, response, http.StatusOK), "dev/IMPORTED") {
		t.Fatal("preview wrote secret")
	}
	body = secretsBody(t, secretImport(t, h, client, "/secrets/import", csrf, "json", payload), http.StatusOK, "import-secret-marker")
	if !strings.Contains(body, "Import applied") || !strings.Contains(body, "1 created") {
		t.Fatalf("apply=%s", body)
	}
	const unchanged = `{"entries":[{"secret_ref":"dev/IMPORTED","kind":"secret","value":"import-secret-marker"}]}`
	body = secretsBody(t, secretImport(t, h, client, "/secrets/import", csrf, "json", unchanged), http.StatusOK, "import-secret-marker")
	if !strings.Contains(body, "1 unchanged") {
		t.Fatalf("unchanged=%s", body)
	}
	const conflict = `{"entries":[{"secret_ref":"dev/NOT_WRITTEN","kind":"secret","value":"atomic-secret-marker"},{"secret_ref":"dev/IMPORTED","kind":"secret","value":"conflict-import-marker","expected_version":0}]}`
	secretsBody(t, secretImport(t, h, client, "/secrets/import", csrf, "json", conflict), http.StatusConflict, "atomic-secret-marker", "conflict-import-marker")
	response, err = client.Get(h.server.URL + "/secrets")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(secretsBody(t, response, http.StatusOK), "dev/NOT_WRITTEN") {
		t.Fatal("failed batch partially committed")
	}
	secretsBody(t, secretImport(t, h, client, "/secrets/import/preview", csrf, "env", "ENV_KEY=env-secret-marker\n"), http.StatusOK, "env-secret-marker")
	secretsBody(t, secretImport(t, h, client, "/secrets/import", csrf, "env", "ENV_KEY=env-secret-marker\n"), http.StatusOK, "env-secret-marker")
	secretsBody(t, secretImport(t, h, client, "/secrets/import", csrf, "json", `{"entries":[{"secret_ref":"raw-body-marker"`), http.StatusBadRequest, "raw-body-marker")
	response, err = client.Get(h.server.URL + "/audit")
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	auditBody, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusOK {
		t.Fatalf("audit status=%d", response.StatusCode)
	}
	for _, expected := range []string{"secret.import_preview", "secret.imported", "secret.import_entry", "source=web", "version=1"} {
		if !bytes.Contains(auditBody, []byte(expected)) {
			t.Fatalf("audit missing %s", expected)
		}
	}
	for _, absent := range []string{"import-secret-marker", "env-secret-marker", "raw-body-marker"} {
		if bytes.Contains(auditBody, []byte(absent)) {
			t.Fatalf("audit leaks %s", absent)
		}
	}
}

func TestSecretsUnavailableForOtherProviders(t *testing.T) {
	h := newWebHarness(t, false, time.Hour)
	client := h.newBrowserClient(false)
	_, response := h.loginClient(t, client, testApproverAliceToken, "/approvals")
	response.Body.Close()
	response, err := client.Get(h.server.URL + "/approvals")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(response.Body)
	response.Body.Close()
	if bytes.Contains(body, []byte(`href="/secrets"`)) {
		t.Fatal("nonlocal provider exposes Secrets navigation")
	}
	response, err = client.Get(h.server.URL + "/secrets")
	if err != nil {
		t.Fatal(err)
	}
	secretsBody(t, response, http.StatusNotFound)
}
