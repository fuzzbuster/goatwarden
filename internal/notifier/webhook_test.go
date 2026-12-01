package notifier_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/notifier"
)

func samplePendingRequest() notifier.PendingRequest {
	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	return notifier.PendingRequest{
		RequestID:   "req-12345",
		AgentID:     "agent-abc",
		AgentName:   "deploy-agent",
		AgentTags:   []string{"ops", "prod"},
		SecretRefs:  []string{"prod/STRIPE_API_KEY", "prod/DB_PASS"},
		Mode:        "cli",
		Command:     []string{"psql", "-h", "db.internal", "-c", "SELECT 1 < 2 && true"},
		Reason:      "Run prod schema check",
		ClientIP:    "10.0.0.42",
		ApprovalURL: "https://gw.example.com/approvals/req-12345",
		ExpiresAt:   created.Add(5 * time.Minute),
		CreatedAt:   created,
	}
}

func TestWebhookNotifierDeliversSignedJSONPayload(t *testing.T) {
	var (
		gotMethod    string
		gotContent   string
		gotEventHdr  string
		gotSigHdr    string
		gotCustomHdr string
		gotRawBody   []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotContent = r.Header.Get("Content-Type")
		gotEventHdr = r.Header.Get("X-Goatwarden-Event")
		gotSigHdr = r.Header.Get("X-Goatwarden-Signature-256")
		gotCustomHdr = r.Header.Get("X-Env")
		var err error
		gotRawBody, err = io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	secret := "whsec_test_signing_key"
	n, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:   "ops-webhook",
		URL:    srv.URL,
		Secret: secret,
		Headers: map[string]string{
			"X-Env": "staging",
		},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	if n.Name() != "ops-webhook" {
		t.Fatalf("Name() = %q, want ops-webhook", n.Name())
	}

	req := samplePendingRequest()
	if err := n.Notify(context.Background(), req); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}
	if !strings.HasPrefix(gotContent, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", gotContent)
	}
	if gotEventHdr != "access_request.pending" {
		t.Fatalf("X-Goatwarden-Event = %q, want access_request.pending", gotEventHdr)
	}
	if gotCustomHdr != "staging" {
		t.Fatalf("X-Env = %q, want staging", gotCustomHdr)
	}

	// Independently verify HMAC-SHA256 over the exact transmitted bytes.
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotRawBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSigHdr != wantSig {
		t.Fatalf("X-Goatwarden-Signature-256 = %q, want %q", gotSigHdr, wantSig)
	}

	var payload struct {
		Event       string   `json:"event"`
		RequestID   string   `json:"request_id"`
		AgentID     string   `json:"agent_id"`
		AgentName   string   `json:"agent_name"`
		AgentTags   []string `json:"agent_tags"`
		SecretRefs  []string `json:"secret_refs"`
		Mode        string   `json:"mode"`
		Command     []string `json:"command"`
		Action      string   `json:"action"`
		Reason      string   `json:"reason"`
		ClientIP    string   `json:"client_ip"`
		ApprovalURL string   `json:"approval_url"`
		ExpiresAt   string   `json:"expires_at"`
		CreatedAt   string   `json:"created_at"`
	}
	if err := json.Unmarshal(gotRawBody, &payload); err != nil {
		t.Fatalf("unmarshal webhook body: %v", err)
	}
	if payload.Event != "access_request.pending" {
		t.Fatalf("payload.event = %q", payload.Event)
	}
	if payload.RequestID != req.RequestID || payload.AgentID != req.AgentID || payload.AgentName != req.AgentName {
		t.Fatalf("unexpected identity fields: %+v", payload)
	}
	if !slices.Equal(payload.AgentTags, req.AgentTags) {
		t.Fatalf("agent_tags = %v, want %v", payload.AgentTags, req.AgentTags)
	}
	if !slices.Equal(payload.SecretRefs, req.SecretRefs) {
		t.Fatalf("secret_refs = %v, want %v", payload.SecretRefs, req.SecretRefs)
	}
	if payload.Mode != "cli" || !slices.Equal(payload.Command, req.Command) {
		t.Fatalf("unexpected mode/command: %+v", payload)
	}
	if payload.Reason != req.Reason || payload.ClientIP != req.ClientIP {
		t.Fatalf("unexpected reason/client_ip: %+v", payload)
	}
	if payload.ApprovalURL != req.ApprovalURL {
		t.Fatalf("approval_url = %q, want %q", payload.ApprovalURL, req.ApprovalURL)
	}
	if payload.ExpiresAt != "2026-12-01T10:05:00Z" || payload.CreatedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("unexpected timestamps: expires_at=%q created_at=%q", payload.ExpiresAt, payload.CreatedAt)
	}
}

func TestWebhookNotifierOmitsSignatureWithoutSecretAndReportsErrors(t *testing.T) {
	var gotSig string
	releaseSlow := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Goatwarden-Signature-256")
		if r.URL.Path == "/fail" {
			http.Error(w, "downstream down", http.StatusBadGateway)
			return
		}
		if r.URL.Path == "/slow" {
			select {
			case <-releaseSlow:
			case <-r.Context().Done():
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(func() {
		close(releaseSlow)
		srv.Close()
	})

	okNotifier, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{URL: srv.URL + "/ok"})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}
	apiReq := notifier.PendingRequest{
		RequestID:   "req-api-1",
		AgentID:     "agent-api",
		AgentName:   "billing-agent",
		SecretRefs:  []string{"prod/STRIPE_API_KEY"},
		Mode:        "api",
		Action:      "Sync Stripe invoices",
		ApprovalURL: "https://gw.example.com/approvals/req-api-1",
		ExpiresAt:   time.Date(2026, 12, 1, 10, 5, 0, 0, time.UTC),
		CreatedAt:   time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
	}
	if err := okNotifier.Notify(context.Background(), apiReq); err != nil {
		t.Fatalf("Notify ok: %v", err)
	}
	if gotSig != "" {
		t.Fatalf("expected empty signature header when no secret configured, got %q", gotSig)
	}

	failNotifier, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{URL: srv.URL + "/fail"})
	if err != nil {
		t.Fatalf("NewWebhookNotifier fail: %v", err)
	}
	if err := failNotifier.Notify(context.Background(), apiReq); err == nil {
		t.Fatalf("expected error on HTTP 502 response")
	}

	slowNotifier, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		URL:     srv.URL + "/slow",
		Timeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier slow: %v", err)
	}
	start := time.Now()
	if err := slowNotifier.Notify(context.Background(), apiReq); err == nil {
		t.Fatalf("expected timeout error from slow webhook")
	}
	if elapsed := time.Since(start); elapsed > 1*time.Second {
		t.Fatalf("slow webhook did not honor bounded timeout, took %s", elapsed)
	}
}
