package notifier_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
	"github.com/goatwarden/goatwarden/internal/notifier"
)

func TestFeishuNotifierSendsSignedInteractiveCardWithDeterministicTimestamp(t *testing.T) {
	var (
		gotMethod string
		gotBody   []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"success"}`))
	}))
	defer srv.Close()

	fixedTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	clk := clock.NewFake(fixedTime)
	secret := "feishu_test_secret_123"

	n, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		WebhookURL: srv.URL,
		Secret:     secret,
		Clock:      clk,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier: %v", err)
	}
	if n.Name() != "feishu" {
		t.Fatalf("Name() = %q, want feishu", n.Name())
	}

	req := samplePendingRequest()
	if err := n.Notify(context.Background(), req); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if gotMethod != http.MethodPost {
		t.Fatalf("method = %q, want POST", gotMethod)
	}

	var envelope struct {
		Timestamp string          `json:"timestamp"`
		Sign      string          `json:"sign"`
		MsgType   string          `json:"msg_type"`
		Card      json.RawMessage `json:"card"`
	}
	if err := json.Unmarshal(gotBody, &envelope); err != nil {
		t.Fatalf("unmarshal feishu body: %v", err)
	}

	// 2026-12-01T10:00:00Z -> Unix timestamp 1796119200.
	const wantTimestamp = "1796119200"
	if envelope.Timestamp != wantTimestamp {
		t.Fatalf("timestamp = %q, want %q", envelope.Timestamp, wantTimestamp)
	}

	// Independent verification of Feishu custom bot HMAC-SHA256 signing spec:
	// HMAC-SHA256(key = "<unix_seconds>\n<secret>", msg = "") encoded as standard Base64.
	mac := hmac.New(sha256.New, []byte(wantTimestamp+"\n"+secret))
	wantSign := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if envelope.Sign != wantSign {
		t.Fatalf("sign = %q, want %q", envelope.Sign, wantSign)
	}

	if envelope.MsgType != "interactive" {
		t.Fatalf("msg_type = %q, want interactive", envelope.MsgType)
	}

	cardStr := string(envelope.Card)
	for _, want := range []string{
		"Goatwarden Approval Required",
		"deploy-agent",
		"prod/STRIPE_API_KEY",
		"prod/DB_PASS",
		"psql -h db.internal",
		"Run prod schema check",
		"req-12345",
		"2026-12-01T10:05:00Z",
		"https://gw.example.com/approvals/req-12345",
	} {
		if !strings.Contains(cardStr, want) {
			t.Fatalf("feishu card missing %q:\n%s", want, cardStr)
		}
	}
}

func TestFeishuNotifierUnsignedAndHandlesAPIAndHTTPErrors(t *testing.T) {
	var rawUnsigned map[string]any

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/unsigned":
			_ = json.NewDecoder(r.Body).Decode(&rawUnsigned)
			_, _ = w.Write([]byte(`{"StatusCode":0,"StatusMessage":"success"}`))
		case "/sign-error":
			// Feishu often returns HTTP 200 with a non-zero code on signature mismatch.
			_, _ = w.Write([]byte(`{"code":19021,"msg":"sign match fail"}`))
		case "/http-error":
			http.Error(w, "internal error", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	unsigned, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		WebhookURL: srv.URL + "/unsigned",
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier unsigned: %v", err)
	}
	if err := unsigned.Notify(context.Background(), samplePendingRequest()); err != nil {
		t.Fatalf("Notify unsigned: %v", err)
	}
	if _, hasTS := rawUnsigned["timestamp"]; hasTS {
		t.Fatalf("expected timestamp omitted when secret is empty, got %v", rawUnsigned["timestamp"])
	}
	if _, hasSign := rawUnsigned["sign"]; hasSign {
		t.Fatalf("expected sign omitted when secret is empty, got %v", rawUnsigned["sign"])
	}

	signErrNotifier, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		WebhookURL: srv.URL + "/sign-error",
		Secret:     "wrong-secret",
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier sign-error: %v", err)
	}
	if err := signErrNotifier.Notify(context.Background(), samplePendingRequest()); err == nil {
		t.Fatalf("expected error on Feishu non-zero code 19021")
	}

	httpErrNotifier, err := notifier.NewFeishuNotifier(notifier.FeishuOptions{
		WebhookURL: srv.URL + "/http-error",
	})
	if err != nil {
		t.Fatalf("NewFeishuNotifier http-error: %v", err)
	}
	if err := httpErrNotifier.Notify(context.Background(), samplePendingRequest()); err == nil {
		t.Fatalf("expected error on HTTP 500")
	}
}
