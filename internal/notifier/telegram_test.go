package notifier_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/notifier"
)

func TestTelegramNotifierSendsFormattedAlertToAllConfiguredChats(t *testing.T) {
	type telegramPayload struct {
		ChatID                string `json:"chat_id"`
		Text                  string `json:"text"`
		ParseMode             string `json:"parse_mode"`
		DisableWebPagePreview bool   `json:"disable_web_page_preview"`
	}

	var (
		mu       sync.Mutex
		paths    []string
		payloads []telegramPayload
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body telegramPayload
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		mu.Lock()
		paths = append(paths, r.URL.Path)
		payloads = append(payloads, body)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"result":{"message_id":42}}`))
	}))
	defer srv.Close()

	n, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
		BotToken:   "123456:TEST_TOKEN_XYZ",
		ChatIDs:    []string{"10001", "-20002"},
		APIBaseURL: srv.URL,
		Timeout:    2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier: %v", err)
	}
	if n.Name() != "telegram" {
		t.Fatalf("Name() = %q, want telegram", n.Name())
	}

	req := samplePendingRequest()
	if err := n.Notify(context.Background(), req); err != nil {
		t.Fatalf("Notify: %v", err)
	}

	if len(paths) != 2 || len(payloads) != 2 {
		t.Fatalf("expected 2 telegram messages, got paths=%d payloads=%d", len(paths), len(payloads))
	}
	for i, p := range paths {
		if p != "/bot123456:TEST_TOKEN_XYZ/sendMessage" {
			t.Fatalf("call %d path = %q, want /bot123456:TEST_TOKEN_XYZ/sendMessage", i, p)
		}
	}

	if payloads[0].ChatID != "10001" || payloads[1].ChatID != "-20002" {
		t.Fatalf("unexpected chat_ids: %+v", payloads)
	}

	msg := payloads[0]
	if msg.ParseMode != "HTML" {
		t.Fatalf("parse_mode = %q, want HTML", msg.ParseMode)
	}
	if !msg.DisableWebPagePreview {
		t.Fatalf("expected disable_web_page_preview=true")
	}
	for _, want := range []string{
		"deploy-agent",
		"prod/STRIPE_API_KEY",
		"prod/DB_PASS",
		"SELECT 1 &lt; 2 &amp;&amp; true",
		"Run prod schema check",
		"req-12345",
		"2026-12-01T10:05:00Z",
		"https://gw.example.com/approvals/req-12345",
	} {
		if !strings.Contains(msg.Text, want) {
			t.Fatalf("telegram text missing %q:\n%s", want, msg.Text)
		}
	}
}

func TestTelegramNotifierReportsPartialFailuresAndRedactsToken(t *testing.T) {
	var (
		mu       sync.Mutex
		attempts []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			ChatID string `json:"chat_id"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		attempts = append(attempts, body.ChatID)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if body.ChatID == "bad-chat" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"ok":false,"description":"Bad Request: chat not found"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	token := "999999:SUPER_SECRET_BOT_TOKEN"
	n, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
		BotToken:   token,
		ChatIDs:    []string{"bad-chat", "good-chat"},
		APIBaseURL: srv.URL,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier: %v", err)
	}

	err = n.Notify(context.Background(), samplePendingRequest())
	if err == nil {
		t.Fatalf("expected error when one chat_id fails")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("error leaked telegram bot token: %v", err)
	}
	if len(attempts) != 2 {
		t.Fatalf("expected delivery attempted for all chat_ids despite first failure, got %v", attempts)
	}

	// Verify transport errors also redact the bot token.
	unreachable, err := notifier.NewTelegramNotifier(notifier.TelegramOptions{
		BotToken:   token,
		ChatIDs:    []string{"10001"},
		APIBaseURL: "http://127.0.0.1:1",
		Timeout:    200 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewTelegramNotifier unreachable: %v", err)
	}
	err = unreachable.Notify(context.Background(), samplePendingRequest())
	if err == nil {
		t.Fatalf("expected transport error against unreachable endpoint")
	}
	if strings.Contains(err.Error(), token) {
		t.Fatalf("transport error leaked telegram bot token: %v", err)
	}
}
