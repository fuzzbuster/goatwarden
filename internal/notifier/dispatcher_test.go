package notifier_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
	"github.com/goatwarden/goatwarden/internal/notifier"
)

type funcNotifier struct {
	name string
	fn   func(ctx context.Context, req notifier.PendingRequest) error
}

func (f funcNotifier) Name() string { return f.name }
func (f funcNotifier) Notify(ctx context.Context, req notifier.PendingRequest) error {
	return f.fn(ctx, req)
}

func TestDispatcherFansOutConcurrentlyIsolatesFailuresAndLogsViaSlog(t *testing.T) {
	var (
		mu       sync.Mutex
		received []notifier.PendingRequest
		fastDone = make(chan struct{})
		slowExit = make(chan error, 1)
	)

	fast := funcNotifier{
		name: "fast-webhook",
		fn: func(_ context.Context, req notifier.PendingRequest) error {
			mu.Lock()
			received = append(received, req)
			mu.Unlock()
			close(fastDone)
			return nil
		},
	}

	failing := funcNotifier{
		name: "broken-telegram",
		fn: func(_ context.Context, _ notifier.PendingRequest) error {
			return errors.New("telegram 502 bad gateway")
		},
	}

	panicking := funcNotifier{
		name: "panic-channel",
		fn: func(_ context.Context, _ notifier.PendingRequest) error {
			panic("unexpected nil deref")
		},
	}

	slow := funcNotifier{
		name: "slow-feishu",
		fn: func(ctx context.Context, _ notifier.PendingRequest) error {
			<-ctx.Done()
			slowExit <- ctx.Err()
			return ctx.Err()
		},
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, nil))

	d := notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: "https://gw.example.com/",
		Notifiers:   []notifier.Notifier{slow, failing, panicking, fast},
		Timeout:     120 * time.Millisecond,
		Logger:      logger,
	})

	// Ensure Dispatcher satisfies broker.PendingNotifier.
	var pendingNotifier broker.PendingNotifier = d

	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	event := broker.PendingRequestEvent{
		RequestID:  "req-fanout-1",
		AgentID:    "agent-1",
		AgentName:  "ci-agent",
		AgentTags:  []string{"ci"},
		SecretRefs: []string{"prod/API_KEY"},
		Mode:       "cli",
		Command:    []string{"curl", "https://api.example.com"},
		Reason:     "Deploy release",
		ClientIP:   "10.0.0.5",
		ExpiresAt:  created.Add(5 * time.Minute),
		CreatedAt:  created,
	}

	start := time.Now()
	err := pendingNotifier.NotifyPending(context.Background(), event)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatalf("expected aggregated error when some notifiers fail")
	}
	if elapsed > 1*time.Second {
		t.Fatalf("dispatcher did not enforce bounded timeout, took %s", elapsed)
	}

	select {
	case <-fastDone:
	default:
		t.Fatalf("fast notifier did not execute")
	}

	select {
	case slowErr := <-slowExit:
		if !errors.Is(slowErr, context.DeadlineExceeded) {
			t.Fatalf("expected slow notifier context.DeadlineExceeded, got %v", slowErr)
		}
	default:
		t.Fatalf("slow notifier did not observe context cancellation")
	}

	mu.Lock()
	if len(received) != 1 {
		t.Fatalf("expected fast notifier to receive 1 request, got %d", len(received))
	}
	got := received[0]
	mu.Unlock()

	if got.ApprovalURL != "https://gw.example.com/approvals/req-fanout-1" {
		t.Fatalf("ApprovalURL = %q, want https://gw.example.com/approvals/req-fanout-1", got.ApprovalURL)
	}
	if got.AgentName != "ci-agent" || got.Reason != "Deploy release" {
		t.Fatalf("unexpected forwarded request: %+v", got)
	}

	logs := logBuf.String()
	for _, want := range []string{"broken-telegram", "panic-channel", "slow-feishu", "req-fanout-1"} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected slog output to contain %q, got:\n%s", want, logs)
		}
	}
}

func TestDispatcherRespectsPerNotifierTimeoutLongerThanDefault(t *testing.T) {
	delivered := make(chan struct{}, 1)
	slowSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(160 * time.Millisecond):
			delivered <- struct{}{}
			w.WriteHeader(http.StatusOK)
		case <-r.Context().Done():
			return
		}
	}))
	defer slowSrv.Close()

	// Webhook has a 500ms timeout, which is longer than the Dispatcher default of 60ms.
	wh, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:    "slow-webhook-allowed",
		URL:     slowSrv.URL,
		Timeout: 500 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier: %v", err)
	}

	d := notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: "https://gw.example.com",
		Notifiers:   []notifier.Notifier{wh},
		Timeout:     60 * time.Millisecond,
		Logger:      slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)),
	})

	created := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	event := broker.PendingRequestEvent{
		RequestID:  "req-per-timeout-1",
		AgentID:    "agent-1",
		AgentName:  "ci-agent",
		SecretRefs: []string{"prod/API_KEY"},
		Mode:       "cli",
		Command:    []string{"curl", "https://api.example.com"},
		ExpiresAt:  created.Add(5 * time.Minute),
		CreatedAt:  created,
	}

	if err := d.NotifyPending(context.Background(), event); err != nil {
		t.Fatalf("expected per-notifier 500ms timeout to allow 160ms webhook response (dispatcher default=60ms), got error: %v", err)
	}

	select {
	case <-delivered:
	default:
		t.Fatalf("expected webhook server to receive delivery")
	}

	// Verify DispatchTimeout reflects a notifier timeout exceeding the old hardcoded 10s ceiling.
	longWH, err := notifier.NewWebhookNotifier(notifier.WebhookOptions{
		Name:    "long-webhook",
		URL:     slowSrv.URL,
		Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewWebhookNotifier long: %v", err)
	}
	longDisp := notifier.NewDispatcher(notifier.DispatcherOptions{
		ExternalURL: "https://gw.example.com",
		Notifiers:   []notifier.Notifier{longWH},
		Timeout:     5 * time.Second,
	})
	if got := longDisp.DispatchTimeout(); got < 15*time.Second {
		t.Fatalf("DispatchTimeout() = %s, want >= 15s", got)
	}
}
