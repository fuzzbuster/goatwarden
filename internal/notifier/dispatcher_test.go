package notifier_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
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
