package notifier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/broker"
)

// DispatcherOptions configures a multi-Notifier fan-out Dispatcher.
type DispatcherOptions struct {
	ExternalURL string
	Notifiers   []Notifier
	Timeout     time.Duration
	Logger      *slog.Logger
}

// Dispatcher adapts one or more outbound Notifiers to broker.PendingNotifier,
// fanning out alerts concurrently with per-Notifier timeouts and error isolation.
type Dispatcher struct {
	externalURL string
	notifiers   []Notifier
	timeout     time.Duration
	logger      *slog.Logger
}

// NewDispatcher constructs a multi-Notifier fan-out Dispatcher.
func NewDispatcher(opts DispatcherOptions) *Dispatcher {
	notifiers := make([]Notifier, 0, len(opts.Notifiers))
	for _, n := range opts.Notifiers {
		if n != nil {
			notifiers = append(notifiers, n)
		}
	}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultNotifierTimeout
	}

	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return &Dispatcher{
		externalURL: strings.TrimSpace(opts.ExternalURL),
		notifiers:   notifiers,
		timeout:     timeout,
		logger:      logger,
	}
}

const dispatchTimeoutBuffer = time.Second

// DispatchTimeout returns an upper-bound timeout covering the longest configured
// per-Notifier timeout (or the Dispatcher default) plus a small buffer so each
// Notifier's own deadline governs cleanly.
func (d *Dispatcher) DispatchTimeout() time.Duration {
	maxTimeout := d.timeout
	for _, n := range d.notifiers {
		if t := d.effectiveTimeout(n); t > maxTimeout {
			maxTimeout = t
		}
	}
	return maxTimeout + dispatchTimeoutBuffer
}

func (d *Dispatcher) effectiveTimeout(target Notifier) time.Duration {
	if tp, ok := target.(TimeoutProvider); ok {
		if t := tp.Timeout(); t > 0 {
			return t
		}
	}
	return d.timeout
}

// NotifyPending converts a Broker pending Access Request event into a
// PendingRequest with a full Web approval URL and fans it out concurrently
// across all configured Notifiers.
func (d *Dispatcher) NotifyPending(ctx context.Context, event broker.PendingRequestEvent) error {
	if len(d.notifiers) == 0 {
		return nil
	}

	req := PendingRequest{
		RequestID:   event.RequestID,
		AgentID:     event.AgentID,
		AgentName:   event.AgentName,
		AgentTags:   append([]string(nil), event.AgentTags...),
		SecretRefs:  append([]string(nil), event.SecretRefs...),
		Mode:        event.Mode,
		Command:     append([]string(nil), event.Command...),
		Action:      event.Action,
		Reason:      event.Reason,
		ClientIP:    event.ClientIP,
		ApprovalURL: BuildApprovalURL(d.externalURL, event.RequestID),
		ExpiresAt:   event.ExpiresAt,
		CreatedAt:   event.CreatedAt,
	}

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)

	for _, n := range d.notifiers {
		wg.Add(1)
		go func(target Notifier) {
			defer wg.Done()
			if err := d.invokeOne(ctx, target, req); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}(n)
	}

	wg.Wait()
	return errors.Join(errs...)
}

func (d *Dispatcher) invokeOne(parentCtx context.Context, target Notifier, req PendingRequest) (retErr error) {
	defer func() {
		if r := recover(); r != nil {
			retErr = fmt.Errorf("notifier %q panicked: %v", target.Name(), r)
			d.logger.Error("outbound notifier panicked",
				"notifier", target.Name(),
				"request_id", req.RequestID,
				"panic", r,
			)
		}
	}()

	notifyCtx, cancel := context.WithTimeout(parentCtx, d.effectiveTimeout(target))
	defer cancel()

	if err := target.Notify(notifyCtx, req); err != nil {
		d.logger.Error("outbound notifier delivery failed",
			"notifier", target.Name(),
			"request_id", req.RequestID,
			"error", err,
		)
		return fmt.Errorf("notifier %q: %w", target.Name(), err)
	}
	return nil
}
