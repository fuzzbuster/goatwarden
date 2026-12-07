package broker

import (
	"context"
	"sync"
	"time"
)

// requestWaiterHub coordinates in-process wakeups for long-polling and SSE Agents
// waiting on a pending Access Request to leave the pending state.
type requestWaiterHub struct {
	mu      sync.Mutex
	waiters map[string]map[chan struct{}]struct{}
}

func newRequestWaiterHub() *requestWaiterHub {
	return &requestWaiterHub{
		waiters: make(map[string]map[chan struct{}]struct{}),
	}
}

func (h *requestWaiterHub) Subscribe(requestID string) chan struct{} {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	defer h.mu.Unlock()
	subs, ok := h.waiters[requestID]
	if !ok {
		subs = make(map[chan struct{}]struct{})
		h.waiters[requestID] = subs
	}
	subs[ch] = struct{}{}
	return ch
}

func (h *requestWaiterHub) Unsubscribe(requestID string, ch chan struct{}) {
	h.mu.Lock()
	defer h.mu.Unlock()
	subs, ok := h.waiters[requestID]
	if !ok {
		return
	}
	delete(subs, ch)
	if len(subs) == 0 {
		delete(h.waiters, requestID)
	}
}

func (h *requestWaiterHub) Broadcast(requestID string) {
	h.mu.Lock()
	subs := h.waiters[requestID]
	targets := make([]chan struct{}, 0, len(subs))
	for ch := range subs {
		targets = append(targets, ch)
	}
	h.mu.Unlock()

	for _, ch := range targets {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

// ApprovalQueueEvent describes a real-time Access Request lifecycle update
// pushed over SSE to Approvers and the embedded Web UI.
type ApprovalQueueEvent struct {
	Event     string    `json:"event"`
	RequestID string    `json:"request_id"`
	Status    string    `json:"status"`
	Timestamp time.Time `json:"timestamp"`
}

type approvalEventHub struct {
	mu   sync.Mutex
	subs map[chan ApprovalQueueEvent]struct{}
}

func newApprovalEventHub() *approvalEventHub {
	return &approvalEventHub{
		subs: make(map[chan ApprovalQueueEvent]struct{}),
	}
}

func (h *approvalEventHub) Subscribe(ctx context.Context) <-chan ApprovalQueueEvent {
	ch := make(chan ApprovalQueueEvent, 32)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()

	go func() {
		<-ctx.Done()
		h.mu.Lock()
		delete(h.subs, ch)
		close(ch)
		h.mu.Unlock()
	}()
	return ch
}

func (h *approvalEventHub) Broadcast(ev ApprovalQueueEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}
