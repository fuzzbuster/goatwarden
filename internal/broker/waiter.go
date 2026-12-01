package broker

import "sync"

// requestWaiterHub coordinates in-process wakeups for long-polling Agents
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
