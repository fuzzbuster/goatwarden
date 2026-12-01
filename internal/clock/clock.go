package clock

import (
	"sync"
	"time"
)

// Clock provides the current UTC time so Broker expiration and audit timestamps
// can be controlled deterministically in tests.
type Clock interface {
	Now() time.Time
}

// RealClock returns the system wall clock in UTC.
type RealClock struct{}

func (RealClock) Now() time.Time {
	return time.Now().UTC()
}

// FakeClock is a concurrency-safe controllable Clock for testing TTLs and timestamps.
type FakeClock struct {
	mu  sync.RWMutex
	now time.Time
}

func NewFake(initial time.Time) *FakeClock {
	return &FakeClock{now: initial.UTC()}
}

func (c *FakeClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
