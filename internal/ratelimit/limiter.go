package ratelimit

import (
	"math"
	"sync"
	"time"

	"github.com/goatwarden/goatwarden/internal/clock"
)

const maxTrackedBuckets = 4096

type bucket struct {
	tokens   float64
	lastSeen time.Time
}

// Limiter implements a concurrency-safe, per-key token-bucket rate limiter
// driven by an injectable Clock for deterministic testing.
type Limiter struct {
	ratePerSec float64
	burst      float64
	clock      clock.Clock

	mu      sync.Mutex
	buckets map[string]*bucket
}

// New creates a per-key token-bucket limiter allowing ratePerMinute steady
// requests per minute with an optional burst capacity. A non-positive
// ratePerMinute returns nil (disabled).
func New(ratePerMinute, burst int, clk clock.Clock) *Limiter {
	if ratePerMinute <= 0 {
		return nil
	}
	if clk == nil {
		clk = clock.RealClock{}
	}
	if burst <= 0 {
		burst = max(1, ratePerMinute/6)
	}
	return &Limiter{
		ratePerSec: float64(ratePerMinute) / 60.0,
		burst:      float64(burst),
		clock:      clk,
		buckets:    make(map[string]*bucket),
	}
}

// Allow consumes one token for key if available. When denied, retryAfter gives
// the minimum wait duration until one token becomes available.
func (l *Limiter) Allow(key string) (allowed bool, retryAfter time.Duration) {
	if l == nil {
		return true, 0
	}

	now := l.clock.Now().UTC()

	l.mu.Lock()
	defer l.mu.Unlock()

	if len(l.buckets) >= maxTrackedBuckets {
		l.pruneLocked(now)
	}

	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{
			tokens:   l.burst,
			lastSeen: now,
		}
		l.buckets[key] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens = math.Min(l.burst, b.tokens+elapsed*l.ratePerSec)
			b.lastSeen = now
		}
	}

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	deficit := 1.0 - b.tokens
	waitSeconds := deficit / l.ratePerSec
	retryAfter = time.Duration(math.Ceil(waitSeconds * float64(time.Second)))
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (l *Limiter) pruneLocked(now time.Time) {
	fullRefill := time.Duration(math.Ceil(l.burst/l.ratePerSec)) * time.Second
	if fullRefill < time.Minute {
		fullRefill = time.Minute
	}
	for k, b := range l.buckets {
		if now.Sub(b.lastSeen) >= fullRefill {
			delete(l.buckets, k)
		}
	}
}
