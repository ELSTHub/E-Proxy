package proxy

import (
	"context"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

type keyLimiter struct {
	limiter  *rate.Limiter
	kbps     int
	lastSeen time.Time
}

// RateLimiter enforces optional global, per-source and per-user bandwidth
// limits. Per-user limits take precedence over the per-source/global limits.
type RateLimiter struct {
	mu         sync.Mutex
	global     *rate.Limiter
	globalKbps int
	perSrcKbps int
	src        map[string]*keyLimiter
	user       map[string]*keyLimiter
}

func NewRateLimiter(globalKbps, perSrcKbps int) *RateLimiter {
	r := &RateLimiter{
		globalKbps: globalKbps,
		perSrcKbps: perSrcKbps,
		src:        map[string]*keyLimiter{},
		user:       map[string]*keyLimiter{},
	}
	if globalKbps > 0 {
		bps := kbpsToBytes(globalKbps)
		r.global = rate.NewLimiter(rate.Limit(bps), maxInt(1, int(bps)))
	}
	return r
}

func kbpsToBytes(kbps int) float64 {
	return float64(kbps) * 1024 / 8
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func newKeyLimiter(kbps int) *keyLimiter {
	bps := kbpsToBytes(kbps)
	return &keyLimiter{
		limiter:  rate.NewLimiter(rate.Limit(bps), maxInt(1, int(bps))),
		kbps:     kbps,
		lastSeen: time.Now(),
	}
}

func (r *RateLimiter) limiterFor(m map[string]*keyLimiter, key string, kbps int) *rate.Limiter {
	r.mu.Lock()
	defer r.mu.Unlock()
	kl, ok := m[key]
	if !ok || kl.kbps != kbps {
		kl = newKeyLimiter(kbps)
		m[key] = kl
	}
	kl.lastSeen = time.Now()
	return kl.limiter
}

// Wait blocks until n bytes may be transferred for the given source/user.
// A per-user limit takes precedence over the global/per-source limits.
func (r *RateLimiter) Wait(ctx context.Context, srcIP, username string, userKbps, n int) error {
	if r == nil {
		return nil
	}
	if userKbps > 0 && username != "" {
		return waitChunked(ctx, r.limiterFor(r.user, username, userKbps), n)
	}
	if r.global != nil {
		if err := waitChunked(ctx, r.global, n); err != nil {
			return err
		}
	}
	if r.perSrcKbps > 0 {
		return waitChunked(ctx, r.limiterFor(r.src, srcIP, r.perSrcKbps), n)
	}
	return nil
}

func waitChunked(ctx context.Context, lim *rate.Limiter, n int) error {
	burst := lim.Burst()
	if burst < 1 {
		burst = 1
	}
	for n > 0 {
		chunk := n
		if chunk > burst {
			chunk = burst
		}
		if err := lim.WaitN(ctx, chunk); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

// Cleanup drops idle limiters to avoid unbounded growth.
func (r *RateLimiter) Cleanup() {
	if r == nil {
		return
	}
	cutoff := time.Now().Add(-10 * time.Minute)
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, kl := range r.src {
		if kl.lastSeen.Before(cutoff) {
			delete(r.src, k)
		}
	}
	for k, kl := range r.user {
		if kl.lastSeen.Before(cutoff) {
			delete(r.user, k)
		}
	}
}
