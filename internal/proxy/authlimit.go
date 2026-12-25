package proxy

import (
	"sync"
	"time"
)

// authLimiter throttles repeated proxy-authentication failures per source IP to
// slow down credential brute forcing.
type authLimiter struct {
	mu     sync.Mutex
	fails  map[string]*authFail
	limit  int
	window time.Duration
}

type authFail struct {
	count int
	last  time.Time
}

func newAuthLimiter(limit int, window time.Duration) *authLimiter {
	return &authLimiter{fails: map[string]*authFail{}, limit: limit, window: window}
}

func (l *authLimiter) blocked(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	fi, ok := l.fails[ip]
	if !ok {
		return false
	}
	if time.Since(fi.last) > l.window {
		delete(l.fails, ip)
		return false
	}
	return fi.count >= l.limit
}

func (l *authLimiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	fi, ok := l.fails[ip]
	if !ok || time.Since(fi.last) > l.window {
		fi = &authFail{}
		l.fails[ip] = fi
	}
	fi.count++
	fi.last = time.Now()
}

func (l *authLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
}

// Cleanup drops entries older than the window.
func (l *authLimiter) Cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-l.window)
	for k, fi := range l.fails {
		if fi.last.Before(cutoff) {
			delete(l.fails, k)
		}
	}
}
