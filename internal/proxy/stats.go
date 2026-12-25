package proxy

import (
	"sync"
	"sync/atomic"
	"time"
)

// Stats tracks live proxy metrics.
type Stats struct {
	Active     int64
	Total      int64
	Allowed    int64
	Denied     int64
	BytesIn    int64
	BytesOut   int64
	HTTPTotal  int64
	HTTPSTotal int64
	SOCKSTotal int64
	startedAt  time.Time

	historyMu  sync.Mutex
	history    []HistoryPoint
	lastIn     int64
	lastOut    int64
	lastConns  int64
	lastSample time.Time
}

// HistoryPoint is a per-interval delta sample for the dashboard trend chart.
type HistoryPoint struct {
	Time  int64 `json:"time"`
	Conns int64 `json:"conns"`
	In    int64 `json:"in"`
	Out   int64 `json:"out"`
}

func NewStats() *Stats {
	now := time.Now()
	return &Stats{startedAt: now, lastSample: now}
}

func (s *Stats) Begin(protocol string) {
	atomic.AddInt64(&s.Active, 1)
	atomic.AddInt64(&s.Total, 1)
	switch protocol {
	case "http":
		atomic.AddInt64(&s.HTTPTotal, 1)
	case "https":
		atomic.AddInt64(&s.HTTPSTotal, 1)
	case "socks5":
		atomic.AddInt64(&s.SOCKSTotal, 1)
	}
}

func (s *Stats) End() {
	atomic.AddInt64(&s.Active, -1)
}

func (s *Stats) MarkAllowed() { atomic.AddInt64(&s.Allowed, 1) }
func (s *Stats) MarkDenied()  { atomic.AddInt64(&s.Denied, 1) }

func (s *Stats) AddIn(n int64)  { atomic.AddInt64(&s.BytesIn, n) }
func (s *Stats) AddOut(n int64) { atomic.AddInt64(&s.BytesOut, n) }

type Snapshot struct {
	Active     int64          `json:"active"`
	Total      int64          `json:"total"`
	Allowed    int64          `json:"allowed"`
	Denied     int64          `json:"denied"`
	BytesIn    int64          `json:"bytes_in"`
	BytesOut   int64          `json:"bytes_out"`
	HTTPTotal  int64          `json:"http_total"`
	HTTPSTotal int64          `json:"https_total"`
	SOCKSTotal int64          `json:"socks_total"`
	Uptime     int64          `json:"uptime_seconds"`
	History    []HistoryPoint `json:"history"`
}

func (s *Stats) Snapshot() Snapshot {
	return Snapshot{
		Active:     atomic.LoadInt64(&s.Active),
		Total:      atomic.LoadInt64(&s.Total),
		Allowed:    atomic.LoadInt64(&s.Allowed),
		Denied:     atomic.LoadInt64(&s.Denied),
		BytesIn:    atomic.LoadInt64(&s.BytesIn),
		BytesOut:   atomic.LoadInt64(&s.BytesOut),
		HTTPTotal:  atomic.LoadInt64(&s.HTTPTotal),
		HTTPSTotal: atomic.LoadInt64(&s.HTTPSTotal),
		SOCKSTotal: atomic.LoadInt64(&s.SOCKSTotal),
		Uptime:     int64(time.Since(s.startedAt).Seconds()),
		History:    s.historyCopy(),
	}
}

func (s *Stats) historyCopy() []HistoryPoint {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()
	out := make([]HistoryPoint, len(s.history))
	copy(out, s.history)
	return out
}

// Sample records a per-interval delta point (traffic and active connection
// change since the previous sample) for the dashboard trend chart.
func (s *Stats) Sample() {
	s.historyMu.Lock()
	defer s.historyMu.Unlock()

	curIn := atomic.LoadInt64(&s.BytesIn)
	curOut := atomic.LoadInt64(&s.BytesOut)
	curConns := atomic.LoadInt64(&s.Active)

	point := HistoryPoint{
		Time:  time.Now().Unix(),
		Conns: curConns,
		In:    curIn - s.lastIn,
		Out:   curOut - s.lastOut,
	}
	if point.In < 0 {
		point.In = 0
	}
	if point.Out < 0 {
		point.Out = 0
	}
	s.lastIn = curIn
	s.lastOut = curOut
	s.lastConns = curConns
	s.lastSample = time.Now()

	s.history = append(s.history, point)
	// Keep ~30 minutes of samples at a 15s interval.
	if len(s.history) > 120 {
		s.history = s.history[len(s.history)-120:]
	}
}
