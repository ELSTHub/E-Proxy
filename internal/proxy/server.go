package proxy

import (
	"context"
	"log"
	"net"
	"sync"
	"time"

	"eproxy/internal/acl"
	"eproxy/internal/auth"
	"eproxy/internal/logstore"
	"eproxy/internal/model"
	"eproxy/internal/risk"
	"eproxy/internal/setting"
)

// Server serves HTTP, HTTPS CONNECT and SOCKS5 proxying.
type Server struct {
	acl      *acl.Engine
	auth     *auth.ProxyAuth
	logs     *logstore.Store
	stats    *Stats
	settings *setting.Manager
	risk     *risk.Matcher

	limiterMu sync.RWMutex
	limiter   *RateLimiter

	authLimit   *authLimiter
	resolverMu  sync.Mutex
	resolver    *net.Resolver
	resolverKey string

	connMu   sync.Mutex
	connPer  map[string]int
	connUser map[string]int

	httpServer  *httpServer
	socksServer *socksServer
}

func NewServer(engine *acl.Engine, pa *auth.ProxyAuth, logs *logstore.Store, stats *Stats, settings *setting.Manager, riskMatcher *risk.Matcher) *Server {
	s := &Server{
		acl:       engine,
		auth:      pa,
		logs:      logs,
		stats:     stats,
		settings:  settings,
		risk:      riskMatcher,
		connPer:   map[string]int{},
		connUser:  map[string]int{},
		authLimit: newAuthLimiter(20, 10*time.Minute),
	}
	s.limiter = NewRateLimiter(settings.GetInt(setting.KeyGlobalRateKbps), settings.GetInt(setting.KeySrcRateKbps))
	s.httpServer = &httpServer{srv: s}
	s.socksServer = &socksServer{srv: s}
	return s
}

// ApplyLimits rebuilds the rate limiter after settings change.
func (s *Server) ApplyLimits() {
	l := NewRateLimiter(s.settings.GetInt(setting.KeyGlobalRateKbps), s.settings.GetInt(setting.KeySrcRateKbps))
	s.limiterMu.Lock()
	s.limiter = l
	s.limiterMu.Unlock()
}

func (s *Server) rateLimiter() *RateLimiter {
	s.limiterMu.RLock()
	defer s.limiterMu.RUnlock()
	return s.limiter
}

// limits describes the effective limits for a single request. Per-user values
// override the global defaults when non-zero.
type limits struct {
	userRateKbps int
	userMaxConns int
	sessionTTL   time.Duration
}

// resolveLimits merges the per-user record (when authenticated) with global
// settings. Per-user values win; a zero user value falls back to global.
func (s *Server) resolveLimits(username string) limits {
	var lim limits
	globalRate := s.settings.GetInt(setting.KeySrcRateKbps)
	globalMax := s.settings.GetInt(setting.KeyMaxConnPerSrc)
	globalTTL := s.settings.GetInt(setting.KeyProxySessionTTL)
	if username != "" {
		if u, ok := s.auth.Lookup(username); ok {
			lim.userRateKbps = u.RateLimitKbps
			lim.userMaxConns = u.MaxConns
			ttlMin := u.SessionTTLMinutes
			if ttlMin == 0 {
				ttlMin = globalTTL
			}
			lim.sessionTTL = time.Duration(ttlMin) * time.Minute
			if lim.userRateKbps == 0 {
				lim.userRateKbps = globalRate
			}
			if lim.userMaxConns == 0 {
				lim.userMaxConns = globalMax
			}
			return lim
		}
	}
	// Unauthenticated: use global defaults.
	lim.userRateKbps = globalRate
	lim.userMaxConns = globalMax
	lim.sessionTTL = time.Duration(globalTTL) * time.Minute
	return lim
}

// acquire enforces per-user (when authenticated) or per-source connection caps.
func (s *Server) acquire(srcIP, username string, lim limits) bool {
	max := lim.userMaxConns
	if max <= 0 {
		return true
	}
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if username != "" {
		if s.connUser[username] >= max {
			return false
		}
		s.connUser[username]++
		return true
	}
	if s.connPer[srcIP] >= max {
		return false
	}
	s.connPer[srcIP]++
	return true
}

func (s *Server) release(srcIP, username string) {
	s.connMu.Lock()
	defer s.connMu.Unlock()
	if username != "" {
		if s.connUser[username] > 0 {
			s.connUser[username]--
			if s.connUser[username] == 0 {
				delete(s.connUser, username)
			}
		}
		return
	}
	if s.connPer[srcIP] > 0 {
		s.connPer[srcIP]--
		if s.connPer[srcIP] == 0 {
			delete(s.connPer, srcIP)
		}
	}
}

// blockPrivate reports whether private/loopback destinations must be denied.
func (s *Server) blockPrivateDest() bool {
	return s.settings.GetBool(setting.KeyBlockPrivateDest)
}

// VerifyProxyAuth checks proxy credentials with per-source-IP throttling.
func (s *Server) VerifyProxyAuth(srcIP, username, password string) error {
	if !s.auth.Enabled() {
		return nil
	}
	if s.authLimit.blocked(srcIP) {
		return errAuthThrottled
	}
	if err := s.auth.Verify(username, password); err != nil {
		s.authLimit.fail(srcIP)
		return err
	}
	s.authLimit.reset(srcIP)
	return nil
}

// DialViaUpstream dials through the configured upstream (or directly when no
// upstream is enabled). Exposed for the console connectivity check.
func (s *Server) DialViaUpstream(ctx context.Context, network, address string) (net.Conn, error) {
	return s.upstreamConfig().dialContext(ctx, network, address)
}

// ServeHTTP starts the HTTP/HTTPS proxy listener.
func (s *Server) ServeHTTP(ctx context.Context, addr string) error {
	return serveTCP(ctx, addr, s.httpServer.handle)
}

// ServeSOCKS starts the SOCKS5 listener.
func (s *Server) ServeSOCKS(ctx context.Context, addr string) error {
	return serveTCP(ctx, addr, s.socksServer.handle)
}

func serveTCP(ctx context.Context, addr string, handle func(net.Conn)) error {
	lc := net.ListenConfig{}
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				log.Printf("proxy: accept error: %v", err)
				continue
			}
		}
		go handle(conn)
	}
}

func (s *Server) Start(ctx context.Context) {
	go func() {
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.stats.Sample()
				if lim := s.rateLimiter(); lim != nil {
					lim.Cleanup()
				}
				if s.authLimit != nil {
					s.authLimit.Cleanup()
				}
			}
		}
	}()
}

var errAuthThrottled = errString("too many proxy authentication failures, try later")

type errString string

func (e errString) Error() string { return string(e) }

type reqMeta struct {
	protocol string
	srcIP    net.IP
	srcPort  int
	srcMAC   string
	dstHost  string
	dstIP    net.IP
	dstPort  int
	path     string
	username string
	start    time.Time
	decision acl.Decision
}

func (s *Server) evaluate(meta *reqMeta) acl.Decision {
	req := &acl.Request{
		Protocol: meta.protocol,
		Username: meta.username,
		SrcIP:    meta.srcIP,
		SrcPort:  meta.srcPort,
		SrcMAC:   meta.srcMAC,
		DstHost:  meta.dstHost,
		DstIP:    meta.dstIP,
		DstPort:  meta.dstPort,
		Path:     meta.path,
	}
	return s.acl.Evaluate(req)
}

func (s *Server) finish(meta *reqMeta, bytesIn, bytesOut int64, result string, errMsg string) {
	s.stats.AddIn(bytesIn)
	s.stats.AddOut(bytesOut)
	duration := time.Since(meta.start).Milliseconds()
	ruleID := meta.decision.RuleID
	if meta.decision.Action == "" {
		ruleID = 0
	}
	entry := &model.ConnLog{
		Time:     meta.start,
		Protocol: meta.protocol,
		SrcIP:    ipString(meta.srcIP),
		SrcPort:  meta.srcPort,
		SrcMAC:   meta.srcMAC,
		Username: meta.username,
		DstHost:  meta.dstHost,
		DstIP:    ipString(meta.dstIP),
		DstPort:  meta.dstPort,
		Path:     meta.path,
		RuleID:   ruleID,
		RuleName: meta.decision.RuleName,
		Action:   meta.decision.Action,
		BytesIn:  bytesIn,
		BytesOut: bytesOut,
		Duration: duration,
		Result:   result,
		Error:    errMsg,
	}
	s.logs.Conn(entry)

	// Runtime risk detection: record an alert but never block the transfer.
	if s.risk != nil {
		var hits []risk.Hit
		if meta.dstIP != nil {
			hits = append(hits, s.risk.CheckIP(meta.dstIP)...)
		}
		if meta.dstHost != "" {
			hits = append(hits, s.risk.CheckDomain(meta.dstHost)...)
		}
		for _, h := range hits {
			s.logs.Risk(&model.RiskAlert{
				Time:      meta.start,
				Protocol:  meta.protocol,
				SrcIP:     ipString(meta.srcIP),
				Username:  meta.username,
				DstHost:   meta.dstHost,
				DstIP:     ipString(meta.dstIP),
				DstPort:   meta.dstPort,
				MatchedOn: h.MatchedOn,
				Entry:     h.Entry,
				Heuristic: h.Heuristic,
				ACLAction: meta.decision.Action,
				Result:    result,
			})
		}
	}
}

func ipString(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}

func splitAddr(netAddr net.Addr) (net.IP, int) {
	switch a := netAddr.(type) {
	case *net.TCPAddr:
		return a.IP, a.Port
	default:
		host, portStr, err := net.SplitHostPort(netAddr.String())
		if err != nil {
			return nil, 0
		}
		ip := net.ParseIP(host)
		port := 0
		if p, e := net.LookupPort("tcp", portStr); e == nil {
			port = p
		}
		return ip, port
	}
}
