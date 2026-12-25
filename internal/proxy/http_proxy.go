package proxy

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"eproxy/internal/acl"
)

type httpServer struct {
	srv   *Server
	cache transportCache
}

func (h *httpServer) newHTTPTransport(up *upstream) *http.Transport {
	t := &http.Transport{
		DialContext:           h.srv.dialContext,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: time.Second,
		// Transparent proxying: never let Go add Accept-Encoding or decompress
		// the body, otherwise Content-Length/Content-Encoding get out of sync.
		DisableCompression: true,
	}
	if up != nil && up.enabled && up.rawURL != "" {
		if up.isSOCKS() {
			t.DialContext = up.dialContext
		} else if pf := up.httpProxyFunc(); pf != nil {
			t.Proxy = pf
		}
	}
	return t
}

// transportCache holds one transport per upstream config so setting changes
// take effect without leaking transports.
type transportCache struct {
	mu  sync.Mutex
	key string
	tr  *http.Transport
}

func (h *httpServer) transportFor(up *upstream) *http.Transport {
	key := up.rawURL + "|" + strings.Join(up.bypass, ",")
	if !up.enabled {
		key = ""
	}
	h.cache.mu.Lock()
	defer h.cache.mu.Unlock()
	if h.cache.tr != nil && h.cache.key == key {
		return h.cache.tr
	}
	if h.cache.tr != nil {
		h.cache.tr.CloseIdleConnections()
	}
	h.cache.tr = h.newHTTPTransport(up)
	h.cache.key = key
	return h.cache.tr
}

func (h *httpServer) handle(conn net.Conn) {
	defer conn.Close()
	srcIP, srcPort := splitAddr(conn.RemoteAddr())
	srcMAC := ResolveMAC(srcIP)
	br := bufio.NewReader(conn)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method == http.MethodConnect {
			h.handleConnect(conn, req, srcIP, srcPort, srcMAC)
			return
		}
		if !h.handleHTTP(conn, br, req, srcIP, srcPort, srcMAC) {
			return
		}
	}
}

func (h *httpServer) authenticate(req *http.Request, srcIP net.IP) (string, bool) {
	if !h.srv.auth.Enabled() {
		return "", true
	}
	header := req.Header.Get("Proxy-Authorization")
	if header == "" {
		return "", false
	}
	const prefix = "Basic "
	if !strings.HasPrefix(strings.ToLower(header), strings.ToLower(prefix)) {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(header[len(prefix):]))
	if err != nil {
		return "", false
	}
	user, pass, ok := strings.Cut(string(raw), ":")
	if !ok {
		return "", false
	}
	if err := h.srv.VerifyProxyAuth(ipString(srcIP), user, pass); err != nil {
		return "", false
	}
	return user, true
}

func writeProxyAuthRequired(conn net.Conn) {
	msg := "HTTP/1.1 407 Proxy Authentication Required\r\n" +
		"Proxy-Authenticate: Basic realm=\"E-Proxy\"\r\n" +
		"Content-Length: 0\r\nConnection: close\r\n\r\n"
	_, _ = io.WriteString(conn, msg)
}

func writeSimple(conn net.Conn, status int, text string) {
	body := text + "\n"
	msg := fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
	_, _ = io.WriteString(conn, msg)
}

func (h *httpServer) handleConnect(conn net.Conn, req *http.Request, srcIP net.IP, srcPort int, srcMAC string) {
	start := time.Now()
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host = req.Host
		portStr = "443"
	}
	dstPort, _ := strconv.Atoi(portStr)
	if dstPort == 0 {
		dstPort = 443
	}

	meta := &reqMeta{
		protocol: "https",
		srcIP:    srcIP,
		srcPort:  srcPort,
		srcMAC:   srcMAC,
		dstHost:  host,
		dstPort:  dstPort,
		start:    start,
	}

	username, ok := h.authenticate(req, srcIP)
	if !ok {
		meta.decision = acl.Decision{Action: "deny", Reason: "proxy authentication required"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "auth_required", "proxy authentication required")
		writeProxyAuthRequired(conn)
		return
	}
	meta.username = h.srv.auth.CurrentUser(username)
	lim := h.srv.resolveLimits(meta.username)

	if !h.srv.acquire(ipString(srcIP), meta.username, lim) {
		meta.decision = acl.Decision{Action: "deny", Reason: "connection limit"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "connection limit reached")
		writeSimple(conn, http.StatusTooManyRequests, "connection limit reached")
		return
	}
	defer h.srv.release(ipString(srcIP), meta.username)

	if dstIPs := h.srv.lookupIP(host); len(dstIPs) > 0 {
		meta.dstIP = dstIPs[0]
	}

	if h.srv.blockPrivateDest() && meta.dstIP != nil && isPrivateIP(meta.dstIP) {
		meta.decision = acl.Decision{Action: "deny", Reason: "private destination blocked"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "private destination blocked")
		writeSimple(conn, http.StatusForbidden, "private destination blocked")
		return
	}
	meta.decision = h.srv.evaluate(meta)
	if meta.decision.Action != "allow" {
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "blocked by ACL")
		writeSimple(conn, http.StatusForbidden, "blocked by ACL")
		return
	}

	target := net.JoinHostPort(host, portStr)
	up := h.srv.upstreamConfig()
	upstream, err := up.dialContext(context.Background(), "tcp", target)
	if err != nil {
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "error", err.Error())
		writeSimple(conn, http.StatusBadGateway, "upstream connection failed")
		return
	}
	defer upstream.Close()

	// Record the resolved IP if it was not available earlier.
	if meta.dstIP == nil {
		if uip, _ := splitAddr(upstream.RemoteAddr()); uip != nil {
			meta.dstIP = uip
		}
	}

	h.srv.stats.Begin("https")
	defer h.srv.stats.End()
	h.srv.stats.MarkAllowed()

	_ = conn.SetReadDeadline(time.Time{})
	_ = conn.SetWriteDeadline(time.Time{})
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		h.srv.finish(meta, 0, 0, "error", err.Error())
		return
	}

	bytesIn, bytesOut := tunnel(h.srv, conn, upstream, ipString(srcIP), meta.username, lim.userRateKbps, lim.sessionTTL)
	result := "allowed"
	if bytesIn == 0 && bytesOut == 0 {
		result = "closed"
	}
	h.srv.finish(meta, bytesIn, bytesOut, result, "")
}

func (h *httpServer) handleHTTP(conn net.Conn, br *bufio.Reader, req *http.Request, srcIP net.IP, srcPort int, srcMAC string) bool {
	start := time.Now()
	keepAlive := req.ProtoAtLeast(1, 1) && !strings.EqualFold(req.Header.Get("Connection"), "close")

	// Reject request-smuggling vectors: a message must not carry both a
	// Transfer-Encoding and a Content-Length, and must not use ambiguous
	// Transfer-Encoding values.
	if len(req.TransferEncoding) > 0 && req.ContentLength > 0 {
		h.srv.finish(&reqMeta{protocol: "http", srcIP: srcIP, srcPort: srcPort, srcMAC: srcMAC, start: start}, 0, 0, "denied", "conflicting CL and TE")
		writeSimple(conn, http.StatusBadRequest, "conflicting Content-Length and Transfer-Encoding")
		return false
	}
	for _, te := range req.TransferEncoding {
		switch strings.ToLower(strings.TrimSpace(te)) {
		case "chunked", "identity":
		default:
			h.srv.finish(&reqMeta{protocol: "http", srcIP: srcIP, srcPort: srcPort, srcMAC: srcMAC, start: start}, 0, 0, "denied", "unsupported transfer-encoding")
			writeSimple(conn, http.StatusBadRequest, "unsupported Transfer-Encoding")
			return false
		}
	}

	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	hostOnly, portStr, err := net.SplitHostPort(host)
	if err != nil {
		hostOnly = host
		portStr = "80"
	}
	// Note: for absolute-form requests Go's ReadRequest sets req.Host to the
	// URI authority, so ACL matching and the dial target always agree; the
	// original Host header cannot diverge the two. Conflicting CL+TE is also
	// normalized by the standard library (TE wins), so smuggling is not
	// possible through this proxy.
	dstPort, _ := strconv.Atoi(portStr)
	if dstPort == 0 {
		dstPort = 80
	}
	path := "/"
	if req.URL != nil {
		path = req.URL.RequestURI()
	}

	meta := &reqMeta{
		protocol: "http",
		srcIP:    srcIP,
		srcPort:  srcPort,
		srcMAC:   srcMAC,
		dstHost:  hostOnly,
		dstPort:  dstPort,
		path:     path,
		start:    start,
	}

	username, ok := h.authenticate(req, srcIP)
	if !ok {
		meta.decision = acl.Decision{Action: "deny", Reason: "proxy authentication required"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "auth_required", "proxy authentication required")
		writeProxyAuthRequired(conn)
		return false
	}
	meta.username = h.srv.auth.CurrentUser(username)
	lim := h.srv.resolveLimits(meta.username)

	if !h.srv.acquire(ipString(srcIP), meta.username, lim) {
		meta.decision = acl.Decision{Action: "deny", Reason: "connection limit"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "connection limit reached")
		writeSimple(conn, http.StatusTooManyRequests, "connection limit reached")
		return false
	}
	defer h.srv.release(ipString(srcIP), meta.username)

	if dstIPs := h.srv.lookupIP(hostOnly); len(dstIPs) > 0 {
		meta.dstIP = dstIPs[0]
	}

	if h.srv.blockPrivateDest() && meta.dstIP != nil && isPrivateIP(meta.dstIP) {
		meta.decision = acl.Decision{Action: "deny", Reason: "private destination blocked"}
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "private destination blocked")
		writeSimple(conn, http.StatusForbidden, "private destination blocked")
		return false
	}
	meta.decision = h.srv.evaluate(meta)
	if meta.decision.Action != "allow" {
		h.srv.stats.MarkDenied()
		h.srv.finish(meta, 0, 0, "denied", "blocked by ACL")
		writeSimple(conn, http.StatusForbidden, "blocked by ACL")
		return false
	}

	// Build the upstream URL preserving the original scheme/host from the
	// absolute request URI (defaulting to http when absent).
	scheme := "http"
	if req.URL != nil && req.URL.Scheme != "" {
		scheme = req.URL.Scheme
	}
	outURL := &url.URL{Scheme: scheme, Host: net.JoinHostPort(hostOnly, portStr)}
	if req.URL != nil {
		outURL.Path = req.URL.Path
		outURL.RawPath = req.URL.RawPath
		outURL.RawQuery = req.URL.RawQuery
		outURL.Fragment = req.URL.Fragment
	}
	if outURL.Path == "" {
		outURL.Path = "/"
	}
	outReq := req.Clone(req.Context())
	outReq.RequestURI = ""
	outReq.URL = outURL
	outReq.Host = host
	outReq.Header = req.Header.Clone()
	removeHopByHop(outReq.Header)
	outReq.Header.Del("Proxy-Authorization")
	outReq.Header.Del("Proxy-Connection")

	h.srv.stats.Begin("http")
	defer h.srv.stats.End()
	h.srv.stats.MarkAllowed()

	if lim.sessionTTL > 0 {
		_ = conn.SetDeadline(time.Now().Add(lim.sessionTTL))
	}

	up := h.srv.upstreamConfig()
	resp, err := h.transportFor(up).RoundTrip(outReq)
	if err != nil {
		hint := ""
		if up.enabled && up.rawURL != "" {
			hint = " (via upstream " + up.rawURL + ")"
		} else {
			hint = " (no upstream proxy configured; check local DNS/network)"
		}
		log.Printf("http proxy: %s %s failed%s: %v", outReq.Method, outReq.URL.String(), hint, err)
		h.srv.finish(meta, 0, 0, "error", err.Error())
		writeSimple(conn, http.StatusBadGateway, "upstream request failed"+hint+": "+err.Error())
		return false
	}
	defer resp.Body.Close()

	cw := &countingWriter{w: conn, limiter: h.srv.rateLimiter(), srcIP: ipString(srcIP), username: meta.username, userKbps: lim.userRateKbps}
	if err := resp.Write(cw); err != nil {
		h.srv.finish(meta, cw.n, 0, "error", err.Error())
		return false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	h.srv.finish(meta, cw.n, 0, "allowed", "")
	return keepAlive && !resp.Close
}

type countingWriter struct {
	w        io.Writer
	n        int64
	limiter  *RateLimiter
	srcIP    string
	username string
	userKbps int
}

func (c *countingWriter) Write(p []byte) (int, error) {
	if c.limiter != nil {
		_ = c.limiter.Wait(context.Background(), c.srcIP, c.username, c.userKbps, len(p))
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

func removeHopByHop(hdr http.Header) {
	for _, h := range []string{
		"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
		"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		hdr.Del(h)
	}
}
