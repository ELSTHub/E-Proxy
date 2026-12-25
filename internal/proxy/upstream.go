package proxy

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"eproxy/internal/setting"

	"golang.org/x/net/proxy"
)

// upstream describes an optional upstream proxy that all egress traffic is
// routed through. It supports http and socks5 proxies.
type upstream struct {
	enabled bool
	rawURL  string
	scheme  string
	addr    string
	auth    string
	bypass  []string // host/CIDR suffixes that should connect directly

	direct func(ctx context.Context, network, address string) (net.Conn, error)
}

func (s *Server) upstreamConfig() *upstream {
	enabled := s.settings.GetBool(setting.KeyUpstreamEnabled)
	raw := strings.TrimSpace(s.settings.Get(setting.KeyUpstreamURL))
	up := &upstream{enabled: enabled, rawURL: raw}
	up.direct = s.dialContext
	if !enabled || raw == "" {
		return up
	}
	u, err := url.Parse(raw)
	if err != nil {
		return up
	}
	up.scheme = strings.ToLower(u.Scheme)
	host := u.Host
	if !strings.Contains(host, ":") {
		switch up.scheme {
		case "socks5", "socks5h":
			host += ":1080"
		default:
			host += ":8080"
		}
	}
	up.addr = host
	if u.User != nil {
		pass, _ := u.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		up.auth = "Basic " + token
	}
	for _, b := range strings.FieldsFunc(s.settings.Get(setting.KeyUpstreamBypass), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		if b = strings.TrimSpace(b); b != "" {
			up.bypass = append(up.bypass, b)
		}
	}
	return up
}

func (u *upstream) isSOCKS() bool {
	return u.scheme == "socks5" || u.scheme == "socks5h" || u.scheme == "socks"
}

// bypasses reports whether host should be reached directly (no upstream).
func (u *upstream) bypasses(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	ip := net.ParseIP(host)
	for _, b := range u.bypass {
		lb := strings.ToLower(b)
		if ip != nil {
			if strings.Contains(lb, "/") {
				if _, n, err := net.ParseCIDR(lb); err == nil && n.Contains(ip) {
					return true
				}
				continue
			}
			if net.ParseIP(lb) != nil && net.ParseIP(lb).Equal(ip) {
				return true
			}
			continue
		}
		if host == lb || strings.HasSuffix(host, "."+lb) {
			return true
		}
	}
	return false
}

// dialContext dials target (host:port) either directly or via the upstream.
// For SOCKS5 upstreams the hostname is sent to the proxy for remote resolution.
func (u *upstream) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	if !u.enabled || u.rawURL == "" || u.bypasses(host) {
		if u.direct != nil {
			return u.direct(ctx, network, address)
		}
		return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, address)
	}
	if u.isSOCKS() {
		return u.dialSOCKS(ctx, host, port)
	}
	return u.dialHTTPConnect(ctx, address)
}

func (u *upstream) dialSOCKS(ctx context.Context, host, port string) (net.Conn, error) {
	var auth *proxy.Auth
	if u.auth != "" {
		if u2, err := url.Parse(u.rawURL); err == nil && u2.User != nil {
			pass, _ := u2.User.Password()
			auth = &proxy.Auth{User: u2.User.Username(), Password: pass}
		}
	}
	d, err := proxy.SOCKS5("tcp", u.addr, auth, &net.Dialer{Timeout: 15 * time.Second})
	if err != nil {
		return nil, err
	}
	type ctxDialer interface {
		DialContext(ctx context.Context, network, address string) (net.Conn, error)
	}
	if cd, ok := d.(ctxDialer); ok {
		return cd.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	}
	return d.Dial("tcp", net.JoinHostPort(host, port))
}

// dialHTTPConnect establishes a tunnel through an upstream HTTP proxy using
// the CONNECT method. It is used for CONNECT/SOCKS egress and HTTPS.
func (u *upstream) dialHTTPConnect(ctx context.Context, target string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, fmt.Errorf("upstream connect: %w", err)
	}
	req := fmt.Sprintf("CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u.auth != "" {
		req += "Proxy-Authorization: " + u.auth + "\r\n"
	}
	req += "\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	// Read status line and headers.
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1)
	for {
		if _, err := conn.Read(tmp); err != nil {
			conn.Close()
			return nil, fmt.Errorf("upstream CONNECT read: %w", err)
		}
		buf = append(buf, tmp[0])
		if len(buf) >= 4 && string(buf[len(buf)-4:]) == "\r\n\r\n" {
			break
		}
		if len(buf) > 16*1024 {
			conn.Close()
			return nil, fmt.Errorf("upstream CONNECT: response too large")
		}
	}
	_ = conn.SetReadDeadline(time.Time{})
	statusLine := strings.SplitN(string(buf), "\r\n", 2)[0]
	// Strictly parse "HTTP/x.y <code> ..." and require code 200.
	fields := strings.Fields(statusLine)
	if len(fields) < 2 || !strings.HasPrefix(fields[0], "HTTP/") {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT: malformed status line %q", statusLine)
	}
	code, err := strconv.Atoi(fields[1])
	if err != nil || code != 200 {
		conn.Close()
		return nil, fmt.Errorf("upstream CONNECT rejected: %s", statusLine)
	}
	return conn, nil
}

// httpTransportProxy returns a Proxy function for http.Transport so plaintext
// HTTP requests are forwarded through an HTTP upstream proxy.
func (u *upstream) httpProxyFunc() func(*http.Request) (*url.URL, error) {
	if !u.enabled || u.rawURL == "" || u.isSOCKS() {
		return nil
	}
	pu, err := url.Parse(u.rawURL)
	if err != nil {
		return nil
	}
	return func(req *http.Request) (*url.URL, error) {
		if u.bypasses(req.URL.Hostname()) {
			return nil, nil
		}
		return pu, nil
	}
}
