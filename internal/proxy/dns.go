package proxy

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"eproxy/internal/setting"
)

func (s *Server) dnsResolver() *net.Resolver {
	servers := strings.TrimSpace(s.settings.Get(setting.KeyDNSServers))
	if servers == "" {
		return net.DefaultResolver
	}
	s.resolverMu.Lock()
	defer s.resolverMu.Unlock()
	if s.resolver != nil && s.resolverKey == servers {
		return s.resolver
	}
	s.resolver = buildResolver(servers)
	s.resolverKey = servers
	return s.resolver
}

// dialContext resolves the host via the configured DNS and dials directly.
func (s *Server) dialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return (&net.Dialer{Timeout: 15 * time.Second}).DialContext(ctx, network, address)
	}
	if net.ParseIP(host) != nil {
		return (&net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}).DialContext(ctx, network, address)
	}
	ips := s.lookupIP(host)
	if len(ips) == 0 {
		return nil, fmt.Errorf("dns lookup failed for %s", host)
	}
	var lastErr error
	for _, ip := range ips {
		d := net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// ResolveWith resolves host using an explicit comma-separated DNS server list
// (empty = system resolver). Used by the console DNS tester before saving.
func ResolveWith(servers, host string) ([]string, error) {
	r := buildResolver(servers)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, nil
}

// buildResolver builds a *net.Resolver from a comma/space separated server list.
func buildResolver(servers string) *net.Resolver {
	hosts := parseDNSServers(servers)
	if len(hosts) == 0 {
		return net.DefaultResolver
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			var lastErr error
			for _, h := range hosts {
				conn, err := d.DialContext(ctx, "udp", h)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, fmt.Errorf("all custom DNS servers failed: %w", lastErr)
		},
	}
}

func parseDNSServers(servers string) []string {
	var hosts []string
	for _, tok := range strings.FieldsFunc(servers, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if !strings.Contains(tok, ":") {
			tok += ":53"
		}
		hosts = append(hosts, tok)
	}
	return hosts
}

// ResolveWithServers resolves using an explicit server list (console tester).
func (s *Server) ResolveWithServers(servers, host string) ([]string, error) {
	return ResolveWith(servers, host)
}

// ResolveHost resolves a host with the configured DNS, returning IP strings.
func (s *Server) ResolveHost(host string) ([]string, error) {
	r := s.dnsResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out, nil
}

func (s *Server) lookupIP(host string) []net.IP {
	r := s.dnsResolver()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	ips, err := r.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil
	}
	return ips
}
