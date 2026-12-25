package acl

import (
	"bytes"
	"fmt"
	"net"
	"strconv"
	"strings"

	"eproxy/internal/model"
)

// ValidateIPList validates an address list and returns parsed matchers.
func ValidateIPList(s string) ([]*ipMatcher, error) { return parseIPList(s) }

// ValidatePorts is exported for API-level validation.
func ValidatePorts(s string) ([]portRange, error) { return parsePorts(s) }

// ValidateHosts is exported for API-level validation.
func ValidateHosts(s string) ([]*hostMatcher, error) { return parseHosts(s) }

// ValidateAddressGroupContent validates the raw content of an address group.
func ValidateAddressGroupContent(s string) error {
	if strings.Contains(s, "@") {
		return fmt.Errorf("address groups cannot reference other groups")
	}
	if _, err := parseHosts(s); err != nil {
		return err
	}
	return nil
}

// ValidatePortGroupContent validates the raw content of a port group.
func ValidatePortGroupContent(s string) error {
	if strings.Contains(s, "@") {
		return fmt.Errorf("port groups cannot reference other groups")
	}
	if _, err := parsePorts(s); err != nil {
		return err
	}
	return nil
}

// ValidateGroupName validates group identifiers.
func ValidateGroupName(name string) error {
	name = strings.TrimSpace(name)
	if name == "" {
		return fmt.Errorf("name is required")
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return fmt.Errorf("group name may only contain letters, digits, '_', '-' and '.'")
		}
	}
	return nil
}

// compile builds a rule, expanding @group references in the address and port
// fields using the provided group maps.
func compile(r model.ACLRule, addrGroups, portGroups map[string]string) (*compiledRule, error) {
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action != "allow" && action != "deny" {
		return nil, fmt.Errorf("invalid action %q", r.Action)
	}
	cr := &compiledRule{id: r.ID, name: r.Name, username: strings.TrimSpace(r.Username), priority: r.Priority, action: action}

	srcIPStr, err := expandRefs(r.SrcIP, addrGroups)
	if err != nil {
		return nil, fmt.Errorf("src_ip: %w", err)
	}
	srcIPs, err := parseIPList(srcIPStr)
	if err != nil {
		return nil, fmt.Errorf("src_ip: %w", err)
	}
	cr.srcIPs = srcIPs

	srcPortStr, err := expandRefs(r.SrcPort, portGroups)
	if err != nil {
		return nil, fmt.Errorf("src_port: %w", err)
	}
	sp, err := parsePorts(srcPortStr)
	if err != nil {
		return nil, fmt.Errorf("src_port: %w", err)
	}
	cr.srcPorts = sp

	for _, m := range splitTokens(r.SrcMAC) {
		cr.srcMACs = append(cr.srcMACs, strings.ToLower(strings.ReplaceAll(m, "-", ":")))
	}

	dstStr, err := expandRefs(r.DstHost, addrGroups)
	if err != nil {
		return nil, fmt.Errorf("dst_host: %w", err)
	}
	dst, err := parseHosts(dstStr)
	if err != nil {
		return nil, fmt.Errorf("dst_host: %w", err)
	}
	cr.dstHosts = dst

	dstPortStr, err := expandRefs(r.DstPort, portGroups)
	if err != nil {
		return nil, fmt.Errorf("dst_port: %w", err)
	}
	dp, err := parsePorts(dstPortStr)
	if err != nil {
		return nil, fmt.Errorf("dst_port: %w", err)
	}
	cr.dstPorts = dp

	cr.pathPrefix = strings.TrimSpace(r.PathPrefix)
	return cr, nil
}

// expandRefs replaces @group tokens with the group's content.
func expandRefs(s string, groups map[string]string) (string, error) {
	if !strings.Contains(s, "@") {
		return s, nil
	}
	var parts []string
	for _, tok := range splitTokens(s) {
		if strings.HasPrefix(tok, "@") {
			name := strings.TrimPrefix(tok, "@")
			content, ok := groups[name]
			if !ok {
				return "", fmt.Errorf("unknown group @%s", name)
			}
			parts = append(parts, content)
			continue
		}
		parts = append(parts, tok)
	}
	return strings.Join(parts, "\n"), nil
}

func splitTokens(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func normalizeIP(ip net.IP) net.IP {
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip.To16()
}

func ipInRange(ip, start, end net.IP) bool {
	a, s, e := normalizeIP(ip), normalizeIP(start), normalizeIP(end)
	if a == nil || s == nil || e == nil {
		return false
	}
	if len(a) != len(s) || len(a) != len(e) {
		return false
	}
	return bytes.Compare(a, s) >= 0 && bytes.Compare(a, e) <= 0
}

// parseIPRange parses "192.168.0.1-192.168.0.10" and "192.168.0.1-10".
// It returns ok=false when the token is not an IP range (e.g. a domain).
func parseIPRange(tok string) (*ipRange, bool, error) {
	idx := strings.Index(tok, "-")
	if idx < 0 {
		return nil, false, nil
	}
	left := strings.TrimSpace(tok[:idx])
	start := net.ParseIP(left)
	if start == nil {
		return nil, false, nil
	}
	right := strings.TrimSpace(tok[idx+1:])
	var end net.IP
	if e := net.ParseIP(right); e != nil {
		end = e
	} else {
		n, err := strconv.Atoi(right)
		if err != nil {
			return nil, true, fmt.Errorf("invalid ip range %q", tok)
		}
		v4 := start.To4()
		if v4 == nil || n < 0 || n > 255 {
			return nil, true, fmt.Errorf("invalid ip range %q", tok)
		}
		end = net.IPv4(v4[0], v4[1], v4[2], byte(n))
	}
	if bytes.Compare(normalizeIP(start), normalizeIP(end)) > 0 {
		return nil, true, fmt.Errorf("invalid ip range (start > end) %q", tok)
	}
	return &ipRange{start: start, end: end}, true, nil
}

func parseIPList(s string) ([]*ipMatcher, error) {
	var out []*ipMatcher
	for _, tok := range splitTokens(s) {
		if rng, ok, err := parseIPRange(tok); err != nil {
			return nil, err
		} else if ok {
			out = append(out, &ipMatcher{rng: rng})
			continue
		}
		if !strings.Contains(tok, "/") {
			ip := net.ParseIP(tok)
			if ip == nil {
				return nil, fmt.Errorf("invalid ip %q", tok)
			}
			out = append(out, &ipMatcher{ip: ip})
			continue
		}
		_, n, err := net.ParseCIDR(tok)
		if err != nil {
			return nil, fmt.Errorf("invalid cidr %q", tok)
		}
		out = append(out, &ipMatcher{cidr: n})
	}
	return out, nil
}

func parseHosts(s string) ([]*hostMatcher, error) {
	var out []*hostMatcher
	for _, tok := range splitTokens(s) {
		if rng, ok, err := parseIPRange(tok); err != nil {
			return nil, err
		} else if ok {
			out = append(out, &hostMatcher{rng: rng})
			continue
		}
		lower := strings.ToLower(tok)
		if strings.Contains(tok, "/") {
			_, n, err := net.ParseCIDR(tok)
			if err != nil {
				return nil, fmt.Errorf("invalid cidr %q", tok)
			}
			out = append(out, &hostMatcher{cidr: n})
			continue
		}
		if ip := net.ParseIP(tok); ip != nil {
			out = append(out, &hostMatcher{ip: ip})
			continue
		}
	if strings.HasPrefix(lower, "*.") {
			if len(lower) <= 2 {
				return nil, fmt.Errorf("invalid wildcard %q", tok)
			}
			out = append(out, &hostMatcher{domain: lower, suffix: true})
			continue
		}
		if lower == "*" {
			out = append(out, &hostMatcher{domain: "*", suffix: true})
			continue
		}
		// Tokens that look like an IPv4 address (only digits and dots) but fail
		// net.ParseIP are invalid — don't let them fall through to the domain
		// matcher where "999.999.0.1" would pass as a bogus hostname.
		if looksLikeIPv4(lower) {
			return nil, fmt.Errorf("invalid ip %q", tok)
		}
		if !validDomain(lower) {
			return nil, fmt.Errorf("invalid host %q", tok)
		}
		out = append(out, &hostMatcher{domain: lower})
	}
	return out, nil
}

// looksLikeIPv4 reports whether s consists solely of digits and dots (i.e. it
// was probably meant to be an IPv4 literal).
func looksLikeIPv4(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r == '.') {
			return false
		}
	}
	return strings.Contains(s, ".")
}

// validDomain reports whether s looks like a hostname / domain.
func validDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	labels := strings.Split(s, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
	}
	return true
}

func parsePorts(s string) ([]portRange, error) {
	var out []portRange
	for _, tok := range splitTokens(s) {
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			lo, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
			hi, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
			if err1 != nil || err2 != nil || lo < 0 || hi < lo || hi > 65535 {
				return nil, fmt.Errorf("invalid port range %q", tok)
			}
			out = append(out, portRange{lo, hi})
			continue
		}
		p, err := strconv.Atoi(tok)
		if err != nil || p < 0 || p > 65535 {
			return nil, fmt.Errorf("invalid port %q", tok)
		}
		out = append(out, portRange{p, p})
	}
	return out, nil
}
