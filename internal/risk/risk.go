package risk

import (
	"bytes"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"eproxy/internal/model"
	"eproxy/internal/setting"

	"gorm.io/gorm"
)

// Hit describes a single risk match.
type Hit struct {
	Target    string `json:"target"`
	Entry     string `json:"entry"`
	MatchedOn string `json:"matched_on"`
	Heuristic bool   `json:"heuristic"`
}

// Matcher evaluates destinations against the high-risk library.
type Matcher struct {
	db       *gorm.DB
	settings *setting.Manager

	mu       sync.RWMutex
	domains  []domainEntry
	regexes  []regexEntry
	ipNets   []*net.IPNet
	ipRanges []ipRange
	version  uint64
}

type domainEntry struct {
	pattern  string
	wildcard bool
	domain   string
}

type regexEntry struct {
	entry string
	re    *regexp.Regexp
}

type ipRange struct {
	start net.IP
	end   net.IP
}

func NewMatcher(db *gorm.DB, settings *setting.Manager) (*Matcher, error) {
	m := &Matcher{db: db, settings: settings}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Matcher) Version() uint64 { return atomic.LoadUint64(&m.version) }

// Classify returns the inferred type for a pattern.
func Classify(pattern string) (string, error) {
	p := strings.TrimSpace(pattern)
	if p == "" {
		return "", fmt.Errorf("empty pattern")
	}
	if strings.HasPrefix(p, "/") && strings.HasSuffix(p, "/") && len(p) > 2 {
		if _, err := regexp.Compile(p[1 : len(p)-1]); err != nil {
			return "", fmt.Errorf("invalid regex: %w", err)
		}
		return "regex", nil
	}
	if strings.Contains(p, "/") || net.ParseIP(p) != nil || looksLikeIPRange(p) {
		if _, _, err := parseIPPattern(p); err != nil {
			return "", err
		}
		return "ip", nil
	}
	if strings.HasPrefix(p, "*.") {
		if len(p) <= 2 {
			return "", fmt.Errorf("invalid wildcard %q", p)
		}
		return "wildcard", nil
	}
	if !validDomain(strings.ToLower(p)) {
		return "", fmt.Errorf("invalid domain %q", p)
	}
	return "domain", nil
}

func (m *Matcher) Reload() error {
	var rows []model.RiskEntry
	if err := m.db.Where("enabled = ?", true).Find(&rows).Error; err != nil {
		return err
	}
	var domains []domainEntry
	var regexes []regexEntry
	var nets []*net.IPNet
	var ranges []ipRange
	for _, r := range rows {
		p := strings.TrimSpace(r.Pattern)
		typ := r.Type
		if typ == "" {
			typ, _ = Classify(p)
		}
		switch typ {
		case "regex":
			body := p
			if strings.HasPrefix(p, "/") && strings.HasSuffix(p, "/") {
				body = p[1 : len(p)-1]
			}
			re, err := regexp.Compile(body)
			if err != nil {
				continue
			}
			regexes = append(regexes, regexEntry{entry: p, re: re})
		case "wildcard":
			domains = append(domains, domainEntry{pattern: p, wildcard: true, domain: strings.ToLower(strings.TrimPrefix(p, "*."))})
		case "ip":
			if n, rng, err := parseIPPattern(p); err == nil {
				if n != nil {
					nets = append(nets, n)
				}
				if rng != nil {
					ranges = append(ranges, *rng)
				}
			}
		default:
			domains = append(domains, domainEntry{pattern: p, domain: strings.ToLower(p)})
		}
	}
	m.mu.Lock()
	m.domains = domains
	m.regexes = regexes
	m.ipNets = nets
	m.ipRanges = ranges
	atomic.AddUint64(&m.version, 1)
	m.mu.Unlock()
	return nil
}

// CheckDomain reports risk hits for a destination host name.
func (m *Matcher) CheckDomain(host string) []Hit {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil
	}
	m.mu.RLock()
	domains := m.domains
	regexes := m.regexes
	m.mu.RUnlock()

	var hits []Hit
	for _, d := range domains {
		if d.wildcard {
			if host == d.domain || strings.HasSuffix(host, "."+d.domain) {
				hits = append(hits, Hit{Target: host, Entry: d.pattern, MatchedOn: "wildcard"})
			}
			continue
		}
		if host == d.domain {
			hits = append(hits, Hit{Target: host, Entry: d.pattern, MatchedOn: "domain"})
		}
	}
	for _, r := range regexes {
		if r.re.MatchString(host) {
			hits = append(hits, Hit{Target: host, Entry: r.entry, MatchedOn: "regex"})
		}
	}
	if m.settings.GetBool(setting.KeyRiskDGAEnabled) && isRandomDomain(host) {
		hits = append(hits, Hit{Target: host, Entry: "(dga-heuristic)", MatchedOn: "heuristic", Heuristic: true})
	}
	return hits
}

// CheckIP reports risk hits for a destination IP.
func (m *Matcher) CheckIP(ip net.IP) []Hit {
	if ip == nil {
		return nil
	}
	m.mu.RLock()
	nets := m.ipNets
	ranges := m.ipRanges
	m.mu.RUnlock()
	var hits []Hit
	for _, n := range nets {
		if n.Contains(ip) {
			hits = append(hits, Hit{Target: ip.String(), Entry: n.String(), MatchedOn: "ip"})
		}
	}
	for _, r := range ranges {
		if ipInRange(ip, r.start, r.end) {
			hits = append(hits, Hit{Target: ip.String(), Entry: fmt.Sprintf("%s-%s", r.start, r.end), MatchedOn: "ip-range"})
		}
	}
	return hits
}

// Check evaluates a host that may be a domain or an IP literal.
func (m *Matcher) Check(host string) []Hit {
	host = strings.TrimSpace(host)
	if ip := net.ParseIP(host); ip != nil {
		return m.CheckIP(ip)
	}
	return m.CheckDomain(host)
}

func parseIPPattern(p string) (*net.IPNet, *ipRange, error) {
	if strings.Contains(p, "/") {
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid cidr %q", p)
		}
		return n, nil, nil
	}
	if rng, ok, err := parseIPRange(p); err != nil {
		return nil, nil, err
	} else if ok {
		return nil, rng, nil
	}
	ip := net.ParseIP(p)
	if ip == nil {
		return nil, nil, fmt.Errorf("invalid ip %q", p)
	}
	bits := 32
	if ip.To4() == nil {
		bits = 128
	}
	_, n, err := net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), bits))
	if err != nil {
		return nil, nil, err
	}
	return n, nil, nil
}

func looksLikeIPRange(p string) bool {
	idx := strings.Index(p, "-")
	if idx < 0 {
		return false
	}
	return net.ParseIP(strings.TrimSpace(p[:idx])) != nil
}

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
		return nil, true, fmt.Errorf("invalid ip range %q", tok)
	}
	return &ipRange{start: start, end: end}, true, nil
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
	if a == nil || s == nil || e == nil || len(a) != len(s) || len(a) != len(e) {
		return false
	}
	return bytes.Compare(a, s) >= 0 && bytes.Compare(a, e) <= 0
}

// isRandomDomain flags DGA-like subdomains such as v51124-3a.qpon or
// v371841-ac.com: a leading label of the form v<digits>-<letters>.
var dgaLabelRe = regexp.MustCompile(`^v\d{4,}-[a-z]{2,4}$`)

func isRandomDomain(host string) bool {
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if dgaLabelRe.MatchString(l) {
			return true
		}
	}
	return false
}

func validDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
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
