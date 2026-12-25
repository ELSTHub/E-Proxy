package acl

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"eproxy/internal/model"
	"eproxy/internal/setting"

	"gorm.io/gorm"
)

// Request describes a connection to be evaluated against ACL rules.
type Request struct {
	Protocol string
	Username string
	SrcIP    net.IP
	SrcPort  int
	SrcMAC   string
	DstHost  string
	DstIP    net.IP
	DstPort  int
	Path     string
}

// Decision is the evaluation result.
type Decision struct {
	Action   string `json:"action"`
	RuleID   uint   `json:"rule_id"`
	RuleName string `json:"rule_name"`
	Reason   string `json:"reason"`
	Version  uint64 `json:"version"`
}

type portRange struct {
	lo, hi int
}

// ipRange is an inclusive range between two IPs (IPv4 or IPv6).
type ipRange struct {
	start net.IP
	end   net.IP
}

// ipMatcher matches a single IP against a CIDR, exact IP or range.
type ipMatcher struct {
	cidr *net.IPNet
	ip   net.IP
	rng  *ipRange
}

func (m *ipMatcher) matches(ip net.IP) bool {
	if ip == nil {
		return false
	}
	switch {
	case m.cidr != nil:
		return m.cidr.Contains(ip)
	case m.ip != nil:
		return m.ip.Equal(ip)
	case m.rng != nil:
		return ipInRange(ip, m.rng.start, m.rng.end)
	}
	return false
}

type hostMatcher struct {
	domain string
	suffix bool
	cidr   *net.IPNet
	ip     net.IP
	rng    *ipRange
}

func (m *hostMatcher) matches(req *Request) bool {
	host := strings.ToLower(strings.TrimSuffix(req.DstHost, "."))
	ip := req.DstIP
	if ip == nil {
		if p := net.ParseIP(host); p != nil {
			ip = p
		}
	}
	switch {
	case m.cidr != nil:
		return ip != nil && m.cidr.Contains(ip)
	case m.ip != nil:
		return ip != nil && m.ip.Equal(ip)
	case m.rng != nil:
		return ip != nil && ipInRange(ip, m.rng.start, m.rng.end)
	case m.suffix:
		return host == strings.TrimPrefix(m.domain, "*.") || strings.HasSuffix(host, m.domain[1:])
	default:
		return host == m.domain
	}
}

type compiledRule struct {
	id         uint
	name       string
	username   string
	priority   int
	action     string
	srcIPs     []*ipMatcher
	srcPorts   []portRange
	srcMACs    []string
	dstHosts   []*hostMatcher
	dstPorts   []portRange
	pathPrefix string
}

func (r *compiledRule) matches(req *Request, hasPath bool) bool {
	if len(r.srcIPs) > 0 {
		ok := false
		for _, m := range r.srcIPs {
			if m.matches(req.SrcIP) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.srcPorts) > 0 && !matchPort(r.srcPorts, req.SrcPort) {
		return false
	}
	if len(r.srcMACs) > 0 {
		mac := strings.ToLower(strings.ReplaceAll(req.SrcMAC, "-", ":"))
		ok := false
		for _, m := range r.srcMACs {
			if m == mac {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.dstHosts) > 0 {
		ok := false
		for _, m := range r.dstHosts {
			if m.matches(req) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.dstPorts) > 0 && !matchPort(r.dstPorts, req.DstPort) {
		return false
	}
	if r.pathPrefix != "" {
		if !hasPath {
			return false
		}
		if !strings.HasPrefix(req.Path, r.pathPrefix) {
			return false
		}
	}
	return true
}

func matchPort(ranges []portRange, port int) bool {
	if port < 0 {
		return false
	}
	for _, p := range ranges {
		if port >= p.lo && port <= p.hi {
			return true
		}
	}
	return false
}

// Engine evaluates ACL rules from an in-memory snapshot.
type Engine struct {
	db         *gorm.DB
	settings   *setting.Manager
	mu         sync.RWMutex
	rules      []*compiledRule            // global rules (username == "")
	userRules  map[string][]*compiledRule // keyed by username
	version    uint64
	defaultAct string
}

func NewEngine(db *gorm.DB, settings *setting.Manager) (*Engine, error) {
	e := &Engine{db: db, settings: settings}
	if err := e.Reload(); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Engine) Version() uint64 { return atomic.LoadUint64(&e.version) }

// GroupNames returns the available address/port group names for validation.
func (e *Engine) GroupNames() (addr []string, port []string) {
	return groupNames(e.db)
}

func groupNames(db *gorm.DB) (addr []string, port []string) {
	var ag []model.AddressGroup
	var pg []model.PortGroup
	db.Find(&ag)
	db.Find(&pg)
	for _, g := range ag {
		addr = append(addr, g.Name)
	}
	for _, g := range pg {
		port = append(port, g.Name)
	}
	return
}

func (e *Engine) Reload() error {
	var rows []model.ACLRule
	if err := e.db.Find(&rows).Error; err != nil {
		return err
	}
	addrGroups, portGroups := loadGroupMaps(e.db)

	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Priority != rows[j].Priority {
			return rows[i].Priority > rows[j].Priority
		}
		return rows[i].ID < rows[j].ID
	})
	compiled := make([]*compiledRule, 0, len(rows))
	userRules := map[string][]*compiledRule{}
	for _, r := range rows {
		if !r.Enabled {
			continue
		}
		cr, err := compile(r, addrGroups, portGroups)
		if err != nil {
			return fmt.Errorf("rule %d (%s): %w", r.ID, r.Name, err)
		}
		if cr.username == "" {
			compiled = append(compiled, cr)
		} else {
			userRules[cr.username] = append(userRules[cr.username], cr)
		}
	}
	def := strings.ToLower(strings.TrimSpace(e.settings.Get(setting.KeyDefaultAction)))
	if def != "allow" {
		def = "deny"
	}
	e.mu.Lock()
	e.rules = compiled
	e.userRules = userRules
	e.defaultAct = def
	newVersion := atomic.LoadUint64(&e.version) + 1
	atomic.StoreUint64(&e.version, newVersion)
	e.mu.Unlock()
	return nil
}

func loadGroupMaps(db *gorm.DB) (map[string]string, map[string]string) {
	var ag []model.AddressGroup
	var pg []model.PortGroup
	db.Find(&ag)
	db.Find(&pg)
	addrMap := make(map[string]string, len(ag))
	for _, g := range ag {
		addrMap[g.Name] = g.Content
	}
	portMap := make(map[string]string, len(pg))
	for _, g := range pg {
		portMap[g.Name] = g.Content
	}
	return addrMap, portMap
}

func (e *Engine) Evaluate(req *Request) Decision {
	e.mu.RLock()
	rules := e.rules
	var userRules []*compiledRule
	if req.Username != "" {
		userRules = e.userRules[req.Username]
	}
	def := e.defaultAct
	ver := atomic.LoadUint64(&e.version)
	e.mu.RUnlock()

	hasPath := req.Protocol == "http" && req.Path != ""
	// Per-user rules are evaluated first and take precedence over global rules.
	for _, r := range userRules {
		if r.matches(req, hasPath) {
			return Decision{Action: r.action, RuleID: r.id, RuleName: r.name, Reason: "matched user rule", Version: ver}
		}
	}
	for _, r := range rules {
		if r.matches(req, hasPath) {
			return Decision{Action: r.action, RuleID: r.id, RuleName: r.name, Reason: "matched rule", Version: ver}
		}
	}
	return Decision{Action: def, Reason: "default policy", Version: ver}
}
