package acl

import (
	"net"
	"testing"

	"eproxy/internal/model"
)

func TestParsePorts(t *testing.T) {
	cases := []struct {
		in      string
		port    int
		matched bool
	}{
		{"80", 80, true},
		{"80", 81, false},
		{"1000-2000", 1500, true},
		{"1000-2000", 2001, false},
		{"80,443,8000-8080", 8080, true},
		{"80,443,8000-8080", 9000, false},
	}
	for _, c := range cases {
		ranges, err := parsePorts(c.in)
		if err != nil {
			t.Fatalf("parse %q: %v", c.in, err)
		}
		if got := matchPort(ranges, c.port); got != c.matched {
			t.Errorf("ports %q port %d = %v, want %v", c.in, c.port, got, c.matched)
		}
	}
	if _, err := parsePorts("99999"); err == nil {
		t.Error("expected error for out-of-range port")
	}
	if _, err := parsePorts("2000-1000"); err == nil {
		t.Error("expected error for reversed range")
	}
}

func TestHostMatching(t *testing.T) {
	matchers, err := parseHosts("*.example.com, api.test.com, 10.0.0.0/8, 192.168.1.5")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host  string
		ip    string
		match bool
	}{
		{"a.example.com", "", true},
		{"example.com", "", true},
		{"badexample.com", "", false},
		{"api.test.com", "", true},
		{"other.test.com", "", false},
		{"foo", "10.1.2.3", true},
		{"foo", "11.1.2.3", false},
		{"192.168.1.5", "", true},
		{"192.168.1.6", "", false},
	}
	for _, c := range cases {
		req := &Request{DstHost: c.host}
		if c.ip != "" {
			req.DstIP = net.ParseIP(c.ip)
		}
		got := false
		for _, m := range matchers {
			if m.matches(req) {
				got = true
				break
			}
		}
		if got != c.match {
			t.Errorf("host %q ip %q = %v, want %v", c.host, c.ip, got, c.match)
		}
	}
}

func TestRulePathAndProtocol(t *testing.T) {
	rule, err := compile(ruleFrom("allow", "", "", "", "", "/api/"), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	httpReq := &Request{Protocol: "http", Path: "/api/v1/users"}
	if !rule.matches(httpReq, true) {
		t.Error("http path prefix should match")
	}
	httpsReq := &Request{Protocol: "https", Path: "/api/v1/users"}
	if rule.matches(httpsReq, false) {
		t.Error("path rule should not match https connect")
	}
}

func TestSourceIPMatching(t *testing.T) {
	rule, err := compile(ruleFrom("allow", "192.168.1.0/24, 10.0.0.1", "", "", "", ""), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !rule.matches(&Request{SrcIP: net.ParseIP("192.168.1.55")}, false) {
		t.Error("expected cidr match")
	}
	if !rule.matches(&Request{SrcIP: net.ParseIP("10.0.0.1")}, false) {
		t.Error("expected single ip match")
	}
	if rule.matches(&Request{SrcIP: net.ParseIP("10.0.0.2")}, false) {
		t.Error("unexpected match")
	}
}

func ACLRuleForTest(name, username, action string, priority int) model.ACLRule {
	return model.ACLRule{Name: name, Username: username, Action: action, Priority: priority, Enabled: true}
}

func ruleFrom(action, srcIP, srcPort, srcMAC, dstPort, path string) (r model.ACLRule) {
	r.Action = action
	r.SrcIP = srcIP
	r.SrcPort = srcPort
	r.SrcMAC = srcMAC
	r.DstPort = dstPort
	r.PathPrefix = path
	return r
}

func TestUserRulePrecedence(t *testing.T) {
	e := &Engine{defaultAct: "deny"}
	global, _ := compile(ACLRuleForTest("global-allow", "", "allow", 100), nil, nil)
	userDeny, _ := compile(ACLRuleForTest("user-deny", "alice", "deny", 50), nil, nil)
	userAllow, _ := compile(ACLRuleForTest("user-allow", "bob", "allow", 50), nil, nil)
	e.rules = []*compiledRule{global}
	e.userRules = map[string][]*compiledRule{"alice": {userDeny}, "bob": {userAllow}}

	// alice: user deny wins over global allow (even though lower priority).
	if d := e.Evaluate(&Request{Username: "alice", DstHost: "x.com"}); d.Action != "deny" || d.RuleName != "user-deny" {
		t.Errorf("alice want user-deny, got %+v", d)
	}
	// bob: user allow.
	if d := e.Evaluate(&Request{Username: "bob", DstHost: "x.com"}); d.Action != "allow" || d.RuleName != "user-allow" {
		t.Errorf("bob want user-allow, got %+v", d)
	}
	// carol: no user rules -> global allow.
	if d := e.Evaluate(&Request{Username: "carol", DstHost: "x.com"}); d.Action != "allow" || d.RuleName != "global-allow" {
		t.Errorf("carol want global-allow, got %+v", d)
	}
	// anonymous: global allow.
	if d := e.Evaluate(&Request{DstHost: "x.com"}); d.Action != "allow" {
		t.Errorf("anon want allow, got %+v", d)
	}
}

func TestIPRange(t *testing.T) {
	ms, err := parseIPList("192.168.0.1-192.168.0.10, 10.0.0.1-5, 172.16.0.1")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ip    string
		match bool
	}{
		{"192.168.0.1", true},
		{"192.168.0.10", true},
		{"192.168.0.11", false},
		{"10.0.0.5", true},
		{"10.0.0.6", false},
		{"172.16.0.1", true},
		{"172.16.0.2", false},
	}
	for _, c := range cases {
		ip := net.ParseIP(c.ip)
		got := false
		for _, m := range ms {
			if m.matches(ip) {
				got = true
			}
		}
		if got != c.match {
			t.Errorf("ip %s = %v, want %v", c.ip, got, c.match)
		}
	}
	if _, _, err := parseIPRange("192.168.0.10-192.168.0.1"); err == nil {
		t.Error("expected start>end error")
	}
}

func TestGroupExpansion(t *testing.T) {
	addr := map[string]string{"net": "10.0.0.0/8\n10.1.0.1-10.1.0.9"}
	port := map[string]string{"common": "80,443,8000-8080"}
	rule, err := compile(ruleFrom("allow", "@net", "", "", "@common", ""), addr, port)
	if err != nil {
		t.Fatal(err)
	}
	if !rule.matches(&Request{SrcIP: net.ParseIP("10.1.2.3"), DstPort: 443}, false) {
		t.Error("expected group match")
	}
	if rule.matches(&Request{SrcIP: net.ParseIP("11.1.2.3"), DstPort: 443}, false) {
		t.Error("unexpected src group match")
	}
	if rule.matches(&Request{SrcIP: net.ParseIP("10.1.2.3"), DstPort: 9000}, false) {
		t.Error("unexpected port group match")
	}
	if _, err := compile(ruleFrom("allow", "@missing", "", "", "", ""), addr, port); err == nil {
		t.Error("expected unknown group error")
	}
}
