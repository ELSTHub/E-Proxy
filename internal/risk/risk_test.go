package risk

import (
	"regexp"
	"testing"

	"eproxy/internal/model"
)

func testMatcher(t *testing.T, entries []model.RiskEntry) *Matcher {
	t.Helper()
	m := &Matcher{}
	for _, r := range entries {
		typ, err := Classify(r.Pattern)
		if err != nil {
			t.Fatalf("classify %q: %v", r.Pattern, err)
		}
		switch typ {
		case "regex":
			body := r.Pattern[1 : len(r.Pattern)-1]
			m.regexes = append(m.regexes, regexEntry{entry: r.Pattern, re: regexp.MustCompile(body)})
		case "wildcard":
			m.domains = append(m.domains, domainEntry{pattern: r.Pattern, wildcard: true, domain: r.Pattern[2:]})
		case "ip":
			if n, rng, err := parseIPPattern(r.Pattern); err == nil {
				if n != nil {
					m.ipNets = append(m.ipNets, n)
				}
				if rng != nil {
					m.ipRanges = append(m.ipRanges, *rng)
				}
			}
		default:
			m.domains = append(m.domains, domainEntry{pattern: r.Pattern, domain: r.Pattern})
		}
	}
	return m
}

func matchDomains(m *Matcher, host string) bool {
	for _, d := range m.domains {
		if d.wildcard {
			if host == d.domain || hasSuffixDot(host, d.domain) {
				return true
			}
			continue
		}
		if host == d.domain {
			return true
		}
	}
	return false
}

func hasSuffixDot(host, domain string) bool {
	return len(host) > len(domain)+1 && host[len(host)-len(domain)-1:] == "."+domain
}

func TestClassify(t *testing.T) {
	cases := map[string]string{
		"evil.com":                  "domain",
		"*.v51124-3a.qpon":          "wildcard",
		"/^v\\d+-[a-z]{2}\\.qpon$/": "regex",
		"10.0.0.0/8":                "ip",
		"192.168.0.1-10":            "ip",
		"1.2.3.4":                   "ip",
	}
	for p, want := range cases {
		got, err := Classify(p)
		if err != nil {
			t.Errorf("classify %q: %v", p, err)
			continue
		}
		if got != want {
			t.Errorf("classify %q = %s, want %s", p, got, want)
		}
	}
}

func TestDomainMatching(t *testing.T) {
	m := testMatcher(t, []model.RiskEntry{
		{Pattern: "*.v51124-3a.qpon", Type: "wildcard"},
		{Pattern: "evil.com", Type: "domain"},
	})
	if !matchDomains(m, "abc.v51124-3a.qpon") {
		t.Error("expected wildcard subdomain hit")
	}
	if !matchDomains(m, "v51124-3a.qpon") {
		t.Error("expected wildcard apex hit")
	}
	if !matchDomains(m, "evil.com") {
		t.Error("expected exact hit")
	}
	if matchDomains(m, "safe.com") {
		t.Error("unexpected hit")
	}
}

func TestDGAMatching(t *testing.T) {
	for _, h := range []string{"abc.v591031-aa.qpon", "abc.v371841-ac.com"} {
		if !isRandomDomain(h) {
			t.Errorf("expected DGA heuristic to flag %s", h)
		}
	}
	if isRandomDomain("www.example.com") {
		t.Error("normal domain flagged as DGA")
	}
}
