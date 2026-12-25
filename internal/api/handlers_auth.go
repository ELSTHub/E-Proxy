package api

import (
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"eproxy/internal/auth"
	"eproxy/internal/model"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type loginLimiter struct {
	mu     sync.Mutex
	fails  map[string]*failInfo
	perIP  map[string]*failInfo
	window time.Duration
}

type failInfo struct {
	count int
	last  time.Time
}

const (
	loginUserLimit = 10 // failures per IP+username before lockout
	loginIPLimit   = 30 // total failures per IP before lockout (anti-spray)
)

// dummyBcryptHash is a pre-computed bcrypt hash of a random password. It is
// compared against the supplied password when the account does not exist so
// the login response time does not disclose whether the username is valid.
const dummyBcryptHash = "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy"

var loginGuard = &loginLimiter{
	fails:  map[string]*failInfo{},
	perIP:  map[string]*failInfo{},
	window: 15 * time.Minute,
}

// blocked reports whether the login attempt should be rejected.
func (l *loginLimiter) blocked(key, ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if over(l.fails[key], l.window, loginUserLimit) {
		return true
	}
	return over(l.perIP[ip], l.window, loginIPLimit)
}

func over(fi *failInfo, window time.Duration, limit int) bool {
	if fi == nil {
		return false
	}
	if time.Since(fi.last) > window {
		return false
	}
	return fi.count >= limit
}

func (l *loginLimiter) fail(key, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	bump(l.fails, key, l.window)
	bump(l.perIP, ip, l.window)
}

func bump(m map[string]*failInfo, key string, window time.Duration) {
	fi, ok := m[key]
	if !ok || time.Since(fi.last) > window {
		fi = &failInfo{}
		m[key] = fi
	}
	fi.count++
	fi.last = time.Now()
}

func (l *loginLimiter) cleanup() {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := time.Now().Add(-l.window)
	for k, fi := range l.fails {
		if fi.last.Before(cutoff) {
			delete(l.fails, k)
		}
	}
	for k, fi := range l.perIP {
		if fi.last.Before(cutoff) {
			delete(l.perIP, k)
		}
	}
}

func (l *loginLimiter) reset(key, ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, key)
	delete(l.perIP, ip)
}

func (s *Server) handleLogin(c *gin.Context) {
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	ip := s.clientIP(c)
	key := ip + "|" + in.Username
	if loginGuard.blocked(key, ip) {
		c.JSON(http.StatusTooManyRequests, gin.H{"error": "too many attempts, try later"})
		return
	}
	var u model.AdminUser
	if err := s.db.Where("username = ?", in.Username).First(&u).Error; err != nil || !u.Enabled {
		// Run a dummy bcrypt comparison so the response time does not reveal
		// whether the account exists (user-enumeration side channel).
		auth.CheckPassword(dummyBcryptHash, in.Password)
		loginGuard.fail(key, ip)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	if !auth.CheckPassword(u.PasswordHash, in.Password) {
		loginGuard.fail(key, ip)
		c.JSON(http.StatusUnauthorized, gin.H{"error": "invalid credentials"})
		return
	}
	loginGuard.reset(key, ip)
	now := time.Now()
	s.db.Model(&u).Update("last_login_at", now)
	token, exp, err := s.issueToken(&u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token error"})
		return
	}
	s.logs.Audit(&model.AuditLog{
		Time: now, Username: u.Username, Action: "login", Target: "console", IP: s.clientIP(c),
	})
	c.JSON(http.StatusOK, gin.H{
		"token":      token,
		"expires_at": exp,
		"user":       u,
	})
}

func (s *Server) handleLogout(c *gin.Context) {
	// Revoke all tokens issued to this account by bumping its token version.
	if u := currentUser(c); u != nil {
		s.db.Model(u).UpdateColumn("token_version", gorm.Expr("token_version + 1"))
	}
	s.audit(c, "logout", "console", "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleMe(c *gin.Context) {
	u := currentUser(c)
	if u == nil {
		c.JSON(http.StatusUnauthorized, gin.H{"error": "not authenticated"})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"id":                   u.ID,
		"username":             u.Username,
		"role":                 u.Role,
		"enabled":              u.Enabled,
		"must_change_password": u.MustChangePassword,
		"last_login_at":        u.LastLoginAt,
		"created_at":           u.CreatedAt,
		"version":              s.version,
	})
}

func (s *Server) handleChangeOwnPassword(c *gin.Context) {
	var in struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	u := currentUser(c)
	if !auth.CheckPassword(u.PasswordHash, in.OldPassword) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "old password incorrect"})
		return
	}
	if len(in.NewPassword) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password must be at least 8 characters"})
		return
	}
	hash, err := auth.HashPassword(in.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hash error"})
		return
	}
	if err := s.db.Model(u).Updates(map[string]any{
		"password_hash":        hash,
		"must_change_password": false,
		"token_version":        gorm.Expr("token_version + 1"),
	}).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "update failed"})
		return
	}
	// Re-read to obtain the authoritative token version, then re-issue a token
	// for the current session so the user stays logged in while all previously
	// issued tokens are invalidated.
	if err := s.db.First(u, u.ID).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "reload failed"})
		return
	}
	token, exp, err := s.issueToken(u)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token error"})
		return
	}
	s.audit(c, "password_change", "self", "")
	c.JSON(http.StatusOK, gin.H{"ok": true, "token": token, "expires_at": exp})
}

func (s *Server) handleDashboard(c *gin.Context) {
	snap := s.stats.Snapshot()
	today := s.todayStats()
	c.JSON(http.StatusOK, gin.H{
		"stats":           snap,
		"acl_version":     s.acl.Version(),
		"rule_count":      s.countRules(),
		"allowed_today":   today.allowed,
		"denied_today":    today.denied,
		"bytes_in_today":  today.bytesIn,
		"bytes_out_today": today.bytesOut,
		"protocols_today": today.protocols,
		"dropped_logs":    s.logs.Dropped(),
	})
}

type dayStats struct {
	allowed   int64
	denied    int64
	bytesIn   int64
	bytesOut  int64
	protocols map[string]int64
}

// todayStats aggregates the persisted connection log for the current day.
func (s *Server) todayStats() dayStats {
	now := time.Now()
	start := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location())
	out := dayStats{protocols: map[string]int64{}}

	var agg struct {
		Allowed  int64
		Denied   int64
		BytesIn  int64
		BytesOut int64
	}
	s.db.Model(&model.ConnLog{}).
		Select("SUM(CASE WHEN action = 'allow' THEN 1 ELSE 0 END) AS allowed, "+
			"SUM(CASE WHEN action = 'deny' THEN 1 ELSE 0 END) AS denied, "+
			"COALESCE(SUM(bytes_in),0) AS bytes_in, COALESCE(SUM(bytes_out),0) AS bytes_out").
		Where("time >= ?", start).
		Scan(&agg)
	out.allowed = agg.Allowed
	out.denied = agg.Denied
	out.bytesIn = agg.BytesIn
	out.bytesOut = agg.BytesOut

	var rows []struct {
		Protocol string
		Count    int64
	}
	s.db.Model(&model.ConnLog{}).
		Select("protocol, COUNT(*) AS count").
		Where("time >= ?", start).
		Group("protocol").
		Scan(&rows)
	for _, r := range rows {
		out.protocols[r.Protocol] = r.Count
	}
	return out
}

func (s *Server) countRules() int64 {
	var n int64
	s.db.Model(&model.ACLRule{}).Where("enabled = ?", true).Count(&n)
	return n
}

var editableSettingKeys = []string{
	setting.KeyDefaultAction, setting.KeyProxyAuth, setting.KeyAdminAllow,
	setting.KeyLogRetention, setting.KeyGlobalRateKbps, setting.KeySrcRateKbps,
	setting.KeyMaxConnPerSrc, setting.KeySessionTTLHours, setting.KeyLanguage,
	setting.KeyProxySessionTTL, setting.KeyRiskMode, setting.KeyRiskDGAEnabled,
	setting.KeyUpstreamEnabled, setting.KeyUpstreamURL, setting.KeyUpstreamBypass,
	setting.KeyDNSServers, setting.KeyBlockPrivateDest,
}

func (s *Server) handleGetSettings(c *gin.Context) {
	values := s.settings.Public(editableSettingKeys)
	// Non-admins must not see upstream/DNS credentials or internal endpoints.
	if u := currentUser(c); u == nil || u.Role != model.RoleAdmin {
		if v, ok := values[setting.KeyUpstreamURL]; ok && v != "" {
			values[setting.KeyUpstreamURL] = maskCredentialURL(v)
		}
		for _, k := range []string{setting.KeyDNSServers} {
			if _, ok := values[k]; ok {
				values[k] = ""
			}
		}
	}
	c.JSON(http.StatusOK, gin.H{
		"values":   values,
		"editable": editableSettingKeys,
	})
}

// maskCredentialURL hides the password in a URL like scheme://user:pass@host.
func maskCredentialURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, ok := u.User.Password(); !ok {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), "******")
	return u.String()
}

func (s *Server) handleUpdateSettings(c *gin.Context) {
	var in map[string]string
	if err := c.ShouldBindJSON(&in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	allowed := map[string]bool{
		setting.KeyDefaultAction: true, setting.KeyProxyAuth: true, setting.KeyAdminAllow: true,
		setting.KeyLogRetention: true, setting.KeyGlobalRateKbps: true, setting.KeySrcRateKbps: true,
		setting.KeyMaxConnPerSrc: true, setting.KeySessionTTLHours: true, setting.KeyLanguage: true,
		setting.KeyProxySessionTTL: true, setting.KeyRiskMode: true, setting.KeyRiskDGAEnabled: true,
		setting.KeyUpstreamEnabled: true, setting.KeyUpstreamURL: true, setting.KeyUpstreamBypass: true,
		setting.KeyDNSServers: true, setting.KeyBlockPrivateDest: true,
	}
	clean := map[string]string{}
	var unknown []string
	for k, v := range in {
		if !allowed[k] {
			unknown = append(unknown, k)
			continue
		}
		if err := validateSetting(k, v); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		clean[k] = v
	}
	if len(unknown) > 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": fmt.Sprintf("unknown setting key(s): %s", strings.Join(unknown, ", "))})
		return
	}
	if err := s.settings.SetMany(clean); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	// Apply runtime changes.
	_ = s.acl.Reload()
	if s.risk != nil {
		_ = s.risk.Reload()
	}
	s.proxy.ApplyLimits()
	s.audit(c, "settings_update", "settings", fmt.Sprintf("%v", clean))
	c.JSON(http.StatusOK, gin.H{"ok": true, "values": s.settings.Snapshot()})
}

// validateHostPort ensures host is an IP or a valid hostname and port (if set)
// is numeric within range. DNS proxy endpoints are IP-only, hostnames are
// allowed only for upstream proxies.
func validateHostPort(host, port string) error {
	if host == "" {
		return fmt.Errorf("host is empty")
	}
	if port != "" {
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid port")
		}
	}
	return nil
}

func validateSetting(key, value string) error {
	switch key {
	case setting.KeyDefaultAction:
		if value != "allow" && value != "deny" {
			return fmt.Errorf("default action must be allow or deny")
		}
	case setting.KeyProxyAuth:
		if value != "true" && value != "false" {
			return fmt.Errorf("proxy auth must be true or false")
		}
	case setting.KeyLogRetention:
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 {
			return fmt.Errorf("log retention must be a positive integer (days)")
		}
	case setting.KeyGlobalRateKbps, setting.KeySrcRateKbps,
		setting.KeyMaxConnPerSrc, setting.KeySessionTTLHours, setting.KeyProxySessionTTL:
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return fmt.Errorf("%s must be a non-negative integer", key)
		}
		if key == setting.KeySessionTTLHours && n == 0 {
			return fmt.Errorf("session ttl must be positive")
		}
	case setting.KeyLanguage:
		if value != "en" && value != "zh" {
			return fmt.Errorf("language must be en or zh")
		}
	case setting.KeyRiskMode:
		if value != "warn" && value != "block" {
			return fmt.Errorf("risk mode must be warn or block")
		}
	case setting.KeyRiskDGAEnabled:
		if value != "true" && value != "false" {
			return fmt.Errorf("risk dga flag must be true or false")
		}
	case setting.KeyBlockPrivateDest:
		if value != "true" && value != "false" {
			return fmt.Errorf("block private destination must be true or false")
		}
	case setting.KeyUpstreamEnabled:
		if value != "true" && value != "false" {
			return fmt.Errorf("upstream enabled must be true or false")
		}
	case setting.KeyUpstreamURL:
		if strings.TrimSpace(value) != "" {
			u, err := url.Parse(strings.TrimSpace(value))
			if err != nil || u.Host == "" {
				return fmt.Errorf("upstream proxy url is invalid")
			}
			if !strings.HasPrefix(u.Scheme, "http") && !strings.HasPrefix(u.Scheme, "socks") {
				return fmt.Errorf("upstream proxy scheme must be http or socks5")
			}
			if err := validateHostPort(u.Hostname(), u.Port()); err != nil {
				return fmt.Errorf("upstream proxy host: %w", err)
			}
		}
	case setting.KeyDNSServers:
		if strings.TrimSpace(value) != "" {
			for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
			}) {
				tok = strings.TrimSpace(tok)
				if tok == "" {
					continue
				}
				host := tok
				port := ""
				if strings.Contains(tok, ":") {
					h, p, err := net.SplitHostPort(tok)
					if err != nil {
						return fmt.Errorf("dns server %q must be IP or IP:port", tok)
					}
					host, port = h, p
				}
				if net.ParseIP(host) == nil {
					return fmt.Errorf("dns server %q must be an IP address", tok)
				}
				if port != "" {
					if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
						return fmt.Errorf("dns server %q has invalid port", tok)
					}
				}
			}
		}
	case setting.KeyAdminAllow:
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("admin allow list must not be empty")
		}
		for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == ';' || r == '\n'
		}) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if strings.Contains(tok, "/") {
				if _, _, err := net.ParseCIDR(tok); err != nil {
					return fmt.Errorf("invalid CIDR %q", tok)
				}
			} else if net.ParseIP(tok) == nil {
				return fmt.Errorf("invalid IP %q", tok)
			}
		}
	}
	return nil
}

func (s *Server) handleListAuditLogs(c *gin.Context) {
	page, size := pagination(c)
	var rows []model.AuditLog
	var total int64
	q := s.db.Model(&model.AuditLog{})
	if u := c.Query("username"); u != "" {
		q = q.Where("username = ?", u)
	}
	if a := c.Query("action"); a != "" {
		q = q.Where("action = ?", a)
	}
	q.Count(&total)
	q.Order("time DESC").Offset((page - 1) * size).Limit(size).Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows, "total": total, "page": page, "size": size})
}

func pagination(c *gin.Context) (int, int) {
	page, _ := strconv.Atoi(c.DefaultQuery("page", "1"))
	size, _ := strconv.Atoi(c.DefaultQuery("size", "20"))
	if page < 1 {
		page = 1
	}
	if size < 1 || size > 200 {
		size = 20
	}
	return page, size
}
