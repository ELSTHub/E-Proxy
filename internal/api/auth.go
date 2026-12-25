package api

import (
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"eproxy/internal/model"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

type claims struct {
	UserID       uint   `json:"uid"`
	Username     string `json:"username"`
	Role         string `json:"role"`
	TokenVersion int    `json:"tv"`
	jwt.RegisteredClaims
}

func (s *Server) jwtSecret() []byte {
	// The secret is always generated at startup (see ensureJWTSecret); there is
	// deliberately no weak hard-coded fallback.
	return []byte(s.settings.Get(setting.KeyJWTSecret))
}

func (s *Server) issueToken(u *model.AdminUser) (string, time.Time, error) {
	ttl := s.settings.GetInt(setting.KeySessionTTLHours)
	if ttl <= 0 {
		ttl = 12
	}
	exp := time.Now().Add(time.Duration(ttl) * time.Hour)
	cl := &claims{
		UserID:       u.ID,
		Username:     u.Username,
		Role:         u.Role,
		TokenVersion: u.TokenVersion,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(exp),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
			Subject:   u.Username,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, cl)
	str, err := tok.SignedString(s.jwtSecret())
	return str, exp, err
}

func (s *Server) parseToken(str string) (*claims, error) {
	cl := &claims{}
	tok, err := jwt.ParseWithClaims(str, cl, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return s.jwtSecret(), nil
	})
	if err != nil || !tok.Valid {
		return nil, errors.New("invalid token")
	}
	return cl, nil
}

func (s *Server) authMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		header := c.GetHeader("Authorization")
		if !strings.HasPrefix(header, "Bearer ") {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "missing token"})
			return
		}
		cl, err := s.parseToken(strings.TrimSpace(header[len("Bearer "):]))
		if err != nil {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "invalid token"})
			return
		}
		var u model.AdminUser
		if err := s.db.First(&u, cl.UserID).Error; err != nil || !u.Enabled {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "user disabled"})
			return
		}
		if cl.TokenVersion != u.TokenVersion {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "session expired"})
			return
		}
		// Accounts flagged to change their password may only reach the endpoints
		// needed to do so (and to read their own profile / log out).
		if u.MustChangePassword && !mustChangeAllowed(c) {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
				"error":                "password change required",
				"must_change_password": true,
			})
			return
		}
		c.Set("user", &u)
		c.Set("claims", cl)
		c.Next()
	}
}

func (s *Server) adminOnly() gin.HandlerFunc {
	return func(c *gin.Context) {
		u := currentUser(c)
		if u == nil || u.Role != model.RoleAdmin {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "admin only"})
			return
		}
		c.Next()
	}
}

// mustChangeAllowed lists the paths a flagged account may still use.
func mustChangeAllowed(c *gin.Context) bool {
	switch c.Request.URL.Path {
	case "/api/me", "/api/logout", "/api/me/password",
		"/api/public/config", "/api/setup/status":
		return true
	}
	return false
}

func currentUser(c *gin.Context) *model.AdminUser {
	v, ok := c.Get("user")
	if !ok {
		return nil
	}
	u, _ := v.(*model.AdminUser)
	return u
}

// adminAllowMiddleware restricts web console access to configured source IPs.
func (s *Server) adminAllowMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		if s.adminAllowAll() {
			c.Next()
			return
		}
		ip := net.ParseIP(s.clientIP(c))
		if ip == nil {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "access denied"})
			return
		}
		nets := s.adminAllowNets()
		for _, n := range nets {
			if n.Contains(ip) {
				c.Next()
				return
			}
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "source IP not allowed"})
	}
}

func (s *Server) clientIP(c *gin.Context) string {
	ip := c.ClientIP()
	if strings.HasPrefix(ip, "::ffff:") {
		ip = strings.TrimPrefix(ip, "::ffff:")
	}
	return ip
}

func (s *Server) adminAllowNets() []*net.IPNet {
	raw := s.settings.Get(setting.KeyAdminAllow)
	var out []*net.IPNet
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == ';'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if !strings.Contains(tok, "/") {
			ip := net.ParseIP(tok)
			if ip == nil {
				continue
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			_, n, err := net.ParseCIDR(ip.String() + "/" + strconv.Itoa(bits))
			if err == nil {
				out = append(out, n)
			}
			continue
		}
		_, n, err := net.ParseCIDR(tok)
		if err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (s *Server) adminAllowAll() bool {
	for _, n := range s.adminAllowNets() {
		ones, bits := n.Mask.Size()
		if ones == 0 && bits > 0 {
			return true
		}
	}
	return false
}

func (s *Server) audit(c *gin.Context, action, target, detail string) {
	u := currentUser(c)
	name := ""
	if u != nil {
		name = u.Username
	}
	s.logs.Audit(&model.AuditLog{
		Time:     time.Now(),
		Username: name,
		Action:   action,
		Target:   target,
		Detail:   detail,
		IP:       s.clientIP(c),
	})
}
