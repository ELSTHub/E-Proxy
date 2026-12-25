package api

import (
	"context"
	"io/fs"
	"net/http"
	"time"

	"eproxy/internal/acl"
	"eproxy/internal/auth"
	"eproxy/internal/logstore"
	"eproxy/internal/proxy"
	"eproxy/internal/risk"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// Server hosts the web console API.
type Server struct {
	db           *gorm.DB
	settings     *setting.Manager
	acl          *acl.Engine
	proxy        *proxy.Server
	stats        *proxy.Stats
	logs         *logstore.Store
	proxyAuth    *auth.ProxyAuth
	trustProxy   bool
	version      string
	configPath   string
	cliOverrides []string
	restart      func()

	risk         *risk.Matcher
	curDBDriver  string
	curDBDSN     string
	curHTTPAddr  string
	curSocksAddr string
	curAdminAddr string
}

type Deps struct {
	DB           *gorm.DB
	Settings     *setting.Manager
	ACL          *acl.Engine
	Proxy        *proxy.Server
	Stats        *proxy.Stats
	Logs         *logstore.Store
	ProxyAuth    *auth.ProxyAuth
	Version      string
	TrustProxy   bool
	ConfigPath   string
	CLIOverrides []string
	Restart      func()

	Risk      *risk.Matcher
	DBDriver  string
	DBDSN     string
	HTTPAddr  string
	SocksAddr string
	AdminAddr string
}

func NewServer(d Deps) *Server {
	return &Server{
		db:           d.DB,
		settings:     d.Settings,
		acl:          d.ACL,
		proxy:        d.Proxy,
		stats:        d.Stats,
		logs:         d.Logs,
		proxyAuth:    d.ProxyAuth,
		version:      d.Version,
		trustProxy:   d.TrustProxy,
		configPath:   d.ConfigPath,
		cliOverrides: d.CLIOverrides,
		restart:      d.Restart,
		risk:         d.Risk,
		curDBDriver:  d.DBDriver,
		curDBDSN:     d.DBDSN,
		curHTTPAddr:  d.HTTPAddr,
		curSocksAddr: d.SocksAddr,
		curAdminAddr: d.AdminAddr,
	}
}

func (s *Server) Router(static fs.FS) *gin.Engine {
	gin.SetMode(gin.ReleaseMode)
	r := gin.New()
	r.Use(gin.Recovery())
	r.Use(s.securityHeaders())
	r.Use(s.bodyLimitMiddleware(4 << 20))
	r.Use(s.adminAllowMiddleware())
	if s.trustProxy {
		r.ForwardedByClientIP = true
		_ = r.SetTrustedProxies([]string{"0.0.0.0/0", "::/0"})
	} else {
		_ = r.SetTrustedProxies(nil)
	}

	r.GET("/api/health", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	api := r.Group("/api")
	{
		api.POST("/login", s.handleLogin)
		api.GET("/public/config", s.handlePublicConfig)
		api.GET("/setup/status", s.handleSetupStatus)
		api.POST("/setup", s.handleSetup)

		authed := api.Group("")
		authed.Use(s.authMiddleware())
		{
			authed.GET("/me", s.handleMe)
			authed.POST("/logout", s.handleLogout)
			authed.POST("/me/password", s.handleChangeOwnPassword)

			authed.GET("/dashboard", s.handleDashboard)

			authed.GET("/acl/rules", s.handleListACL)
			authed.POST("/acl/rules", s.adminOnly(), s.handleCreateACL)
			authed.PUT("/acl/rules/:id", s.adminOnly(), s.handleUpdateACL)
			authed.DELETE("/acl/rules/:id", s.adminOnly(), s.handleDeleteACL)
			authed.POST("/acl/test", s.handleTestACL)
			authed.POST("/acl/reload", s.adminOnly(), s.handleReloadACL)

			authed.GET("/risk/entries", s.handleListRiskEntries)
			authed.POST("/risk/entries", s.adminOnly(), s.handleCreateRiskEntry)
			authed.PUT("/risk/entries/:id", s.adminOnly(), s.handleUpdateRiskEntry)
			authed.DELETE("/risk/entries/:id", s.adminOnly(), s.handleDeleteRiskEntry)
			authed.POST("/risk/entries/import", s.adminOnly(), s.handleImportRiskEntries)
			authed.GET("/risk/entries/export", s.handleExportRiskEntries)
			authed.GET("/risk/alerts", s.handleListRiskAlerts)

			authed.POST("/risk/check", s.handleCheckRisk)

			authed.POST("/upstream/test", s.adminOnly(), s.handleTestUpstream)
			authed.POST("/dns/test", s.adminOnly(), s.handleTestDNS)

			authed.GET("/acl/address-groups", s.handleListAddressGroups)
			authed.POST("/acl/address-groups", s.adminOnly(), s.handleCreateAddressGroup)
			authed.PUT("/acl/address-groups/:id", s.adminOnly(), s.handleUpdateAddressGroup)
			authed.DELETE("/acl/address-groups/:id", s.adminOnly(), s.handleDeleteAddressGroup)

			authed.GET("/acl/port-groups", s.handleListPortGroups)
			authed.POST("/acl/port-groups", s.adminOnly(), s.handleCreatePortGroup)
			authed.PUT("/acl/port-groups/:id", s.adminOnly(), s.handleUpdatePortGroup)
			authed.DELETE("/acl/port-groups/:id", s.adminOnly(), s.handleDeletePortGroup)

			authed.GET("/proxy/users", s.handleListProxyUsers)
			authed.POST("/proxy/users", s.adminOnly(), s.handleCreateProxyUser)
			authed.PUT("/proxy/users/:id", s.adminOnly(), s.handleUpdateProxyUser)
			authed.DELETE("/proxy/users/:id", s.adminOnly(), s.handleDeleteProxyUser)

			authed.GET("/admin/users", s.adminOnly(), s.handleListAdminUsers)
			authed.POST("/admin/users", s.adminOnly(), s.handleCreateAdminUser)
			authed.PUT("/admin/users/:id", s.adminOnly(), s.handleUpdateAdminUser)
			authed.DELETE("/admin/users/:id", s.adminOnly(), s.handleDeleteAdminUser)

			authed.GET("/settings", s.handleGetSettings)
			authed.PUT("/settings", s.adminOnly(), s.handleUpdateSettings)

			authed.GET("/brand", s.handleGetBrand)
			authed.PUT("/brand", s.adminOnly(), s.handleUpdateBrand)

			authed.GET("/config-file", s.adminOnly(), s.handleGetConfigFile)
			authed.PUT("/config-file", s.adminOnly(), s.handleUpdateConfigFile)
			authed.POST("/system/restart", s.adminOnly(), s.handleRestart)

			authed.GET("/logs/connections", s.handleListConnLogs)
			authed.GET("/logs/connections/export", s.handleExportConnLogs)
			authed.GET("/logs/audit", s.adminOnly(), s.handleListAuditLogs)
		}
	}

	r.NoRoute(s.serveStatic(static))
	return r
}

// bodyLimitMiddleware caps request body size to mitigate memory-exhaustion.
func (s *Server) bodyLimitMiddleware(limit int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, limit)
		}
		c.Next()
	}
}

func (s *Server) securityHeaders() gin.HandlerFunc {
	return func(c *gin.Context) {
		c.Header("X-Content-Type-Options", "nosniff")
		c.Header("X-Frame-Options", "DENY")
		c.Header("Referrer-Policy", "no-referrer")
		c.Header("Content-Security-Policy",
			"default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "+
				"script-src 'self'; connect-src 'self'; font-src 'self' data:; "+
				"object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		c.Next()
	}
}

func (s *Server) StartCleanup(ctx context.Context) {
	s.logs.Cleanup(s.settings.GetInt(setting.KeyLogRetention))
	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.logs.Cleanup(s.settings.GetInt(setting.KeyLogRetention))
				loginGuard.cleanup()
			}
		}
	}()
}
