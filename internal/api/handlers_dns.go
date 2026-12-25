package api

import (
	"net/http"
	"strings"

	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
)

// handleTestDNS resolves a host using the currently configured DNS servers.
func (s *Server) handleTestDNS(c *gin.Context) {
	host := strings.TrimSpace(c.Query("host"))
	if host == "" {
		host = "www.baidu.com"
	}
	// Prefer the servers passed in the request so operators can test before
	// saving; fall back to the saved setting.
	servers := strings.TrimSpace(c.Query("servers"))
	if servers == "" {
		servers = strings.TrimSpace(s.settings.Get(setting.KeyDNSServers))
	}
	ips, err := s.proxy.ResolveWithServers(servers, host)
	c.JSON(http.StatusOK, gin.H{
		"host":    host,
		"servers": servers,
		"ips":     ips,
		"ok":      len(ips) > 0 && err == nil,
		"error":   errStr(err),
	})
}

func errStr(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
