package api

import (
	"context"
	"net/http"
	"strings"
	"time"

	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
)

// handleTestUpstream tries to dial a target through the currently configured
// upstream proxy so operators can validate connectivity before enabling it.
func (s *Server) handleTestUpstream(c *gin.Context) {
	target := strings.TrimSpace(c.Query("target"))
	if target == "" {
		target = "www.baidu.com:443"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	conn, err := s.proxy.DialViaUpstream(ctx, "tcp", target)
	if err != nil {
		c.JSON(http.StatusOK, gin.H{"ok": false, "target": target, "error": err.Error()})
		return
	}
	defer conn.Close()
	c.JSON(http.StatusOK, gin.H{
		"ok":       true,
		"target":   target,
		"local":    conn.LocalAddr().String(),
		"remote":   conn.RemoteAddr().String(),
		"upstream": s.settings.Get(setting.KeyUpstreamURL),
	})
}
