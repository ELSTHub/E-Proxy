package api

import (
	"bytes"
	"io/fs"
	"mime"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// serveStatic serves the embedded SPA, falling back to index.html for client
// side routes. Files are served directly (not via http.FileServer) so that
// index.html is never redirected.
func (s *Server) serveStatic(fsys fs.FS) gin.HandlerFunc {
	return func(c *gin.Context) {
		reqPath := path.Clean(c.Request.URL.Path)
		if strings.HasPrefix(reqPath, "/api/") {
			c.JSON(http.StatusNotFound, gin.H{"error": "not found"})
			return
		}
		filePath := strings.TrimPrefix(reqPath, "/")
		if filePath == "" || filePath == "." {
			filePath = "index.html"
		}
		data, err := fs.ReadFile(fsys, filePath)
		if err != nil {
			data, err = fs.ReadFile(fsys, "index.html")
			if err != nil {
				c.String(http.StatusNotFound, "console assets not built")
				return
			}
			filePath = "index.html"
		}
		ctype := mime.TypeByExtension(path.Ext(filePath))
		if ctype == "" {
			ctype = http.DetectContentType(data)
		}
		c.Header("Content-Type", ctype)
		if filePath == "index.html" {
			c.Header("Cache-Control", "no-cache")
		} else if strings.Contains(filePath, "/assets/") {
			c.Header("Cache-Control", "public, max-age=31536000, immutable")
		}
		http.ServeContent(c.Writer, c.Request, filePath, time.Time{}, bytes.NewReader(data))
	}
}
