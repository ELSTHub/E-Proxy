package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"os"
	"strings"

	"eproxy/internal/config"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
)

const maxBrandImageBytes = 512 * 1024

// handlePublicConfig exposes non-sensitive branding to the login page.
func (s *Server) handlePublicConfig(c *gin.Context) {
	c.JSON(http.StatusOK, gin.H{
		"language":           s.settings.Get(setting.KeyLanguage),
		"proxy_auth_enabled": s.settings.GetBool(setting.KeyProxyAuth),
		"logo":               s.settings.Get(setting.KeyBrandLogo),
		"icon":               s.settings.Get(setting.KeyBrandIcon),
		"site_title":         s.brandOr(setting.KeyBrandSiteTitle, "E-Proxy"),
		"site_subtitle":      s.settings.Get(setting.KeyBrandSiteSubtitle),
		"login_title":        s.brandOr(setting.KeyBrandLoginTitle, "E-Proxy"),
		"login_subtitle":     s.settings.Get(setting.KeyBrandLoginSubtitle),
	})
}

func (s *Server) brandOr(key, fallback string) string {
	if v := strings.TrimSpace(s.settings.Get(key)); v != "" {
		return v
	}
	return fallback
}

// handleGetBrand returns current branding assets.
func (s *Server) handleGetBrand(c *gin.Context) {
	c.JSON(http.StatusOK, s.brandPayload())
}

func (s *Server) brandPayload() gin.H {
	return gin.H{
		"logo":           s.settings.Get(setting.KeyBrandLogo),
		"icon":           s.settings.Get(setting.KeyBrandIcon),
		"site_title":     s.brandOr(setting.KeyBrandSiteTitle, "E-Proxy"),
		"site_subtitle":  s.settings.Get(setting.KeyBrandSiteSubtitle),
		"login_title":    s.brandOr(setting.KeyBrandLoginTitle, "E-Proxy"),
		"login_subtitle": s.settings.Get(setting.KeyBrandLoginSubtitle),
	}
}

// handleUpdateBrand sets or clears the logo/icon. Images are stored as data
// URLs so they can be embedded directly by the SPA without extra static files.
func (s *Server) handleUpdateBrand(c *gin.Context) {
	var in struct {
		Logo          *string `json:"logo"`
		Icon          *string `json:"icon"`
		SiteTitle     *string `json:"site_title"`
		SiteSubtitle  *string `json:"site_subtitle"`
		LoginTitle    *string `json:"login_title"`
		LoginSubtitle *string `json:"login_subtitle"`
		ClearLogo     bool    `json:"clear_logo"`
		ClearIcon     bool    `json:"clear_icon"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	updates := map[string]string{}
	if in.ClearLogo {
		updates[setting.KeyBrandLogo] = ""
	} else if in.Logo != nil {
		v, err := normalizeDataURL(*in.Logo)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "logo: " + err.Error()})
			return
		}
		updates[setting.KeyBrandLogo] = v
	}
	if in.ClearIcon {
		updates[setting.KeyBrandIcon] = ""
	} else if in.Icon != nil {
		v, err := normalizeDataURL(*in.Icon)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "icon: " + err.Error()})
			return
		}
		updates[setting.KeyBrandIcon] = v
	}
	if in.SiteTitle != nil {
		updates[setting.KeyBrandSiteTitle] = truncateTitle(*in.SiteTitle)
	}
	if in.SiteSubtitle != nil {
		updates[setting.KeyBrandSiteSubtitle] = truncateTitle(*in.SiteSubtitle)
	}
	if in.LoginTitle != nil {
		updates[setting.KeyBrandLoginTitle] = truncateTitle(*in.LoginTitle)
	}
	if in.LoginSubtitle != nil {
		updates[setting.KeyBrandLoginSubtitle] = truncateTitle(*in.LoginSubtitle)
	}
	if len(updates) == 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "nothing to update"})
		return
	}
	if err := s.settings.SetMany(updates); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "brand_update", "brand", strings.Join(keys(updates), ","))
	c.JSON(http.StatusOK, s.brandPayload())
}

func truncateTitle(v string) string {
	v = strings.TrimSpace(v)
	r := []rune(v)
	if len(r) > 80 {
		return string(r[:80])
	}
	return v
}

func keys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func normalizeDataURL(value string) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", nil
	}
	const prefix = "data:image/"
	if !strings.HasPrefix(value, prefix) {
		return "", fmt.Errorf("must be an image data URL")
	}
	idx := strings.Index(value, ";base64,")
	if idx < 0 {
		return "", fmt.Errorf("must be base64 encoded")
	}
	raw := value[idx+len(";base64,"):]
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("invalid base64 data")
	}
	if len(decoded) > maxBrandImageBytes {
		return "", fmt.Errorf("image too large (max 512KB)")
	}
	return value, nil
}

// handleGetConfigFile returns the editable config values parsed from disk. Omitted
// keys are filled with defaults so the form is always complete.
func (s *Server) handleGetConfigFile(c *gin.Context) {
	path := s.configPath
	data, err := os.ReadFile(path)
	exists := true
	if err != nil {
		if !os.IsNotExist(err) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		exists = false
	}
	values, err := config.ParseFileValues(string(data))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"path":     path,
		"exists":   exists,
		"values":   values,
		"database": config.ParseDBForm(values.DBDriver, values.DBDSN),
		"override": s.cliOverrides,
	})
}

func (s *Server) handleUpdateConfigFile(c *gin.Context) {
	var in struct {
		config.FileValues
		Database *config.DBForm `json:"database"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if in.Database != nil {
		if err := in.Database.Validate(); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
			return
		}
		in.DBDriver = in.Database.Driver
		in.DBDSN = in.Database.DSN()
	}
	in.DBDriver = strings.ToLower(strings.TrimSpace(in.DBDriver))
	if err := s.writeConfigFile(in.FileValues); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "config_update", s.configPath, "config file saved")
	c.JSON(http.StatusOK, gin.H{
		"ok":               true,
		"path":             s.configPath,
		"restart_required": true,
		"values":           in.FileValues,
		"database":         config.ParseDBForm(in.FileValues.DBDriver, in.FileValues.DBDSN),
	})
}

// writeConfigFile validates and atomically persists startup values.
func (s *Server) writeConfigFile(v config.FileValues) error {
	v.DBDriver = strings.ToLower(strings.TrimSpace(v.DBDriver))
	if err := config.ValidateValues(v); err != nil {
		return err
	}
	content := v.YAML()
	tmp := s.configPath + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.configPath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (s *Server) handleRestart(c *gin.Context) {
	s.audit(c, "service_restart", "service", "")
	c.JSON(http.StatusOK, gin.H{"ok": true, "message": "restarting"})
	if s.restart != nil {
		go s.restart()
	}
}
