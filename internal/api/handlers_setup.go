package api

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"eproxy/internal/auth"
	"eproxy/internal/config"
	"eproxy/internal/db"
	"eproxy/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

// setupMu serializes the first-run setup so concurrent requests cannot create
// multiple administrators.
var setupMu sync.Mutex

// needsSetup reports whether no enabled administrator exists yet.
func (s *Server) needsSetup() bool {
	return needsSetupOn(s.db)
}

func needsSetupOn(database *gorm.DB) bool {
	var count int64
	database.Model(&model.AdminUser{}).Where("role = ? AND enabled = ?", model.RoleAdmin, true).Count(&count)
	return count == 0
}

// handleSetupStatus tells the SPA whether to show the first-run wizard and the
// current startup defaults so the form can be pre-populated.
func (s *Server) handleSetupStatus(c *gin.Context) {
	if !s.needsSetup() {
		c.JSON(http.StatusOK, gin.H{
			"required": false,
			"language": s.settings.Get("default_language"),
		})
		return
	}
	dbForm := config.ParseDBForm(s.curDBDriver, s.curDBDSN)
	dbForm.Password = "" // never expose credentials before authentication
	c.JSON(http.StatusOK, gin.H{
		"required": true,
		"language": s.settings.Get("default_language"),
		"config": gin.H{
			"http_addr":   s.curHTTPAddr,
			"socks_addr":  s.curSocksAddr,
			"admin_addr":  s.curAdminAddr,
			"db_driver":   s.curDBDriver,
			"admin_allow": s.settings.Get("admin_allow"),
		},
		"database": dbForm,
		"override": s.cliOverrides,
	})
}

// setupInput carries the administrator account plus optional startup settings.
type setupInput struct {
	Username string `json:"username"`
	Password string `json:"password"`

	config.FileValues
	Database *config.DBForm `json:"database"`
}

// handleSetup creates the first administrator. Optionally it can also persist
// database and listen settings; when those change the service restarts.
func (s *Server) handleSetup(c *gin.Context) {
	setupMu.Lock()
	defer setupMu.Unlock()
	if !s.needsSetup() {
		c.JSON(http.StatusConflict, gin.H{"error": "setup already completed"})
		return
	}
	var in setupInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if len(in.Username) < 3 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username must be at least 3 characters"})
		return
	}
	if len(in.Password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "password must be at least 8 characters"})
		return
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "hash error"})
		return
	}

	values := in.FileValues
	// Resolve database from the structured form when provided.
	if in.Database != nil {
		// The wizard never receives the existing password (it is stripped from
		// setup/status). If the operator left it blank and kept the same target,
		// reuse the current DSN so credentials are not wiped.
		currentForm := config.ParseDBForm(s.curDBDriver, s.curDBDSN)
		if in.Database.Password == "" && sameDBTarget(currentForm, *in.Database) && strings.TrimSpace(s.curDBDSN) != "" {
			values.DBDriver = s.curDBDriver
			values.DBDSN = s.curDBDSN
		} else {
			if err := in.Database.Validate(); err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
				return
			}
			values.DBDriver = in.Database.Driver
			values.DBDSN = in.Database.DSN()
		}
	}
	if strings.TrimSpace(values.DBDriver) == "" {
		values.DBDriver = s.curDBDriver
	}
	if strings.TrimSpace(values.DBDSN) == "" {
		values.DBDSN = s.curDBDSN
	}
	if strings.TrimSpace(values.HTTPAddr) == "" {
		values.HTTPAddr = s.curHTTPAddr
	}
	if strings.TrimSpace(values.SocksAddr) == "" {
		values.SocksAddr = s.curSocksAddr
	}
	if strings.TrimSpace(values.AdminAddr) == "" {
		values.AdminAddr = s.curAdminAddr
	}
	if strings.TrimSpace(values.AdminAllow) == "" {
		values.AdminAllow = s.settings.Get("admin_allow")
	}
	if err := config.ValidateValues(values); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}

	target := s.db
	dbChanged := values.DBDriver != s.curDBDriver || values.DBDSN != s.curDBDSN
	if dbChanged {
		target, err = db.OpenDB(values.DBDriver, values.DBDSN)
		if err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"error": "database connection failed: " + err.Error()})
			return
		}
		if !needsSetupOn(target) {
			c.JSON(http.StatusConflict, gin.H{"error": "target database already has an administrator"})
			return
		}
	}

	user := &model.AdminUser{
		Username:     in.Username,
		PasswordHash: hash,
		Role:         model.RoleAdmin,
		Enabled:      true,
	}
	if err := target.Create(user).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "failed to create administrator: " + err.Error()})
		return
	}

	restartRequired := dbChanged
	if restartRequired {
		// Persist the config and restart so the new database takes effect.
		if err := s.writeConfigFile(values); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save config: " + err.Error()})
			return
		}
		s.logs.Audit(&model.AuditLog{
			Time: time.Now(), Username: user.Username, Action: "setup", Target: "console", IP: s.clientIP(c),
		})
		c.JSON(http.StatusOK, gin.H{
			"restart_required": true,
			"values":           values,
			"database":         config.ParseDBForm(values.DBDriver, values.DBDSN),
		})
		if s.restart != nil {
			go s.restart()
		}
		return
	}

	// Same database: also persist any listen settings the operator changed.
	listenChanged := values.HTTPAddr != s.curHTTPAddr || values.SocksAddr != s.curSocksAddr || values.AdminAddr != s.curAdminAddr
	if err := s.writeConfigFile(values); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "failed to save config: " + err.Error()})
		return
	}
	s.auditSetup(c, user.Username)
	if listenChanged {
		c.JSON(http.StatusOK, gin.H{
			"restart_required": true,
			"values":           values,
			"database":         config.ParseDBForm(values.DBDriver, values.DBDSN),
		})
		if s.restart != nil {
			go s.restart()
		}
		return
	}

	now := time.Now()
	s.db.Model(user).Update("last_login_at", now)
	token, exp, err := s.issueToken(user)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": "token error"})
		return
	}
	c.JSON(http.StatusOK, gin.H{"token": token, "expires_at": exp, "user": user})
}

func sameDBTarget(a, b config.DBForm) bool {
	return strings.EqualFold(a.Driver, b.Driver) &&
		a.Host == b.Host && a.Port == b.Port && a.Name == b.Name && a.Path == b.Path
}

func (s *Server) auditSetup(c *gin.Context, username string) {
	s.logs.Audit(&model.AuditLog{
		Time: time.Now(), Username: username, Action: "setup", Target: "console", IP: s.clientIP(c),
	})
}
