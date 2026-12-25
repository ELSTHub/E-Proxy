package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"eproxy/internal/auth"
	"eproxy/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type adminUserInput struct {
	Username           string `json:"username"`
	Password           string `json:"password"`
	Role               string `json:"role"`
	Enabled            *bool  `json:"enabled"`
	MustChangePassword *bool  `json:"must_change_password"`
}

func (s *Server) handleListAdminUsers(c *gin.Context) {
	var rows []model.AdminUser
	s.db.Order("id ASC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows})
}

func (s *Server) handleCreateAdminUser(c *gin.Context) {
	var in adminUserInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	in.Username = strings.TrimSpace(in.Username)
	if in.Username == "" || len(in.Password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username required and password at least 8 characters"})
		return
	}
	role := in.Role
	if role == "" {
		role = model.RoleReadonly
	}
	if role != model.RoleAdmin && role != model.RoleReadonly {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid role"})
		return
	}
	hash, err := auth.HashPassword(in.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	mustChange := false
	if in.MustChangePassword != nil {
		mustChange = *in.MustChangePassword
	}
	u := &model.AdminUser{
		Username: in.Username, PasswordHash: hash, Role: role,
		Enabled: enabled, MustChangePassword: mustChange,
	}
	if err := s.db.Create(u).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "admin_user_create", fmt.Sprintf("user:%d", u.ID), u.Username)
	c.JSON(http.StatusOK, u)
}

func (s *Server) handleUpdateAdminUser(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var existing model.AdminUser
	if err := s.db.First(&existing, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	var in adminUserInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	updates := map[string]any{}
	if in.Username != "" {
		updates["username"] = strings.TrimSpace(in.Username)
	}
	if in.Role != "" {
		if in.Role != model.RoleAdmin && in.Role != model.RoleReadonly {
			c.JSON(http.StatusBadRequest, gin.H{"error": "invalid role"})
			return
		}
		// Prevent removing the last active admin by downgrading its role.
		if existing.Role == model.RoleAdmin && existing.Enabled && in.Role != model.RoleAdmin && s.isLastActiveAdmin(existing.ID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot downgrade the last administrator"})
			return
		}
		updates["role"] = in.Role
	}
	if in.Enabled != nil {
		if existing.ID == currentUser(c).ID && !*in.Enabled {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot disable your own account"})
			return
		}
		if existing.Role == model.RoleAdmin && existing.Enabled && !*in.Enabled && s.isLastActiveAdmin(existing.ID) {
			c.JSON(http.StatusBadRequest, gin.H{"error": "cannot disable the last administrator"})
			return
		}
		updates["enabled"] = *in.Enabled
		// Revoke any outstanding sessions when the account is disabled.
		if !*in.Enabled {
			updates["token_version"] = gorm.Expr("token_version + 1")
		}
	}
	if in.MustChangePassword != nil {
		updates["must_change_password"] = *in.MustChangePassword
	}
	if in.Password != "" {
		if len(in.Password) < 8 {
			c.JSON(http.StatusBadRequest, gin.H{"error": "password at least 8 characters"})
			return
		}
		hash, err := auth.HashPassword(in.Password)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
			return
		}
		updates["password_hash"] = hash
		updates["must_change_password"] = false
		updates["token_version"] = gorm.Expr("token_version + 1")
	}
	if err := s.db.Model(&existing).Updates(updates).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "admin_user_update", fmt.Sprintf("user:%d", id), existing.Username)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// isLastActiveAdmin reports whether id is the only enabled admin account.
func (s *Server) isLastActiveAdmin(id uint) bool {
	var count int64
	s.db.Model(&model.AdminUser{}).Where("role = ? AND enabled = ?", model.RoleAdmin, true).Count(&count)
	return count <= 1
}

func (s *Server) handleDeleteAdminUser(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	if currentUser(c).ID == uint(id) {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot delete your own account"})
		return
	}
	var count int64
	s.db.Model(&model.AdminUser{}).Where("role = ?", model.RoleAdmin).Count(&count)
	var target model.AdminUser
	if err := s.db.First(&target, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	if target.Role == model.RoleAdmin && count <= 1 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "cannot delete the last admin"})
		return
	}
	s.db.Delete(&model.AdminUser{}, id)
	s.audit(c, "admin_user_delete", fmt.Sprintf("user:%d", id), target.Username)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
