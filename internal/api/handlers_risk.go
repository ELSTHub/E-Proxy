package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"eproxy/internal/model"
	"eproxy/internal/risk"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

type riskInput struct {
	Pattern string `json:"pattern"`
	// Type is accepted for UI compatibility; the stored type is always derived
	// from the pattern via risk.Classify, so a user-supplied value is ignored.
	Type    string `json:"type"`
	Enabled *bool  `json:"enabled"`
	Remark  string `json:"remark"`
}

func (s *Server) handleListRiskEntries(c *gin.Context) {
	var rows []model.RiskEntry
	q := s.db.Model(&model.RiskEntry{})
	if t := c.Query("type"); t != "" {
		q = q.Where("type = ?", t)
	}
	if kw := c.Query("q"); kw != "" {
		q = q.Where("pattern LIKE ?", "%"+kw+"%")
	}
	q.Order("id DESC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows, "version": s.riskVersion()})
}

func (s *Server) riskVersion() uint64 {
	if s.risk == nil {
		return 0
	}
	return s.risk.Version()
}

func (s *Server) handleCreateRiskEntry(c *gin.Context) {
	var in riskInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	pattern := strings.TrimSpace(in.Pattern)
	typ, err := risk.Classify(pattern)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	e := &model.RiskEntry{Pattern: pattern, Type: typ, Enabled: enabled, Remark: in.Remark}
	if err := s.db.Create(e).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = s.risk.Reload()
	s.audit(c, "risk_entry_create", fmt.Sprintf("entry:%d", e.ID), pattern)
	c.JSON(http.StatusOK, e)
}

func (s *Server) handleUpdateRiskEntry(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var e model.RiskEntry
	if err := s.db.First(&e, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "entry not found"})
		return
	}
	var in riskInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	pattern := strings.TrimSpace(in.Pattern)
	typ, err := risk.Classify(pattern)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	updates := map[string]any{"pattern": pattern, "type": typ, "remark": in.Remark}
	if in.Enabled != nil {
		updates["enabled"] = *in.Enabled
	}
	if err := s.db.Model(&e).Updates(updates).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = s.risk.Reload()
	s.audit(c, "risk_entry_update", fmt.Sprintf("entry:%d", id), pattern)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDeleteRiskEntry(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	s.db.Delete(&model.RiskEntry{}, id)
	_ = s.risk.Reload()
	s.audit(c, "risk_entry_delete", fmt.Sprintf("entry:%d", id), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// handleImportRiskEntries accepts newline-separated patterns and adds them,
// skipping duplicates and invalid lines.
func (s *Server) handleImportRiskEntries(c *gin.Context) {
	var in struct {
		Content string `json:"content"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	added, skipped := 0, 0
	var errs []string
	for _, line := range strings.Split(in.Content, "\n") {
		p := strings.TrimSpace(line)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		typ, err := risk.Classify(p)
		if err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		var count int64
		s.db.Model(&model.RiskEntry{}).Where("pattern = ?", p).Count(&count)
		if count > 0 {
			skipped++
			continue
		}
		if err := s.db.Create(&model.RiskEntry{Pattern: p, Type: typ, Enabled: true}).Error; err != nil {
			skipped++
			errs = append(errs, fmt.Sprintf("%s: %v", p, err))
			continue
		}
		added++
	}
	_ = s.risk.Reload()
	s.audit(c, "risk_entry_import", "bulk", fmt.Sprintf("added=%d skipped=%d", added, skipped))
	c.JSON(http.StatusOK, gin.H{"added": added, "skipped": skipped, "errors": errs})
}

func (s *Server) handleExportRiskEntries(c *gin.Context) {
	var rows []model.RiskEntry
	s.db.Where("enabled = ?", true).Order("id ASC").Find(&rows)
	var b strings.Builder
	for _, r := range rows {
		b.WriteString(r.Pattern + "\n")
	}
	c.Header("Content-Type", "text/plain; charset=utf-8")
	c.Header("Content-Disposition", `attachment; filename="risk-library.txt"`)
	c.String(http.StatusOK, b.String())
}

// Risk alerts

func (s *Server) riskAlertQuery(c *gin.Context) *gorm.DB {
	q := s.db.Model(&model.RiskAlert{})
	if v := c.Query("protocol"); v != "" {
		q = q.Where("protocol = ?", v)
	}
	if v := c.Query("dst_host"); v != "" {
		q = q.Where("dst_host LIKE ?", "%"+v+"%")
	}
	if v := c.Query("entry"); v != "" {
		q = q.Where("entry LIKE ?", "%"+v+"%")
	}
	if v := c.Query("username"); v != "" {
		q = q.Where("username = ?", v)
	}
	if v := c.Query("heuristic"); v == "true" || v == "false" {
		q = q.Where("heuristic = ?", v == "true")
	}
	return q
}

func (s *Server) handleListRiskAlerts(c *gin.Context) {
	page, size := pagination(c)
	var rows []model.RiskAlert
	var total int64
	q := s.riskAlertQuery(c)
	q.Count(&total)
	q.Order("time DESC").Offset((page - 1) * size).Limit(size).Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows, "total": total, "page": page, "size": size})
}

// handleCheckRisk lets the rules editor preview risk hits before saving.
func (s *Server) handleCheckRisk(c *gin.Context) {
	var in struct {
		DstHost string `json:"dst_host"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	hits := s.checkRuleRisk(in.DstHost)
	c.JSON(http.StatusOK, gin.H{
		"hits": hits,
		"mode": s.settings.Get(setting.KeyRiskMode),
	})
}
