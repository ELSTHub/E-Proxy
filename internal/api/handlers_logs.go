package api

import (
	"encoding/csv"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"eproxy/internal/model"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"
)

func (s *Server) connLogQuery(c *gin.Context) *gorm.DB {
	q := s.db.Model(&model.ConnLog{})
	if v := c.Query("protocol"); v != "" {
		q = q.Where("protocol = ?", v)
	}
	if v := c.Query("action"); v != "" {
		q = q.Where("action = ?", v)
	}
	if v := c.Query("result"); v != "" {
		q = q.Where("result = ?", v)
	}
	if v := c.Query("src_ip"); v != "" {
		q = q.Where("src_ip LIKE ?", v+"%")
	}
	if v := c.Query("dst_host"); v != "" {
		q = q.Where("dst_host LIKE ?", "%"+v+"%")
	}
	if v := c.Query("username"); v != "" {
		q = q.Where("username = ?", v)
	}
	if v := c.Query("from"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			q = q.Where("time >= ?", t)
		}
	}
	if v := c.Query("to"); v != "" {
		if t, err := time.Parse(time.RFC3339, v); err == nil {
			q = q.Where("time <= ?", t)
		}
	}
	return q
}

func (s *Server) handleListConnLogs(c *gin.Context) {
	page, size := pagination(c)
	var rows []model.ConnLog
	var total int64
	q := s.connLogQuery(c)
	q.Count(&total)
	q.Order("time DESC").Offset((page - 1) * size).Limit(size).Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows, "total": total, "page": page, "size": size})
}

// csvSafe neutralizes spreadsheet formula injection by prefixing values that
// start with a formula trigger character with a single quote.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	switch v[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + v
	}
	return v
}

func (s *Server) handleExportConnLogs(c *gin.Context) {
	limit := 100000
	var rows []model.ConnLog
	if err := s.connLogQuery(c).Order("time DESC").Limit(limit).Find(&rows).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	filename := fmt.Sprintf("eproxy-connections-%s.csv", time.Now().Format("20060102-150405"))
	c.Header("Content-Type", "text/csv; charset=utf-8")
	c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%q", filename))
	w := csv.NewWriter(c.Writer)
	defer w.Flush()
	_ = w.Write([]string{
		"time", "protocol", "src_ip", "src_port", "src_mac", "username",
		"dst_host", "dst_ip", "dst_port", "path", "rule_id", "rule_name",
		"action", "bytes_in", "bytes_out", "duration_ms", "result", "error",
	})
	for _, r := range rows {
		_ = w.Write([]string{
			r.Time.Format(time.RFC3339), r.Protocol, r.SrcIP, strconv.Itoa(r.SrcPort),
			csvSafe(r.SrcMAC), csvSafe(r.Username), csvSafe(r.DstHost), csvSafe(r.DstIP), strconv.Itoa(r.DstPort),
			csvSafe(r.Path), strconv.FormatUint(uint64(r.RuleID), 10), csvSafe(r.RuleName), r.Action,
			strconv.FormatInt(r.BytesIn, 10), strconv.FormatInt(r.BytesOut, 10),
			strconv.FormatInt(r.Duration, 10), r.Result, csvSafe(r.Error),
		})
	}
	s.audit(c, "log_export", "connections", fmt.Sprintf("%d rows", len(rows)))
}
