package api

import (
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"eproxy/internal/acl"
	"eproxy/internal/auth"
	"eproxy/internal/model"
	"eproxy/internal/risk"
	"eproxy/internal/setting"

	"github.com/gin-gonic/gin"
)

type aclInput struct {
	Name       string `json:"name"`
	Username   string `json:"username"`
	Priority   int    `json:"priority"`
	Action     string `json:"action"`
	SrcIP      string `json:"src_ip"`
	SrcPort    string `json:"src_port"`
	SrcMAC     string `json:"src_mac"`
	DstHost    string `json:"dst_host"`
	DstPort    string `json:"dst_port"`
	PathPrefix string `json:"path_prefix"`
	Enabled    *bool  `json:"enabled"`
	Remark     string `json:"remark"`
}

func (s *Server) handleListACL(c *gin.Context) {
	var rows []model.ACLRule
	s.db.Order("priority DESC, id ASC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows, "version": s.acl.Version()})
}

func (s *Server) handleCreateACL(c *gin.Context) {
	var in aclInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	rule, err := buildRule(in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.validateRuleUser(rule.Username); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.expandAndValidate(rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	riskHits := s.checkRuleRisk(rule.DstHost)
	if len(riskHits) > 0 && s.settings.Get(setting.KeyRiskMode) == "block" {
		s.audit(c, "acl_risk_block", "rule:new", rule.DstHost)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "destination matches high-risk library", "risk_hits": riskHits})
		return
	}
	if err := s.db.Create(rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.acl.Reload(); err != nil {
		// Roll back so an invalid rule does not linger in the database.
		s.db.Delete(&model.ACLRule{}, rule.ID)
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "acl_create", fmt.Sprintf("rule:%d", rule.ID), rule.Name)
	if len(riskHits) > 0 {
		c.JSON(http.StatusOK, gin.H{"rule": rule, "risk_hits": riskHits, "id": rule.ID, "name": rule.Name})
		return
	}
	c.JSON(http.StatusOK, rule)
}

func (s *Server) handleUpdateACL(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var existing model.ACLRule
	if err := s.db.First(&existing, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "rule not found"})
		return
	}
	var in aclInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	rule, err := buildRule(in)
	if err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.validateRuleUser(rule.Username); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.expandAndValidate(rule); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	riskHits := s.checkRuleRisk(rule.DstHost)
	if len(riskHits) > 0 && s.settings.Get(setting.KeyRiskMode) == "block" {
		s.audit(c, "acl_risk_block", fmt.Sprintf("rule:%d", existing.ID), rule.DstHost)
		c.JSON(http.StatusUnprocessableEntity, gin.H{"error": "destination matches high-risk library", "risk_hits": riskHits})
		return
	}
	rule.ID = existing.ID
	rule.CreatedAt = existing.CreatedAt
	prev := existing
	if err := s.db.Save(rule).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	if err := s.acl.Reload(); err != nil {
		// Roll back to the previous version on failure.
		s.db.Save(&prev)
		_ = s.acl.Reload()
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "acl_update", fmt.Sprintf("rule:%d", rule.ID), rule.Name)
	if len(riskHits) > 0 {
		c.JSON(http.StatusOK, gin.H{"rule": rule, "risk_hits": riskHits, "id": rule.ID, "name": rule.Name})
		return
	}
	c.JSON(http.StatusOK, rule)
}

func (s *Server) handleDeleteACL(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	if err := s.db.Delete(&model.ACLRule{}, id).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	_ = s.acl.Reload()
	s.audit(c, "acl_delete", fmt.Sprintf("rule:%d", id), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleReloadACL(c *gin.Context) {
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	c.JSON(http.StatusOK, gin.H{"ok": true, "version": s.acl.Version()})
}

func buildRule(in aclInput) (*model.ACLRule, error) {
	if strings.TrimSpace(in.Name) == "" {
		return nil, fmt.Errorf("name is required")
	}
	action := strings.ToLower(strings.TrimSpace(in.Action))
	if action != "allow" && action != "deny" {
		return nil, fmt.Errorf("action must be allow or deny")
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	rule := &model.ACLRule{
		Name:       in.Name,
		Username:   strings.TrimSpace(in.Username),
		Priority:   in.Priority,
		Action:     action,
		SrcIP:      strings.TrimSpace(in.SrcIP),
		SrcPort:    strings.TrimSpace(in.SrcPort),
		SrcMAC:     strings.TrimSpace(in.SrcMAC),
		DstHost:    strings.TrimSpace(in.DstHost),
		DstPort:    strings.TrimSpace(in.DstPort),
		PathPrefix: strings.TrimSpace(in.PathPrefix),
		Enabled:    enabled,
		Remark:     in.Remark,
	}
	if err := validateRule(rule); err != nil {
		return nil, err
	}
	return rule, nil
}

// expandAndValidate checks address/port fields after expanding @group refs.
func (s *Server) expandAndValidate(rule *model.ACLRule) error {
	addr, port := s.acl.GroupNames()
	addrSet := map[string]bool{}
	for _, n := range addr {
		addrSet[n] = true
	}
	portSet := map[string]bool{}
	for _, n := range port {
		portSet[n] = true
	}
	check := func(field, value string, groups map[string]bool) error {
		for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
		}) {
			if strings.HasPrefix(tok, "@") && !groups[strings.TrimPrefix(tok, "@")] {
				return fmt.Errorf("%s: unknown group %q", field, tok)
			}
		}
		return nil
	}
	if err := check("src_ip", rule.SrcIP, addrSet); err != nil {
		return err
	}
	if err := check("dst_host", rule.DstHost, addrSet); err != nil {
		return err
	}
	if err := check("src_port", rule.SrcPort, portSet); err != nil {
		return err
	}
	if err := check("dst_port", rule.DstPort, portSet); err != nil {
		return err
	}
	return nil
}

// riskTargets expands @address-groups in the destination field and returns the
// literal destination hosts/CIDRs to check against the risk library.
func (s *Server) riskTargets(dstHost string) []string {
	expanded := dstHost
	if strings.Contains(dstHost, "@") {
		var groups []model.AddressGroup
		s.db.Find(&groups)
		gm := map[string]string{}
		for _, g := range groups {
			gm[g.Name] = g.Content
		}
		var parts []string
		for _, tok := range strings.FieldsFunc(dstHost, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
		}) {
			if strings.HasPrefix(tok, "@") {
				if c, ok := gm[strings.TrimPrefix(tok, "@")]; ok {
					parts = append(parts, c)
				}
				continue
			}
			parts = append(parts, tok)
		}
		expanded = strings.Join(parts, "\n")
	}
	var out []string
	for _, tok := range strings.FieldsFunc(expanded, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		if tok = strings.TrimSpace(tok); tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

// checkRuleRisk returns all risk hits for a rule's destination field.
func (s *Server) checkRuleRisk(dstHost string) []risk.Hit {
	if s.risk == nil || strings.TrimSpace(dstHost) == "" {
		return nil
	}
	seen := map[string]bool{}
	var hits []risk.Hit
	for _, target := range s.riskTargets(dstHost) {
		for _, h := range s.risk.Check(target) {
			key := h.Target + "|" + h.Entry
			if seen[key] {
				continue
			}
			seen[key] = true
			hits = append(hits, h)
		}
	}
	return hits
}

// validateRuleUser ensures a per-user rule references an existing proxy user.
func (s *Server) validateRuleUser(username string) error {
	if username == "" {
		return nil
	}
	var count int64
	s.db.Model(&model.ProxyUser{}).Where("username = ?", username).Count(&count)
	if count == 0 {
		return fmt.Errorf("proxy user %q does not exist", username)
	}
	return nil
}

// stripGroupRefs removes @group tokens so the remaining literal values can be
// validated independently of group existence.
func stripGroupRefs(s string) string {
	var out []string
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		if !strings.HasPrefix(tok, "@") {
			out = append(out, tok)
		}
	}
	return strings.Join(out, "\n")
}

func validateRule(r *model.ACLRule) error {
	if len(r.Name) > 128 {
		return fmt.Errorf("name must be at most 128 characters")
	}
	if len(r.Remark) > 512 {
		return fmt.Errorf("remark must be at most 512 characters")
	}
	if _, err := acl.ValidateIPList(stripGroupRefs(r.SrcIP)); err != nil {
		return fmt.Errorf("src_ip: %w", err)
	}
	if _, err := acl.ValidatePorts(stripGroupRefs(r.SrcPort)); err != nil {
		return fmt.Errorf("src_port: %w", err)
	}
	if _, err := acl.ValidateHosts(stripGroupRefs(r.DstHost)); err != nil {
		return fmt.Errorf("dst_host: %w", err)
	}
	if _, err := acl.ValidatePorts(stripGroupRefs(r.DstPort)); err != nil {
		return fmt.Errorf("dst_port: %w", err)
	}
	if err := validateMACList(r.SrcMAC); err != nil {
		return fmt.Errorf("src_mac: %w", err)
	}
	if r.PathPrefix != "" && !strings.HasPrefix(r.PathPrefix, "/") {
		return fmt.Errorf("path prefix must start with /")
	}
	return nil
}

// validateMACList ensures every src_mac token is a syntactically valid MAC so a
// typo does not silently produce a rule that never matches.
func validateMACList(s string) error {
	for _, tok := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if _, err := net.ParseMAC(tok); err != nil {
			return fmt.Errorf("invalid mac %q", tok)
		}
	}
	return nil
}

func (s *Server) handleTestACL(c *gin.Context) {
	var in struct {
		Protocol string `json:"protocol"`
		Username string `json:"username"`
		SrcIP    string `json:"src_ip"`
		SrcPort  int    `json:"src_port"`
		SrcMAC   string `json:"src_mac"`
		DstHost  string `json:"dst_host"`
		DstPort  int    `json:"dst_port"`
		Path     string `json:"path"`
	}
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if in.Protocol == "" {
		in.Protocol = "http"
	}
	proto := strings.ToLower(in.Protocol)
	if proto != "http" && proto != "https" && proto != "socks5" {
		c.JSON(http.StatusBadRequest, gin.H{"error": "protocol must be http, https or socks5"})
		return
	}
	req := &acl.Request{
		Protocol: proto,
		Username: strings.TrimSpace(in.Username),
		SrcIP:    net.ParseIP(in.SrcIP),
		SrcPort:  in.SrcPort,
		SrcMAC:   in.SrcMAC,
		DstHost:  in.DstHost,
		DstPort:  in.DstPort,
		Path:     in.Path,
	}
	if p := net.ParseIP(in.DstHost); p != nil {
		req.DstIP = p
	}
	c.JSON(http.StatusOK, s.acl.Evaluate(req))
}

// handleProxyUsers

type proxyUserInput struct {
	Username          string `json:"username"`
	Password          string `json:"password"`
	Enabled           *bool  `json:"enabled"`
	Remark            string `json:"remark"`
	RateLimitKbps     int    `json:"rate_limit_kbps"`
	MaxConns          int    `json:"max_conns"`
	SessionTTLMinutes int    `json:"session_ttl_minutes"`
}

func (s *Server) handleListProxyUsers(c *gin.Context) {
	var rows []model.ProxyUser
	s.db.Order("id ASC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows})
}

func (s *Server) handleCreateProxyUser(c *gin.Context) {
	var in proxyUserInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if strings.TrimSpace(in.Username) == "" || len(in.Password) < 8 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "username required and password at least 8 characters"})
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
	if in.RateLimitKbps < 0 || in.MaxConns < 0 || in.SessionTTLMinutes < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "limits must not be negative"})
		return
	}
	u := &model.ProxyUser{
		Username: in.Username, PasswordHash: hash, Enabled: enabled, Remark: in.Remark,
		RateLimitKbps: in.RateLimitKbps, MaxConns: in.MaxConns, SessionTTLMinutes: in.SessionTTLMinutes,
	}
	if err := s.db.Create(u).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = s.proxyAuth.Reload()
	s.audit(c, "proxy_user_create", fmt.Sprintf("user:%d", u.ID), u.Username)
	c.JSON(http.StatusOK, u)
}

func (s *Server) handleUpdateProxyUser(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var existing model.ProxyUser
	if err := s.db.First(&existing, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "user not found"})
		return
	}
	var in proxyUserInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if in.RateLimitKbps < 0 || in.MaxConns < 0 || in.SessionTTLMinutes < 0 {
		c.JSON(http.StatusBadRequest, gin.H{"error": "limits must not be negative"})
		return
	}
	updates := map[string]any{
		"username":            in.Username,
		"remark":              in.Remark,
		"rate_limit_kbps":     in.RateLimitKbps,
		"max_conns":           in.MaxConns,
		"session_ttl_minutes": in.SessionTTLMinutes,
	}
	if in.Enabled != nil {
		updates["enabled"] = *in.Enabled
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
	}
	if err := s.db.Model(&existing).Updates(updates).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	_ = s.proxyAuth.Reload()
	s.audit(c, "proxy_user_update", fmt.Sprintf("user:%d", id), in.Username)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDeleteProxyUser(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	s.db.Delete(&model.ProxyUser{}, id)
	_ = s.proxyAuth.Reload()
	s.audit(c, "proxy_user_delete", fmt.Sprintf("user:%d", id), "")
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
