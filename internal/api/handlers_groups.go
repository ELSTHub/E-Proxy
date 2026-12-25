package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"eproxy/internal/acl"
	"eproxy/internal/model"

	"github.com/gin-gonic/gin"
)

// Address groups

type groupInput struct {
	Name    string `json:"name"`
	Content string `json:"content"`
	Remark  string `json:"remark"`
}

func (s *Server) handleListAddressGroups(c *gin.Context) {
	var rows []model.AddressGroup
	s.db.Order("name ASC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows})
}

func (s *Server) handleCreateAddressGroup(c *gin.Context) {
	var in groupInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if err := acl.ValidateGroupName(in.Name); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := acl.ValidateAddressGroupContent(in.Content); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	g := &model.AddressGroup{Name: strings.TrimSpace(in.Name), Content: in.Content, Remark: in.Remark}
	if err := s.db.Create(g).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "group name already exists"})
		return
	}
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "address_group_create", fmt.Sprintf("group:%d", g.ID), g.Name)
	c.JSON(http.StatusOK, g)
}

func (s *Server) handleUpdateAddressGroup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var g model.AddressGroup
	if err := s.db.First(&g, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "group not found"})
		return
	}
	var in groupInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if err := acl.ValidateGroupName(in.Name); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := acl.ValidateAddressGroupContent(in.Content); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.db.Model(&g).Updates(map[string]any{
		"name": strings.TrimSpace(in.Name), "content": in.Content, "remark": in.Remark,
	}).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "group name already exists"})
		return
	}
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "address_group_update", fmt.Sprintf("group:%d", id), in.Name)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDeleteAddressGroup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var g model.AddressGroup
	if err := s.db.First(&g, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "group not found"})
		return
	}
	if err := s.groupReferenced(g.Name, true); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	s.db.Delete(&model.AddressGroup{}, id)
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "address_group_delete", fmt.Sprintf("group:%d", id), g.Name)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// groupReferenced reports whether any ACL rule references @name. addr indicates
// address vs port group (for the error message).
func (s *Server) groupReferenced(name string, addr bool) error {
	var rules []model.ACLRule
	s.db.Find(&rules)
	token := "@" + name
	fields := func(r model.ACLRule) []string {
		if addr {
			return []string{r.SrcIP, r.DstHost}
		}
		return []string{r.SrcPort, r.DstPort}
	}
	for _, r := range rules {
		for _, f := range fields(r) {
			for _, tok := range strings.FieldsFunc(f, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
			}) {
				if tok == token {
					return fmt.Errorf("group @%s is used by rule %q", name, r.Name)
				}
			}
		}
	}
	return nil
}

// Port groups

func (s *Server) handleListPortGroups(c *gin.Context) {
	var rows []model.PortGroup
	s.db.Order("name ASC").Find(&rows)
	c.JSON(http.StatusOK, gin.H{"items": rows})
}

func (s *Server) handleCreatePortGroup(c *gin.Context) {
	var in groupInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if err := acl.ValidateGroupName(in.Name); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := acl.ValidatePortGroupContent(in.Content); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	g := &model.PortGroup{Name: strings.TrimSpace(in.Name), Content: in.Content, Remark: in.Remark}
	if err := s.db.Create(g).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "group name already exists"})
		return
	}
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "port_group_create", fmt.Sprintf("group:%d", g.ID), g.Name)
	c.JSON(http.StatusOK, g)
}

func (s *Server) handleUpdatePortGroup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var g model.PortGroup
	if err := s.db.First(&g, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "group not found"})
		return
	}
	var in groupInput
	if err := bindJSONStrict(c, &in); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid request"})
		return
	}
	if err := acl.ValidateGroupName(in.Name); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := acl.ValidatePortGroupContent(in.Content); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	if err := s.db.Model(&g).Updates(map[string]any{
		"name": strings.TrimSpace(in.Name), "content": in.Content, "remark": in.Remark,
	}).Error; err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "group name already exists"})
		return
	}
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "port_group_update", fmt.Sprintf("group:%d", id), in.Name)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}

func (s *Server) handleDeletePortGroup(c *gin.Context) {
	id, _ := strconv.Atoi(c.Param("id"))
	var g model.PortGroup
	if err := s.db.First(&g, id).Error; err != nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "group not found"})
		return
	}
	if err := s.groupReferenced(g.Name, false); err != nil {
		c.JSON(http.StatusConflict, gin.H{"error": err.Error()})
		return
	}
	s.db.Delete(&model.PortGroup{}, id)
	if err := s.acl.Reload(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}
	s.audit(c, "port_group_delete", fmt.Sprintf("group:%d", id), g.Name)
	c.JSON(http.StatusOK, gin.H{"ok": true})
}
