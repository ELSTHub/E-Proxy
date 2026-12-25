package setting

import (
	"strconv"
	"sync"

	"eproxy/internal/model"

	"gorm.io/gorm"
)

const (
	KeyDefaultAction      = "default_action"
	KeyProxyAuth          = "proxy_auth_enabled"
	KeyAdminAllow         = "admin_allow"
	KeyLogRetention       = "log_retention_days"
	KeyGlobalRateKbps     = "rate_limit_global_kbps"
	KeySrcRateKbps        = "rate_limit_per_src_kbps"
	KeyMaxConnPerSrc      = "max_conn_per_src"
	KeyProxySessionTTL    = "proxy_session_ttl_minutes"
	KeyRiskMode           = "risk_mode"
	KeyRiskDGAEnabled     = "risk_dga_enabled"
	KeyUpstreamEnabled    = "upstream_proxy_enabled"
	KeyUpstreamURL        = "upstream_proxy_url"
	KeyUpstreamBypass     = "upstream_proxy_bypass"
	KeyDNSServers         = "dns_servers"
	KeyBlockPrivateDest   = "block_private_destination"
	KeySessionTTLHours    = "session_ttl_hours"
	KeyLanguage           = "default_language"
	KeyJWTSecret          = "jwt_secret"
	KeyBrandLogo          = "brand_logo"
	KeyBrandIcon          = "brand_icon"
	KeyBrandSiteTitle     = "brand_site_title"
	KeyBrandSiteSubtitle  = "brand_site_subtitle"
	KeyBrandLoginTitle    = "brand_login_title"
	KeyBrandLoginSubtitle = "brand_login_subtitle"
)

var defaults = map[string]string{
	KeyDefaultAction:      "deny",
	KeyProxyAuth:          "false",
	KeyAdminAllow:         "127.0.0.1/32,::1/128",
	KeyLogRetention:       "30",
	KeyGlobalRateKbps:     "0",
	KeySrcRateKbps:        "0",
	KeyMaxConnPerSrc:      "0",
	KeyProxySessionTTL:    "0",
	KeyRiskMode:           "block",
	KeyRiskDGAEnabled:     "true",
	KeyUpstreamEnabled:    "false",
	KeyUpstreamURL:        "",
	KeyUpstreamBypass:     "",
	KeyDNSServers:         "",
	KeyBlockPrivateDest:   "false",
	KeySessionTTLHours:    "12",
	KeyLanguage:           "en",
	KeyBrandLogo:          "",
	KeyBrandIcon:          "",
	KeyBrandSiteTitle:     "E-Proxy",
	KeyBrandSiteSubtitle:  "",
	KeyBrandLoginTitle:    "E-Proxy",
	KeyBrandLoginSubtitle: "",
}

// Manager caches settings in memory and persists them in the database.
type Manager struct {
	db    *gorm.DB
	mu    sync.RWMutex
	cache map[string]string
}

func New(db *gorm.DB) (*Manager, error) {
	m := &Manager{db: db, cache: map[string]string{}}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) Reload() error {
	var rows []model.Setting
	if err := m.db.Find(&rows).Error; err != nil {
		return err
	}
	next := map[string]string{}
	for k, v := range defaults {
		next[k] = v
	}
	for _, r := range rows {
		next[r.Key] = r.Value
	}
	m.mu.Lock()
	m.cache = next
	m.mu.Unlock()
	return nil
}

func (m *Manager) Snapshot() map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(m.cache))
	for k, v := range m.cache {
		out[k] = v
	}
	return out
}

// Public returns only the keys that are safe to expose to any logged-in user.
func (m *Manager) Public(keys []string) map[string]string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := m.cache[k]; ok {
			out[k] = v
		} else if v, ok := defaults[k]; ok {
			out[k] = v
		}
	}
	return out
}

func (m *Manager) Get(key string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if v, ok := m.cache[key]; ok {
		return v
	}
	return defaults[key]
}

func (m *Manager) GetBool(key string) bool {
	b, _ := strconv.ParseBool(m.Get(key))
	return b
}

func (m *Manager) GetInt(key string) int {
	n, _ := strconv.Atoi(m.Get(key))
	return n
}

func (m *Manager) Set(key, value string) error {
	row := model.Setting{Key: key, Value: value}
	if err := m.db.Save(&row).Error; err != nil {
		return err
	}
	m.mu.Lock()
	m.cache[key] = value
	m.mu.Unlock()
	return nil
}

func (m *Manager) SetMany(values map[string]string) error {
	for k, v := range values {
		row := model.Setting{Key: k, Value: v}
		if err := m.db.Save(&row).Error; err != nil {
			return err
		}
	}
	m.mu.Lock()
	for k, v := range values {
		m.cache[k] = v
	}
	m.mu.Unlock()
	return nil
}

func Defaults() map[string]string {
	out := make(map[string]string, len(defaults))
	for k, v := range defaults {
		out[k] = v
	}
	return out
}
