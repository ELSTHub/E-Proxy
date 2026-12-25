package model

import "time"

// AdminUser is a web console account.
const (
	RoleAdmin    = "admin"
	RoleReadonly = "readonly"
)

type AdminUser struct {
	ID                 uint       `gorm:"primaryKey" json:"id"`
	Username           string     `gorm:"uniqueIndex;size:64;not null" json:"username"`
	PasswordHash       string     `gorm:"size:255;not null" json:"-"`
	Role               string     `gorm:"size:32;not null;default:readonly" json:"role"`
	Enabled            bool       `gorm:"not null;default:true" json:"enabled"`
	MustChangePassword bool       `gorm:"not null;default:false" json:"must_change_password"`
	TokenVersion       int        `gorm:"not null;default:0" json:"-"`
	LastLoginAt        *time.Time `json:"last_login_at"`
	CreatedAt          time.Time  `json:"created_at"`
	UpdatedAt          time.Time  `json:"updated_at"`
}

// ProxyUser is an optional proxy authentication account. Per-user limits of 0
// fall back to the corresponding global defaults.
type ProxyUser struct {
	ID           uint   `gorm:"primaryKey" json:"id"`
	Username     string `gorm:"uniqueIndex;size:64;not null" json:"username"`
	PasswordHash string `gorm:"size:255;not null" json:"-"`
	Enabled      bool   `gorm:"not null;default:true" json:"enabled"`
	Remark       string `gorm:"size:255" json:"remark"`
	// RateLimitKbps caps this user's bandwidth (0 = use global default).
	RateLimitKbps int `gorm:"not null;default:0" json:"rate_limit_kbps"`
	// MaxConns caps concurrent connections for this user (0 = use global default).
	MaxConns int `gorm:"not null;default:0" json:"max_conns"`
	// SessionTTLMinutes caps the lifetime of a single tunnel/session in minutes
	// (0 = use global default, which itself may be 0 meaning unlimited).
	SessionTTLMinutes int       `gorm:"not null;default:0" json:"session_ttl_minutes"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// ACLRule is a single first-match-wins access rule. An empty Username means the
// rule is global; otherwise it applies only to the named proxy user and takes
// precedence over global rules.
type ACLRule struct {
	ID         uint      `gorm:"primaryKey" json:"id"`
	Name       string    `gorm:"size:128" json:"name"`
	Username   string    `gorm:"size:64;index" json:"username"`
	Priority   int       `gorm:"not null;default:100;index" json:"priority"`
	Action     string    `gorm:"size:16;not null;default:deny" json:"action"`
	SrcIP      string    `gorm:"size:512" json:"src_ip"`
	SrcPort    string    `gorm:"size:128" json:"src_port"`
	SrcMAC     string    `gorm:"size:512" json:"src_mac"`
	DstHost    string    `gorm:"size:512" json:"dst_host"`
	DstPort    string    `gorm:"size:128" json:"dst_port"`
	PathPrefix string    `gorm:"size:512" json:"path_prefix"`
	Enabled    bool      `gorm:"not null;default:true" json:"enabled"`
	Remark     string    `gorm:"size:512" json:"remark"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// ConnLog records one proxied connection.
type ConnLog struct {
	ID       uint64    `gorm:"primaryKey" json:"id"`
	Time     time.Time `gorm:"index" json:"time"`
	Protocol string    `gorm:"size:16;index" json:"protocol"`
	SrcIP    string    `gorm:"size:64;index" json:"src_ip"`
	SrcPort  int       `json:"src_port"`
	SrcMAC   string    `gorm:"size:32" json:"src_mac"`
	Username string    `gorm:"size:64;index" json:"username"`
	DstHost  string    `gorm:"size:255;index" json:"dst_host"`
	DstIP    string    `gorm:"size:64" json:"dst_ip"`
	DstPort  int       `json:"dst_port"`
	Path     string    `gorm:"size:1024" json:"path"`
	RuleID   uint      `json:"rule_id"`
	RuleName string    `gorm:"size:128" json:"rule_name"`
	Action   string    `gorm:"size:16;index" json:"action"`
	BytesIn  int64     `json:"bytes_in"`
	BytesOut int64     `json:"bytes_out"`
	Duration int64     `json:"duration_ms"`
	Result   string    `gorm:"size:32;index" json:"result"`
	Error    string    `gorm:"size:512" json:"error"`
}

// AuditLog records console operations.
type AuditLog struct {
	ID       uint64    `gorm:"primaryKey" json:"id"`
	Time     time.Time `gorm:"index" json:"time"`
	Username string    `gorm:"size:64;index" json:"username"`
	Action   string    `gorm:"size:64;index" json:"action"`
	Target   string    `gorm:"size:255" json:"target"`
	Detail   string    `gorm:"size:1024" json:"detail"`
	IP       string    `gorm:"size:64" json:"ip"`
}

// Setting is a simple key/value system setting.
type Setting struct {
	Key   string `gorm:"primaryKey;size:64" json:"key"`
	Value string `gorm:"type:text" json:"value"`
}

// AddressGroup is a named set of IPs, CIDRs, IP ranges and domains.
type AddressGroup struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"uniqueIndex;size:64;not null" json:"name"`
	Content   string    `gorm:"type:text" json:"content"`
	Remark    string    `gorm:"size:255" json:"remark"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PortGroup is a named set of single ports and port ranges.
type PortGroup struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Name      string    `gorm:"uniqueIndex;size:64;not null" json:"name"`
	Content   string    `gorm:"type:text" json:"content"`
	Remark    string    `gorm:"size:255" json:"remark"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RiskEntry is an entry in the high-risk destination address library.
type RiskEntry struct {
	ID        uint      `gorm:"primaryKey" json:"id"`
	Pattern   string    `gorm:"size:512;not null;uniqueIndex" json:"pattern"`
	Type      string    `gorm:"size:16;not null" json:"type"` // domain|wildcard|regex|ip
	Enabled   bool      `gorm:"not null;default:true" json:"enabled"`
	Remark    string    `gorm:"size:255" json:"remark"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// RiskAlert records a runtime risk hit. It never blocks traffic on its own.
type RiskAlert struct {
	ID        uint64    `gorm:"primaryKey" json:"id"`
	Time      time.Time `gorm:"index" json:"time"`
	Protocol  string    `gorm:"size:16;index" json:"protocol"`
	SrcIP     string    `gorm:"size:64;index" json:"src_ip"`
	Username  string    `gorm:"size:64;index" json:"username"`
	DstHost   string    `gorm:"size:255;index" json:"dst_host"`
	DstIP     string    `gorm:"size:64" json:"dst_ip"`
	DstPort   int       `json:"dst_port"`
	MatchedOn string    `gorm:"size:512" json:"matched_on"`
	Entry     string    `gorm:"size:512" json:"entry"`
	Heuristic bool      `json:"heuristic"`
	ACLAction string    `gorm:"size:16" json:"acl_action"`
	Result    string    `gorm:"size:32" json:"result"`
}
