package config

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config holds startup-level configuration. Business configuration lives in
// the database and is managed from the web console.
type Config struct {
	ConfigPath  string
	HTTPAddr    string
	SocksAddr   string
	AdminAddr   string
	DBDriver    string
	DBDSN       string
	AdminAllow  string
	TrustProxy  bool
	ShowVersion bool
	Overrides   []string
}

// fileConfig uses pointers so that omitted keys fall back to defaults.
type fileConfig struct {
	HTTPAddr   *string `yaml:"http_addr"`
	SocksAddr  *string `yaml:"socks_addr"`
	AdminAddr  *string `yaml:"admin_addr"`
	DBDriver   *string `yaml:"db_driver"`
	DBDSN      *string `yaml:"db_dsn"`
	AdminAllow *string `yaml:"admin_allow"`
	TrustProxy *bool   `yaml:"trust_proxy"`
}

func defaults() *Config {
	return &Config{
		HTTPAddr:  ":3128",
		SocksAddr: ":1080",
		AdminAddr: ":8080",
		DBDriver:  "sqlite",
		DBDSN:     "eproxy.db",
	}
}

func env(key string) (string, bool) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return "", false
	}
	return v, true
}

func envOr(key, def string) string {
	if v, ok := env(key); ok {
		return v
	}
	return def
}

// Parse resolves configuration with precedence:
// CLI flags > environment variables > config file > built-in defaults.
func Parse(version string) *Config {
	def := defaults()
	c := &Config{}

	flag.StringVar(&c.ConfigPath, "config", envOr("EPROXY_CONFIG", "eproxy.yaml"), "config file path")
	flag.StringVar(&c.HTTPAddr, "http-addr", def.HTTPAddr, "HTTP/HTTPS proxy listen address")
	flag.StringVar(&c.SocksAddr, "socks-addr", def.SocksAddr, "SOCKS5 proxy listen address")
	flag.StringVar(&c.AdminAddr, "admin-addr", def.AdminAddr, "Web console listen address")
	flag.StringVar(&c.DBDriver, "db-driver", def.DBDriver, "database driver: sqlite|mysql|postgres")
	flag.StringVar(&c.DBDSN, "db-dsn", def.DBDSN, "database DSN / file path")
	flag.StringVar(&c.AdminAllow, "admin-allow", "", "initial web console source IP whitelist (comma separated CIDR/IP)")
	flag.BoolVar(&c.TrustProxy, "trust-proxy", false, "trust X-Forwarded-For for client IP")
	flag.BoolVar(&c.ShowVersion, "version", false, "print version and exit")
	flag.Parse()

	set := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { set[f.Name] = true })

	if c.ShowVersion {
		fmt.Println(version)
		os.Exit(0)
	}

	pathExplicit := set["config"]
	if !pathExplicit {
		if _, ok := env("EPROXY_CONFIG"); ok {
			pathExplicit = true
		}
	}

	fileCfg, err := loadFile(c.ConfigPath)
	if err != nil {
		if pathExplicit || !os.IsNotExist(err) {
			fmt.Fprintf(os.Stderr, "config: %v\n", err)
			os.Exit(2)
		}
	}

	eff := defaults()
	applyFile(eff, fileCfg)
	applyEnv(eff)
	applyFlags(eff, c, set)
	eff.ConfigPath = c.ConfigPath
	if abs, err := filepath.Abs(c.ConfigPath); err == nil {
		eff.ConfigPath = abs
	}
	eff.ShowVersion = c.ShowVersion
	for name := range set {
		if name != "config" && name != "version" {
			eff.Overrides = append(eff.Overrides, name)
		}
	}

	eff.DBDriver = strings.ToLower(strings.TrimSpace(eff.DBDriver))
	if eff.DBDriver == "" {
		eff.DBDriver = "sqlite"
	}
	return eff
}

func loadFile(path string) (*fileConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var fc fileConfig
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil && err.Error() != "EOF" {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &fc, nil
}

func applyFile(c *Config, fc *fileConfig) {
	if fc == nil {
		return
	}
	if fc.HTTPAddr != nil {
		c.HTTPAddr = *fc.HTTPAddr
	}
	if fc.SocksAddr != nil {
		c.SocksAddr = *fc.SocksAddr
	}
	if fc.AdminAddr != nil {
		c.AdminAddr = *fc.AdminAddr
	}
	if fc.DBDriver != nil {
		c.DBDriver = *fc.DBDriver
	}
	if fc.DBDSN != nil {
		c.DBDSN = *fc.DBDSN
	}
	if fc.AdminAllow != nil {
		c.AdminAllow = *fc.AdminAllow
	}
	if fc.TrustProxy != nil {
		c.TrustProxy = *fc.TrustProxy
	}
}

func applyEnv(c *Config) {
	if v, ok := env("EPROXY_HTTP_ADDR"); ok {
		c.HTTPAddr = v
	}
	if v, ok := env("EPROXY_SOCKS_ADDR"); ok {
		c.SocksAddr = v
	}
	if v, ok := env("EPROXY_ADMIN_ADDR"); ok {
		c.AdminAddr = v
	}
	if v, ok := env("EPROXY_DB_DRIVER"); ok {
		c.DBDriver = v
	}
	if v, ok := env("EPROXY_DB_DSN"); ok {
		c.DBDSN = v
	}
	if v, ok := env("EPROXY_ADMIN_ALLOW"); ok {
		c.AdminAllow = v
	}
	if v, ok := env("EPROXY_TRUST_PROXY"); ok {
		c.TrustProxy = strings.EqualFold(v, "true")
	}
}

func applyFlags(c, flags *Config, set map[string]bool) {
	if set["http-addr"] {
		c.HTTPAddr = flags.HTTPAddr
	}
	if set["socks-addr"] {
		c.SocksAddr = flags.SocksAddr
	}
	if set["admin-addr"] {
		c.AdminAddr = flags.AdminAddr
	}
	if set["db-driver"] {
		c.DBDriver = flags.DBDriver
	}
	if set["db-dsn"] {
		c.DBDSN = flags.DBDSN
	}
	if set["admin-allow"] {
		c.AdminAllow = flags.AdminAllow
	}
	if set["trust-proxy"] {
		c.TrustProxy = flags.TrustProxy
	}
}

// FileValues is the editable subset of startup configuration stored in the
// YAML config file. It is also what the console form reads and writes.
type FileValues struct {
	HTTPAddr   string `json:"http_addr" yaml:"http_addr"`
	SocksAddr  string `json:"socks_addr" yaml:"socks_addr"`
	AdminAddr  string `json:"admin_addr" yaml:"admin_addr"`
	DBDriver   string `json:"db_driver" yaml:"db_driver"`
	DBDSN      string `json:"db_dsn" yaml:"db_dsn"`
	AdminAllow string `json:"admin_allow" yaml:"admin_allow"`
	TrustProxy bool   `json:"trust_proxy" yaml:"trust_proxy"`
}

// DefaultFileValues returns the values used when a key is omitted.
func DefaultFileValues() FileValues {
	return FileValues{
		HTTPAddr:   ":3128",
		SocksAddr:  ":1080",
		AdminAddr:  ":8080",
		DBDriver:   "sqlite",
		DBDSN:      "eproxy.db",
		AdminAllow: "127.0.0.1/32,::1/128",
	}
}

// ParseFileValues parses config file content into FileValues, filling omitted
// keys with defaults so the console form always shows a complete config.
func ParseFileValues(content string) (FileValues, error) {
	v := DefaultFileValues()
	var fc fileConfig
	dec := yaml.NewDecoder(strings.NewReader(content))
	dec.KnownFields(true)
	if err := dec.Decode(&fc); err != nil && err.Error() != "EOF" {
		return v, fmt.Errorf("invalid yaml: %w", err)
	}
	if fc.HTTPAddr != nil {
		v.HTTPAddr = *fc.HTTPAddr
	}
	if fc.SocksAddr != nil {
		v.SocksAddr = *fc.SocksAddr
	}
	if fc.AdminAddr != nil {
		v.AdminAddr = *fc.AdminAddr
	}
	if fc.DBDriver != nil {
		v.DBDriver = *fc.DBDriver
	}
	if fc.DBDSN != nil {
		v.DBDSN = *fc.DBDSN
	}
	if fc.AdminAllow != nil {
		v.AdminAllow = *fc.AdminAllow
	}
	if fc.TrustProxy != nil {
		v.TrustProxy = *fc.TrustProxy
	}
	return v, nil
}

// ValidateValues validates editable config values before they are persisted.
func ValidateValues(v FileValues) error {
	if strings.TrimSpace(v.HTTPAddr) == "" {
		return fmt.Errorf("http_addr must not be empty")
	}
	if strings.TrimSpace(v.SocksAddr) == "" {
		return fmt.Errorf("socks_addr must not be empty")
	}
	if strings.TrimSpace(v.AdminAddr) == "" {
		return fmt.Errorf("admin_addr must not be empty")
	}
	switch strings.ToLower(strings.TrimSpace(v.DBDriver)) {
	case "sqlite", "mysql", "postgres", "pgsql":
	default:
		return fmt.Errorf("db_driver must be sqlite, mysql or postgres")
	}
	if strings.TrimSpace(v.DBDSN) == "" {
		return fmt.Errorf("db_dsn must not be empty")
	}
	return nil
}

// YAML renders FileValues as a commented config file.
func (v FileValues) YAML() string {
	var b strings.Builder
	b.WriteString("# E-Proxy configuration file\n")
	b.WriteString("# Managed from the web console. CLI flags and environment variables override these values.\n")
	fmt.Fprintf(&b, "http_addr: %s\n", yamlQuote(v.HTTPAddr))
	fmt.Fprintf(&b, "socks_addr: %s\n", yamlQuote(v.SocksAddr))
	fmt.Fprintf(&b, "admin_addr: %s\n", yamlQuote(v.AdminAddr))
	fmt.Fprintf(&b, "db_driver: %s\n", yamlQuote(strings.ToLower(strings.TrimSpace(v.DBDriver))))
	fmt.Fprintf(&b, "db_dsn: %s\n", yamlQuote(v.DBDSN))
	fmt.Fprintf(&b, "admin_allow: %s\n", yamlQuote(v.AdminAllow))
	fmt.Fprintf(&b, "trust_proxy: %t\n", v.TrustProxy)
	return b.String()
}

func yamlQuote(s string) string {
	return "\"" + strings.ReplaceAll(s, "\"", "\\\"") + "\""
}

// Template returns the default config file content.
func Template() string {
	return DefaultFileValues().YAML()
}
