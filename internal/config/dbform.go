package config

import (
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// DBForm is the structured representation of a database connection shown in
// the console. It is converted to/from the single db_dsn string stored on disk
// so switching drivers can present driver-specific fields.
type DBForm struct {
	Driver   string `json:"driver"`
	Path     string `json:"path"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Name     string `json:"name"`
	Params   string `json:"params"`
	SSLMode  string `json:"sslmode"`
}

const mysqlDefaultParams = "charset=utf8mb4&parseTime=True&loc=Local"

// DefaultDBForm returns driver-specific defaults.
func DefaultDBForm(driver string) DBForm {
	switch normalizeDriver(driver) {
	case "mysql":
		return DBForm{Driver: "mysql", Host: "127.0.0.1", Port: 3306, Name: "eproxy", Params: mysqlDefaultParams}
	case "postgres":
		return DBForm{Driver: "postgres", Host: "127.0.0.1", Port: 5432, Name: "eproxy", SSLMode: "disable"}
	default:
		return DBForm{Driver: "sqlite", Path: "eproxy.db"}
	}
}

func normalizeDriver(driver string) string {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "mysql":
		return "mysql"
	case "postgres", "pgsql":
		return "postgres"
	default:
		return "sqlite"
	}
}

var mysqlAddrRe = regexp.MustCompile(`^(.*)@(?:tcp|unix)\(([^)]*)\)/([^?]*)(?:\?(.*))?$`)

// ParseDBForm derives a DBForm from a driver and DSN, falling back to defaults
// for any field that cannot be parsed.
func ParseDBForm(driver, dsn string) DBForm {
	form := DefaultDBForm(driver)
	form.Driver = normalizeDriver(driver)
	dsn = strings.TrimSpace(dsn)
	if dsn == "" {
		return form
	}
	switch form.Driver {
	case "sqlite":
		form.Path = dsn
	case "mysql":
		m := mysqlAddrRe.FindStringSubmatch(dsn)
		if m == nil {
			return form
		}
		cred := m[1]
		if user, pass, ok := strings.Cut(cred, ":"); ok {
			form.User = user
			form.Password = pass
		} else if cred != "" {
			form.User = cred
		}
		if addr := m[2]; addr != "" {
			if h, p, err := net.SplitHostPort(addr); err == nil {
				form.Host = h
				if n, err := strconv.Atoi(p); err == nil {
					form.Port = n
				}
			} else {
				form.Host = addr
			}
		}
		if m[3] != "" {
			form.Name = m[3]
		}
		if m[4] != "" {
			form.Params = m[4]
		}
	case "postgres":
		kv := parsePostgresDSN(dsn)
		if v, ok := kv["host"]; ok {
			form.Host = v
		}
		if v, ok := kv["port"]; ok {
			if n, err := strconv.Atoi(v); err == nil {
				form.Port = n
			}
		}
		if v, ok := kv["user"]; ok {
			form.User = v
		}
		if v, ok := kv["password"]; ok {
			form.Password = v
		}
		if v, ok := kv["dbname"]; ok {
			form.Name = v
		}
		if v, ok := kv["sslmode"]; ok {
			form.SSLMode = v
		}
	}
	return form
}

func parsePostgresDSN(dsn string) map[string]string {
	out := map[string]string{}
	i := 0
	for i < len(dsn) {
		for i < len(dsn) && (dsn[i] == ' ' || dsn[i] == '\t') {
			i++
		}
		start := i
		for i < len(dsn) && dsn[i] != '=' && dsn[i] != ' ' {
			i++
		}
		if i >= len(dsn) || dsn[i] != '=' {
			break
		}
		key := dsn[start:i]
		i++
		var val strings.Builder
		if i < len(dsn) && dsn[i] == '\'' {
			i++
			for i < len(dsn) && dsn[i] != '\'' {
				if dsn[i] == '\\' && i+1 < len(dsn) {
					i++
				}
				val.WriteByte(dsn[i])
				i++
			}
			if i < len(dsn) {
				i++
			}
		} else {
			for i < len(dsn) && dsn[i] != ' ' && dsn[i] != '\t' {
				val.WriteByte(dsn[i])
				i++
			}
		}
		out[key] = val.String()
	}
	return out
}

// DSN renders the DBForm back into a driver-specific DSN string.
func (f DBForm) DSN() string {
	switch normalizeDriver(f.Driver) {
	case "mysql":
		params := strings.TrimSpace(f.Params)
		if params == "" {
			params = mysqlDefaultParams
		}
		var cred string
		if f.Password != "" {
			cred = f.User + ":" + f.Password
		} else {
			cred = f.User
		}
		addr := net.JoinHostPort(f.Host, strconv.Itoa(f.Port))
		return fmt.Sprintf("%s@tcp(%s)/%s?%s", cred, addr, f.Name, params)
	case "postgres":
		ssl := strings.TrimSpace(f.SSLMode)
		if ssl == "" {
			ssl = "disable"
		}
		parts := []string{
			"host=" + pgQuote(f.Host),
			"port=" + strconv.Itoa(f.Port),
			"user=" + pgQuote(f.User),
		}
		if f.Password != "" {
			parts = append(parts, "password="+pgQuote(f.Password))
		}
		parts = append(parts, "dbname="+pgQuote(f.Name), "sslmode="+ssl)
		return strings.Join(parts, " ")
	default:
		return f.Path
	}
}

func pgQuote(v string) string {
	if strings.ContainsAny(v, " '\\") {
		v = strings.ReplaceAll(v, "\\", "\\\\")
		v = strings.ReplaceAll(v, "'", "\\'")
		return "'" + v + "'"
	}
	return v
}

// Validate checks that the fields required for the selected driver are set.
func (f DBForm) Validate() error {
	driver := normalizeDriver(f.Driver)
	switch driver {
	case "sqlite":
		if strings.TrimSpace(f.Path) == "" {
			return fmt.Errorf("database file path must not be empty")
		}
	case "mysql", "postgres":
		if strings.TrimSpace(f.Host) == "" {
			return fmt.Errorf("database host must not be empty")
		}
		if f.Port <= 0 || f.Port > 65535 {
			return fmt.Errorf("database port must be between 1 and 65535")
		}
		if strings.TrimSpace(f.User) == "" {
			return fmt.Errorf("database username must not be empty")
		}
		if strings.TrimSpace(f.Name) == "" {
			return fmt.Errorf("database name must not be empty")
		}
	}
	return nil
}
