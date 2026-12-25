package auth

import (
	"errors"
	"strings"
	"sync"

	"eproxy/internal/model"
	"eproxy/internal/setting"

	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

// ProxyAuth validates proxy clients against the proxy user table. It is only
// consulted when proxy authentication is enabled in settings.
type ProxyAuth struct {
	db       *gorm.DB
	settings *setting.Manager
	mu       sync.RWMutex
	users    map[string]model.ProxyUser
}

func NewProxyAuth(db *gorm.DB, settings *setting.Manager) (*ProxyAuth, error) {
	a := &ProxyAuth{db: db, settings: settings}
	if err := a.Reload(); err != nil {
		return nil, err
	}
	return a, nil
}

func (a *ProxyAuth) Reload() error {
	var users []model.ProxyUser
	if err := a.db.Where("enabled = ?", true).Find(&users).Error; err != nil {
		return err
	}
	next := make(map[string]model.ProxyUser, len(users))
	for _, u := range users {
		next[u.Username] = u
	}
	a.mu.Lock()
	a.users = next
	a.mu.Unlock()
	return nil
}

func (a *ProxyAuth) Enabled() bool {
	return a.settings.GetBool(setting.KeyProxyAuth)
}

// Verify returns nil when the credentials are valid or when authentication is
// disabled. An empty username is returned for the audit trail when disabled.
func (a *ProxyAuth) Verify(username, password string) error {
	if !a.Enabled() {
		return nil
	}
	a.mu.RLock()
	user, ok := a.users[username]
	a.mu.RUnlock()
	if !ok {
		return errors.New("invalid proxy credentials")
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return errors.New("invalid proxy credentials")
	}
	return nil
}

// Lookup returns the cached record for an authenticated proxy user.
func (a *ProxyAuth) Lookup(username string) (model.ProxyUser, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	u, ok := a.users[username]
	return u, ok
}

func (a *ProxyAuth) CurrentUser(username string) string {
	if !a.Enabled() || strings.TrimSpace(username) == "" {
		return ""
	}
	return username
}

// HashPassword produces a bcrypt hash.
func HashPassword(password string) (string, error) {
	b, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	return string(b), err
}

func CheckPassword(hash, password string) bool {
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
