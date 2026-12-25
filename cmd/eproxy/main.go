package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"eproxy/internal/acl"
	"eproxy/internal/api"
	"eproxy/internal/auth"
	"eproxy/internal/config"
	"eproxy/internal/db"
	"eproxy/internal/logstore"
	"eproxy/internal/proxy"
	"eproxy/internal/risk"
	"eproxy/internal/setting"
	"eproxy/internal/web"
)

var version = "1.0.0"

func main() {
	cfg := config.Parse(version)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	ensureConfigFile(cfg.ConfigPath)

	database, err := db.Open(cfg)
	if err != nil {
		log.Fatalf("database: %v", err)
	}
	settings, err := setting.New(database)
	if err != nil {
		log.Fatalf("settings: %v", err)
	}
	if err := ensureJWTSecret(settings); err != nil {
		log.Fatalf("jwt secret: %v", err)
	}
	if cfg.AdminAllow != "" {
		_ = settings.Set(setting.KeyAdminAllow, normalizeAllow(cfg.AdminAllow))
	}

	logs := logstore.New(database)
	logs.Start(ctx)

	engine, err := acl.NewEngine(database, settings)
	if err != nil {
		log.Fatalf("acl: %v", err)
	}
	proxyAuth, err := auth.NewProxyAuth(database, settings)
	if err != nil {
		log.Fatalf("proxy auth: %v", err)
	}
	riskMatcher, err := risk.NewMatcher(database, settings)
	if err != nil {
		log.Fatalf("risk: %v", err)
	}
	stats := proxy.NewStats()
	pserver := proxy.NewServer(engine, proxyAuth, logs, stats, settings, riskMatcher)
	pserver.Start(ctx)

	restartCh := make(chan struct{}, 1)
	apiServer := api.NewServer(api.Deps{
		DB:           database,
		Settings:     settings,
		ACL:          engine,
		Proxy:        pserver,
		Stats:        stats,
		Logs:         logs,
		ProxyAuth:    proxyAuth,
		Risk:         riskMatcher,
		Version:      version,
		TrustProxy:   cfg.TrustProxy,
		ConfigPath:   cfg.ConfigPath,
		CLIOverrides: cfg.Overrides,
		DBDriver:     cfg.DBDriver,
		DBDSN:        cfg.DBDSN,
		HTTPAddr:     cfg.HTTPAddr,
		SocksAddr:    cfg.SocksAddr,
		AdminAddr:    cfg.AdminAddr,
		Restart: func() {
			select {
			case restartCh <- struct{}{}:
			default:
			}
		},
	})
	apiServer.StartCleanup(ctx)

	sub, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		log.Fatalf("embed: %v", err)
	}

	httpErr := make(chan error, 3)
	go func() {
		if err := pserver.ServeHTTP(ctx, cfg.HTTPAddr); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- fmt.Errorf("http proxy: %w", err)
		}
	}()
	go func() {
		if err := pserver.ServeSOCKS(ctx, cfg.SocksAddr); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- fmt.Errorf("socks proxy: %w", err)
		}
	}()

	manager := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           apiServer.Router(sub),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		log.Printf("E-Proxy %s", version)
		log.Printf("HTTP/HTTPS proxy listening on %s", cfg.HTTPAddr)
		log.Printf("SOCKS5 proxy listening on %s", cfg.SocksAddr)
		log.Printf("Web console listening on %s", cfg.AdminAddr)
		if err := manager.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			httpErr <- fmt.Errorf("web console: %w", err)
		}
	}()

	restart := false
	select {
	case <-ctx.Done():
	case err := <-httpErr:
		log.Printf("fatal: %v", err)
		cancel()
	case <-restartCh:
		log.Printf("restart requested via console")
		restart = true
		cancel()
	}

	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = manager.Shutdown(shutdownCtx)
	log.Printf("shutting down")

	if restart {
		// Give log workers a moment to flush before replacing the process image.
		time.Sleep(300 * time.Millisecond)
		if sqlDB, err := database.DB(); err == nil {
			_ = sqlDB.Close()
		}
		restartProcess()
	}
}

// ensureConfigFile writes a commented template when no config file exists yet so
// the console's config editor has something to work with.
func ensureConfigFile(path string) {
	if path == "" {
		return
	}
	if _, err := os.Stat(path); err == nil {
		return
	} else if !os.IsNotExist(err) {
		return
	}
	if err := os.WriteFile(path, []byte(config.Template()), 0o600); err != nil {
		log.Printf("could not create config file %s: %v", path, err)
		return
	}
	log.Printf("created default config file %s", path)
}

// restartProcess re-executes the current binary with the original arguments so
// configuration file changes take effect.
func restartProcess() {
	exe, err := os.Executable()
	if err != nil {
		log.Printf("restart failed: %v", err)
		return
	}
	if err := syscall.Exec(exe, os.Args, os.Environ()); err != nil {
		log.Printf("restart exec failed: %v", err)
	}
}

func ensureJWTSecret(settings *setting.Manager) error {
	if strings.TrimSpace(settings.Get(setting.KeyJWTSecret)) != "" {
		return nil
	}
	return settings.Set(setting.KeyJWTSecret, randomPassword(32))
}

func normalizeAllow(raw string) string {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\n'
	})
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.Contains(p, "/") {
			if ip := net.ParseIP(p); ip != nil {
				if ip.To4() != nil {
					p += "/32"
				} else {
					p += "/128"
				}
			}
		}
		out = append(out, p)
	}
	return strings.Join(out, ",")
}

func randomPassword(n int) string {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		log.Fatalf("crypto/rand unavailable: %v", err)
	}
	return hex.EncodeToString(buf)[:n]
}
