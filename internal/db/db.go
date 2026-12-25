package db

import (
	"fmt"

	"eproxy/internal/config"
	"eproxy/internal/model"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/mysql"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// Open connects using the resolved runtime configuration.
func Open(cfg *config.Config) (*gorm.DB, error) {
	return OpenDB(cfg.DBDriver, cfg.DBDSN)
}

// OpenDB opens an arbitrary driver/DSN pair and runs auto-migration. It is used
// at startup and by the setup wizard when targeting a different database.
func OpenDB(driver, dsn string) (*gorm.DB, error) {
	driver = normalizeDriver(driver)
	var dialector gorm.Dialector
	switch driver {
	case "sqlite":
		dialector = sqlite.Open(dsn)
	case "mysql":
		dialector = mysql.Open(dsn)
	case "postgres":
		dialector = postgres.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported db driver %q", driver)
	}

	db, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, err
	}

	sqlDB, err := db.DB()
	if err != nil {
		return nil, err
	}
	if driver == "sqlite" {
		// A single writer avoids "database is locked" under concurrent API and
		// log writes while remaining fast enough for this workload.
		sqlDB.SetMaxOpenConns(1)
	}

	if err := db.AutoMigrate(
		&model.AdminUser{},
		&model.ProxyUser{},
		&model.ACLRule{},
		&model.ConnLog{},
		&model.AuditLog{},
		&model.Setting{},
		&model.AddressGroup{},
		&model.PortGroup{},
		&model.RiskEntry{},
		&model.RiskAlert{},
	); err != nil {
		return nil, err
	}
	return db, nil
}

func normalizeDriver(driver string) string {
	switch driver {
	case "mysql":
		return "mysql"
	case "postgres", "pgsql":
		return "postgres"
	default:
		return "sqlite"
	}
}
