package logstore

import (
	"context"
	"log"
	"sync"
	"sync/atomic"
	"time"

	"eproxy/internal/model"

	"gorm.io/gorm"
)

// Store buffers connection and audit records and writes them asynchronously.
type Store struct {
	db      *gorm.DB
	connCh  chan *model.ConnLog
	auditCh chan *model.AuditLog
	riskCh  chan *model.RiskAlert
	wg      sync.WaitGroup
	dropped uint64
}

func New(db *gorm.DB) *Store {
	return &Store{
		db:      db,
		connCh:  make(chan *model.ConnLog, 4096),
		auditCh: make(chan *model.AuditLog, 1024),
		riskCh:  make(chan *model.RiskAlert, 1024),
	}
}

func (s *Store) Start(ctx context.Context) {
	s.wg.Add(3)
	go s.workerConn(ctx)
	go s.workerAudit(ctx)
	go s.workerRisk(ctx)
}

func (s *Store) Dropped() uint64 { return atomic.LoadUint64(&s.dropped) }

func (s *Store) Conn(entry *model.ConnLog) {
	if entry.Time.IsZero() {
		entry.Time = time.Now()
	}
	select {
	case s.connCh <- entry:
	default:
		atomic.AddUint64(&s.dropped, 1)
	}
}

func (s *Store) Risk(entry *model.RiskAlert) {
	if entry.Time.IsZero() {
		entry.Time = time.Now()
	}
	select {
	case s.riskCh <- entry:
	default:
	}
}

func (s *Store) Audit(entry *model.AuditLog) {
	if entry.Time.IsZero() {
		entry.Time = time.Now()
	}
	select {
	case s.auditCh <- entry:
	default:
	}
}

func (s *Store) workerConn(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			s.flushConn()
			return
		case entry := <-s.connCh:
			batch := s.drainConn(entry, 256)
			if err := s.insertConn(batch); err != nil {
				log.Printf("logstore: insert conn log failed: %v", err)
			}
		}
	}
}

func (s *Store) workerAudit(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			s.flushAudit()
			return
		case entry := <-s.auditCh:
			batch := s.drainAudit(entry, 256)
			if err := s.db.Create(batch).Error; err != nil {
				log.Printf("logstore: insert audit log failed: %v", err)
			}
		}
	}
}

func (s *Store) workerRisk(ctx context.Context) {
	defer s.wg.Done()
	for {
		select {
		case <-ctx.Done():
			s.flushRisk()
			return
		case entry := <-s.riskCh:
			batch := s.drainRisk(entry, 256)
			if err := s.db.Create(batch).Error; err != nil {
				log.Printf("logstore: insert risk alert failed: %v", err)
			}
		}
	}
}

func (s *Store) drainRisk(first *model.RiskAlert, max int) []*model.RiskAlert {
	batch := make([]*model.RiskAlert, 0, max)
	batch = append(batch, first)
	for len(batch) < max {
		select {
		case e := <-s.riskCh:
			batch = append(batch, e)
		default:
			return batch
		}
	}
	return batch
}

func (s *Store) flushRisk() {
	for {
		select {
		case entry := <-s.riskCh:
			if err := s.db.Create([]*model.RiskAlert{entry}).Error; err != nil {
				log.Printf("logstore: insert risk alert failed: %v", err)
			}
		default:
			return
		}
	}
}

func (s *Store) drainConn(first *model.ConnLog, max int) []*model.ConnLog {
	batch := make([]*model.ConnLog, 0, max)
	batch = append(batch, first)
	for len(batch) < max {
		select {
		case e := <-s.connCh:
			batch = append(batch, e)
		default:
			return batch
		}
	}
	return batch
}

func (s *Store) drainAudit(first *model.AuditLog, max int) []*model.AuditLog {
	batch := make([]*model.AuditLog, 0, max)
	batch = append(batch, first)
	for len(batch) < max {
		select {
		case e := <-s.auditCh:
			batch = append(batch, e)
		default:
			return batch
		}
	}
	return batch
}

func (s *Store) insertConn(batch []*model.ConnLog) error {
	return s.db.Create(batch).Error
}

func (s *Store) flushConn() {
	for {
		select {
		case entry := <-s.connCh:
			if err := s.insertConn([]*model.ConnLog{entry}); err != nil {
				log.Printf("logstore: insert conn log failed: %v", err)
			}
		default:
			return
		}
	}
}

func (s *Store) flushAudit() {
	for {
		select {
		case entry := <-s.auditCh:
			if err := s.db.Create([]*model.AuditLog{entry}).Error; err != nil {
				log.Printf("logstore: insert audit log failed: %v", err)
			}
		default:
			return
		}
	}
}

// Cleanup removes records older than retention days.
func (s *Store) Cleanup(days int) {
	if days <= 0 {
		return
	}
	cutoff := time.Now().AddDate(0, 0, -days)
	if err := s.db.Where("time < ?", cutoff).Delete(&model.ConnLog{}).Error; err != nil {
		log.Printf("logstore: cleanup conn logs failed: %v", err)
	}
	if err := s.db.Where("time < ?", cutoff).Delete(&model.RiskAlert{}).Error; err != nil {
		log.Printf("logstore: cleanup risk alerts failed: %v", err)
	}
}
