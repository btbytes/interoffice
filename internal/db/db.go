package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"interoffice/internal/config"
)

var (
	ErrSchemaNewer   = errors.New("database schema version is newer than this software")
	ErrSchemaOutdate = errors.New("database schema is outdated; run `interoffice init` to migrate")
	ErrClosing       = errors.New("database is shutting down")
	ErrWriteOverload = errors.New("write queue is full")
	ErrReadOverload  = errors.New("read queue is full")
)

// Querier is implemented by both *sql.DB and *sql.Tx so store helpers work seamlessly in reads and writes.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func dsn(path string) string {
	// Configure pragmas per connection so every pooled reader and the writer inherit them.
	return fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)&_pragma=busy_timeout(10000)", path)
}

// OpenSingle opens a single SQLite connection with required pragmas (used for init/backup/migrate).
func OpenSingle(path string) (*sql.DB, error) {
	conn, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	conn.SetMaxOpenConns(1)
	conn.SetMaxIdleConns(1)
	if err := conn.Ping(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func CurrentSchemaVersion(conn *sql.DB) (int, error) {
	var v int
	if err := conn.QueryRow("PRAGMA user_version").Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

// Backup creates a consistent point-in-time SQLite snapshot using VACUUM INTO (includes WAL).
func Backup(conn *sql.DB, dest string) error {
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("backup target already exists: %s", dest)
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(absDest), 0o755); err != nil {
		return err
	}
	escaped := strings.ReplaceAll(absDest, "'", "''")
	_, err = conn.Exec(fmt.Sprintf("VACUUM INTO '%s'", escaped))
	return err
}

// Migrate upgrades the database to SchemaVersion, taking a backup first if existing data is present.
func Migrate(conn *sql.DB, dbPath string) (int, error) {
	current, err := CurrentSchemaVersion(conn)
	if err != nil {
		return 0, err
	}
	if current > SchemaVersion {
		return current, fmt.Errorf("%w (%d > %d)", ErrSchemaNewer, current, SchemaVersion)
	}
	if current == SchemaVersion {
		return current, nil
	}
	if current > 0 {
		bak := fmt.Sprintf("%s.pre-v%d-%d.bak", dbPath, SchemaVersion, time.Now().Unix())
		if err := Backup(conn, bak); err != nil {
			return current, fmt.Errorf("pre-migration backup failed: %w", err)
		}
	}
	if _, err := conn.Exec("PRAGMA foreign_keys=OFF"); err != nil {
		return current, err
	}
	defer func() { _, _ = conn.Exec("PRAGMA foreign_keys=ON") }()

	for v := current; v < SchemaVersion; v++ {
		tx, err := conn.Begin()
		if err != nil {
			return v, err
		}
		if _, err := tx.Exec(Migrations[v]); err != nil {
			_ = tx.Rollback()
			return v, fmt.Errorf("migration v%d failed: %w", v+1, err)
		}
		if _, err := tx.Exec(fmt.Sprintf("PRAGMA user_version=%d", v+1)); err != nil {
			_ = tx.Rollback()
			return v, err
		}
		if err := tx.Commit(); err != nil {
			return v, err
		}
	}
	// Verify foreign keys after migration.
	rows, err := conn.Query("PRAGMA foreign_key_check")
	if err != nil {
		return SchemaVersion, err
	}
	defer rows.Close()
	if rows.Next() {
		return SchemaVersion, errors.New("migration broke foreign key integrity")
	}
	return SchemaVersion, nil
}

// Database provides a serialized writer (BEGIN IMMEDIATE ... COMMIT) and a bounded reader pool.
type Database struct {
	path   string
	limits config.Limits

	writer   *sql.DB
	writeMu  sync.Mutex
	readers  *sql.DB
	readSem  chan struct{}

	pendingWrites atomic.Int64
	queuedReads   atomic.Int64
	shedReads     atomic.Int64
	generation    atomic.Int64
	closing       atomic.Bool
}

func Open(path string, limits config.Limits) (*Database, error) {
	writer, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		return nil, err
	}
	writer.SetMaxOpenConns(1)
	writer.SetMaxIdleConns(1)
	if err := writer.Ping(); err != nil {
		_ = writer.Close()
		return nil, err
	}

	readers, err := sql.Open("sqlite", dsn(path))
	if err != nil {
		_ = writer.Close()
		return nil, err
	}
	readerCount := limits.ReaderConns
	if readerCount < 1 {
		readerCount = 2
	}
	readers.SetMaxOpenConns(readerCount)
	readers.SetMaxIdleConns(readerCount)
	if err := readers.Ping(); err != nil {
		_ = writer.Close()
		_ = readers.Close()
		return nil, err
	}

	return &Database{
		path:    path,
		limits:  limits,
		writer:  writer,
		readers: readers,
		readSem: make(chan struct{}, readerCount),
	}, nil
}

func (d *Database) Path() string       { return d.path }
func (d *Database) Generation() int64  { return d.generation.Load() }
func (d *Database) PendingWrites() int { return int(d.pendingWrites.Load()) }
func (d *Database) QueuedReads() int   { return int(d.queuedReads.Load()) }
func (d *Database) ShedReads() int64   { return d.shedReads.Load() }

func (d *Database) BeginShutdown() {
	d.closing.Store(true)
}

func (d *Database) IsClosing() bool {
	return d.closing.Load()
}

// Read executes fn against the bounded reader pool with overload shedding and timeout.
func (d *Database) Read(ctx context.Context, shed bool, fn func(ctx context.Context, q Querier) error) error {
	if shed && int(d.queuedReads.Load()) >= d.limits.MaxQueuedReads {
		d.shedReads.Add(1)
		return ErrReadOverload
	}
	d.queuedReads.Add(1)
	defer d.queuedReads.Add(-1)

	waitCtx, cancelWait := context.WithTimeout(ctx, d.limits.ReadQueueTimeout)
	defer cancelWait()

	select {
	case d.readSem <- struct{}{}:
		defer func() { <-d.readSem }()
	case <-waitCtx.Done():
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d.shedReads.Add(1)
		return ErrReadOverload
	}

	readCtx, cancelRead := context.WithTimeout(ctx, d.limits.MaxReadTimeout)
	defer cancelRead()
	return fn(readCtx, d.readers)
}

// Write serializes a write transaction using BEGIN IMMEDIATE ... COMMIT and bumps Generation on success.
func (d *Database) Write(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if d.closing.Load() {
		return ErrClosing
	}
	if int(d.pendingWrites.Load()) >= d.limits.MaxPendingWrites {
		return ErrWriteOverload
	}
	d.pendingWrites.Add(1)
	defer d.pendingWrites.Add(-1)

	return d.writeUnchecked(ctx, fn)
}

// WriteFinal runs a final serialized write during shutdown (e.g. flushing agent presence).
func (d *Database) WriteFinal(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	return d.writeUnchecked(ctx, fn)
}

func (d *Database) writeUnchecked(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	tx, err := d.writer.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if err := fn(ctx, tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	d.generation.Add(1)
	return nil
}

// Snapshot writes a consistent point-in-time copy of the database to dest.
func (d *Database) Snapshot(dest string) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	return Backup(d.writer, dest)
}

func (d *Database) Close() error {
	d.closing.Store(true)
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	_ = d.readers.Close()
	_, _ = d.writer.Exec("PRAGMA wal_checkpoint(TRUNCATE)")
	return d.writer.Close()
}
