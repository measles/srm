package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	sqlite "modernc.org/sqlite"

	"resource-manager/internal/model"
)

const (
	// timeLayout is a fixed-width UTC RFC3339Nano format so SQLite lexicographical
	// text comparisons match chronological ordering exactly.
	timeLayout = "2006-01-02T15:04:05.000000000Z"

	sqliteConstraintUnique = 2067
)

var (
	ErrNotFound       = errors.New("resource not found")
	ErrConflict       = errors.New("resource name already exists")
	ErrInvalidInput   = errors.New("invalid input")
	ErrResourceBooked = errors.New("resource is currently booked")
	ErrNotBooked      = errors.New("resource is not booked")
	ErrForbidden      = errors.New("forbidden")
)

const schemaDDL = `
CREATE TABLE IF NOT EXISTS resources (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT    NOT NULL UNIQUE,
    description      TEXT    NOT NULL DEFAULT '',
    state            TEXT    NOT NULL DEFAULT 'available'
                     CHECK (state IN ('available', 'booked')),
    booked_by        TEXT,
    booking_duration TEXT,
    booked_at        TEXT,
    booked_until     TEXT,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL,
    CHECK (
        (state = 'available' AND booked_by IS NULL AND booking_duration IS NULL
                             AND booked_at IS NULL AND booked_until IS NULL)
        OR
        (state = 'booked'    AND booked_by IS NOT NULL AND length(trim(booked_by)) > 0
                             AND booking_duration IS NOT NULL AND length(trim(booking_duration)) > 0
                             AND booked_at IS NOT NULL AND booked_until IS NOT NULL)
    )
);
`

// Option configures a SQLiteStore during Open.
type Option func(*SQLiteStore)

// WithClock overrides the clock used for timestamps and lease expiration.
func WithClock(fn func() time.Time) Option {
	return func(s *SQLiteStore) {
		if fn != nil {
			s.now = fn
		}
	}
}

// SQLiteStore persists managed resources in a local SQLite database via modernc.org/sqlite.
type SQLiteStore struct {
	db  *sql.DB
	now func() time.Time
}

// Open opens (or creates) the SQLite database at dbPath, applies WAL and timeout PRAGMAs,
// and ensures the resources table exists.
func Open(dbPath string, opts ...Option) (*SQLiteStore, error) {
	dbPath = strings.TrimSpace(dbPath)
	if dbPath == "" {
		return nil, fmt.Errorf("%w: db_path must not be empty", ErrInvalidInput)
	}

	if dbPath != ":memory:" && !strings.HasPrefix(dbPath, "file::memory:") {
		dir := filepath.Dir(dbPath)
		if dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o750); err != nil {
				return nil, fmt.Errorf("create database directory %q: %w", dir, err)
			}
		}
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	// SQLite supports a single writer at a time; capping open connections to 1
	// serializes in-process writes cleanly without spurious SQLITE_BUSY errors.
	db.SetMaxOpenConns(1)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
	}
	for _, p := range pragmas {
		if _, err := db.ExecContext(ctx, p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply %q: %w", p, err)
		}
	}

	if _, err := db.ExecContext(ctx, schemaDDL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize schema: %w", err)
	}

	s := &SQLiteStore{
		db:  db,
		now: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	return s, nil
}

// Close closes the underlying SQLite database connection.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// Ping verifies database connectivity.
func (s *SQLiteStore) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

// Now returns the current UTC time from the store's clock.
func (s *SQLiteStore) Now() time.Time {
	return s.now().UTC()
}

// Create inserts a new available resource with the given trimmed name and description.
func (s *SQLiteStore) Create(ctx context.Context, name, description string) (model.Resource, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.Resource{}, fmt.Errorf("%w: resource name must not be empty", ErrInvalidInput)
	}

	now := s.Now()
	nowStr := formatTime(now)

	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO resources (name, description, state, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?)`,
		name, description, string(model.StateAvailable), nowStr, nowStr,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return model.Resource{}, fmt.Errorf("%w: %s", ErrConflict, name)
		}
		return model.Resource{}, fmt.Errorf("insert resource: %w", err)
	}

	id, err := res.LastInsertId()
	if err != nil {
		return model.Resource{}, fmt.Errorf("last insert id: %w", err)
	}

	return model.Resource{
		ID:          id,
		Name:        name,
		Description: description,
		State:       model.StateAvailable,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// List returns all managed resources ordered by ascending ID.
func (s *SQLiteStore) List(ctx context.Context) ([]model.Resource, error) {
	rows, err := s.db.QueryContext(
		ctx,
		`SELECT id, name, description, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at
		 FROM resources
		 ORDER BY id ASC`,
	)
	if err != nil {
		return nil, fmt.Errorf("list resources: %w", err)
	}
	defer rows.Close()

	resources := make([]model.Resource, 0)
	for rows.Next() {
		r, err := scanResource(rows)
		if err != nil {
			return nil, fmt.Errorf("scan resource: %w", err)
		}
		resources = append(resources, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate resources: %w", err)
	}

	return resources, nil
}

// Get returns a single managed resource by ID.
func (s *SQLiteStore) Get(ctx context.Context, id int64) (model.Resource, error) {
	row := s.db.QueryRowContext(
		ctx,
		`SELECT id, name, description, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at
		 FROM resources
		 WHERE id = ?`,
		id,
	)
	r, err := scanResource(row)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return model.Resource{}, ErrNotFound
		}
		return model.Resource{}, fmt.Errorf("get resource %d: %w", id, err)
	}
	return r, nil
}

// Update updates a resource's name and description while preserving any active booking state.
func (s *SQLiteStore) Update(ctx context.Context, id int64, name, description string) (model.Resource, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.Resource{}, fmt.Errorf("%w: resource name must not be empty", ErrInvalidInput)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return model.Resource{}, fmt.Errorf("begin update tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	nowStr := formatTime(s.Now())
	res, err := tx.ExecContext(
		ctx,
		`UPDATE resources SET name = ?, description = ?, updated_at = ? WHERE id = ?`,
		name, description, nowStr, id,
	)
	if err != nil {
		if isUniqueConstraintErr(err) {
			return model.Resource{}, fmt.Errorf("%w: %s", ErrConflict, name)
		}
		return model.Resource{}, fmt.Errorf("update resource %d: %w", id, err)
	}

	affected, err := res.RowsAffected()
	if err != nil {
		return model.Resource{}, fmt.Errorf("rows affected on update %d: %w", id, err)
	}
	if affected == 0 {
		return model.Resource{}, ErrNotFound
	}

	row := tx.QueryRowContext(
		ctx,
		`SELECT id, name, description, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at
		 FROM resources
		 WHERE id = ?`,
		id,
	)
	updated, err := scanResource(row)
	if err != nil {
		return model.Resource{}, fmt.Errorf("reload resource %d: %w", id, err)
	}

	if err := tx.Commit(); err != nil {
		return model.Resource{}, fmt.Errorf("commit update tx: %w", err)
	}
	return updated, nil
}

// Delete removes a resource by ID.
func (s *SQLiteStore) Delete(ctx context.Context, id int64) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM resources WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("delete resource %d: %w", id, err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("rows affected on delete %d: %w", id, err)
	}
	if affected == 0 {
		return ErrNotFound
	}
	return nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanResource(scanner rowScanner) (model.Resource, error) {
	var (
		r               model.Resource
		stateStr        string
		bookedBy        sql.NullString
		bookingDuration sql.NullString
		bookedAtStr     sql.NullString
		bookedUntilStr  sql.NullString
		createdAtStr    string
		updatedAtStr    string
	)

	err := scanner.Scan(
		&r.ID,
		&r.Name,
		&r.Description,
		&stateStr,
		&bookedBy,
		&bookingDuration,
		&bookedAtStr,
		&bookedUntilStr,
		&createdAtStr,
		&updatedAtStr,
	)
	if err != nil {
		return model.Resource{}, err
	}

	r.State = model.State(stateStr)

	createdAt, err := parseTime(createdAtStr)
	if err != nil {
		return model.Resource{}, fmt.Errorf("parse created_at: %w", err)
	}
	updatedAt, err := parseTime(updatedAtStr)
	if err != nil {
		return model.Resource{}, fmt.Errorf("parse updated_at: %w", err)
	}
	r.CreatedAt = createdAt
	r.UpdatedAt = updatedAt

	if r.State == model.StateBooked {
		if !bookedBy.Valid || !bookingDuration.Valid || !bookedAtStr.Valid || !bookedUntilStr.Valid {
			return model.Resource{}, errors.New("booked resource has incomplete booking columns")
		}
		bookedAt, err := parseTime(bookedAtStr.String)
		if err != nil {
			return model.Resource{}, fmt.Errorf("parse booked_at: %w", err)
		}
		bookedUntil, err := parseTime(bookedUntilStr.String)
		if err != nil {
			return model.Resource{}, fmt.Errorf("parse booked_until: %w", err)
		}
		r.Booking = &model.Booking{
			BookedBy:    bookedBy.String,
			Duration:    bookingDuration.String,
			BookedAt:    bookedAt,
			BookedUntil: bookedUntil,
		}
	}

	return r, nil
}

func formatTime(t time.Time) string {
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) (time.Time, error) {
	if t, err := time.Parse(timeLayout, s); err == nil {
		return t.UTC(), nil
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}

func isUniqueConstraintErr(err error) bool {
	var sqliteErr *sqlite.Error
	if errors.As(err, &sqliteErr) && sqliteErr.Code() == sqliteConstraintUnique {
		return true
	}
	return strings.Contains(err.Error(), "UNIQUE constraint failed")
}
