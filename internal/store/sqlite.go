// Simple Resource Manager
// Copyright (C) 2026  Andrej Zacharevicz
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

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
    icon             TEXT    NOT NULL DEFAULT 'gear'
                     CHECK (icon IN ('laptop', 'smartphone', 'chip', 'gear')),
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

	if err := ensureIconColumn(ctx, db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("migrate icon column: %w", err)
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

// withImmediateTx executes fn inside an explicit SQLite BEGIN IMMEDIATE transaction
// on a single acquired connection so concurrent writers serialize deterministically.
func (s *SQLiteStore) withImmediateTx(ctx context.Context, fn func(conn *sql.Conn) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return fmt.Errorf("acquire sqlite conn: %w", err)
	}
	defer conn.Close()

	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("begin immediate tx: %w", err)
	}

	if err := fn(conn); err != nil {
		_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		return err
	}

	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		_, _ = conn.ExecContext(context.Background(), "ROLLBACK")
		return fmt.Errorf("commit immediate tx: %w", err)
	}
	return nil
}

func expireStale(ctx context.Context, conn *sql.Conn, now time.Time) error {
	nowStr := formatTime(now)
	_, err := conn.ExecContext(
		ctx,
		`UPDATE resources
		 SET state = ?,
		     booked_by = NULL,
		     booking_duration = NULL,
		     booked_at = NULL,
		     booked_until = NULL,
		     updated_at = ?
		 WHERE state = ? AND booked_until <= ?`,
		string(model.StateAvailable), nowStr, string(model.StateBooked), nowStr,
	)
	if err != nil {
		return fmt.Errorf("expire stale leases: %w", err)
	}
	return nil
}

func ensureIconColumn(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(resources);`)
	if err != nil {
		return fmt.Errorf("inspect resources columns: %w", err)
	}
	hasIcon := false
	for rows.Next() {
		var (
			cid     int
			name    string
			colType string
			notNull int
			dfltVal sql.NullString
			pk      int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &dfltVal, &pk); err != nil {
			_ = rows.Close()
			return fmt.Errorf("scan table_info: %w", err)
		}
		if name == "icon" {
			hasIcon = true
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("iterate table_info: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("close table_info: %w", err)
	}

	if hasIcon {
		return nil
	}

	_, err = db.ExecContext(
		ctx,
		`ALTER TABLE resources ADD COLUMN icon TEXT NOT NULL DEFAULT 'gear'
		 CHECK (icon IN ('laptop', 'smartphone', 'chip', 'gear'))`,
	)
	if err != nil {
		return fmt.Errorf("add icon column: %w", err)
	}
	return nil
}

func getByID(ctx context.Context, conn *sql.Conn, id int64) (model.Resource, error) {
	row := conn.QueryRowContext(
		ctx,
		`SELECT id, name, description, icon, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at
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

func resourceExists(ctx context.Context, conn *sql.Conn, id int64) (bool, error) {
	var dummy int
	err := conn.QueryRowContext(ctx, `SELECT 1 FROM resources WHERE id = ?`, id).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check resource %d existence: %w", id, err)
	}
	return true, nil
}

// Create inserts a new available resource with the given trimmed name, description, and device icon.
// An empty icon defaults to model.DefaultDeviceIcon ("gear").
func (s *SQLiteStore) Create(ctx context.Context, name, description string, icon model.DeviceIcon) (model.Resource, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.Resource{}, fmt.Errorf("%w: resource name must not be empty", ErrInvalidInput)
	}

	resolvedIcon := model.DefaultDeviceIcon
	if rawIcon := strings.TrimSpace(string(icon)); rawIcon != "" {
		parsed, ok := model.ParseDeviceIcon(rawIcon)
		if !ok {
			return model.Resource{}, fmt.Errorf("%w: unsupported device icon %q (must be one of laptop, smartphone, chip, gear)", ErrInvalidInput, rawIcon)
		}
		resolvedIcon = parsed
	}

	now := s.Now()
	nowStr := formatTime(now)

	res, err := s.db.ExecContext(
		ctx,
		`INSERT INTO resources (name, description, icon, state, created_at, updated_at)
		 VALUES (?, ?, ?, ?, ?, ?)`,
		name, description, string(resolvedIcon), string(model.StateAvailable), nowStr, nowStr,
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
		Icon:        resolvedIcon,
		State:       model.StateAvailable,
		CreatedAt:   now,
		UpdatedAt:   now,
	}, nil
}

// List expires any stale leases and returns all managed resources ordered by ascending ID.
func (s *SQLiteStore) List(ctx context.Context) ([]model.Resource, error) {
	var resources []model.Resource
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := expireStale(ctx, conn, s.Now()); err != nil {
			return err
		}

		rows, err := conn.QueryContext(
			ctx,
			`SELECT id, name, description, icon, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at
			 FROM resources
			 ORDER BY id ASC`,
		)
		if err != nil {
			return fmt.Errorf("list resources: %w", err)
		}
		defer rows.Close()

		resources = make([]model.Resource, 0)
		for rows.Next() {
			r, err := scanResource(rows)
			if err != nil {
				return fmt.Errorf("scan resource: %w", err)
			}
			resources = append(resources, r)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("iterate resources: %w", err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return resources, nil
}

// Get expires any stale leases and returns a single managed resource by ID.
func (s *SQLiteStore) Get(ctx context.Context, id int64) (model.Resource, error) {
	var resource model.Resource
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := expireStale(ctx, conn, s.Now()); err != nil {
			return err
		}
		r, err := getByID(ctx, conn, id)
		if err != nil {
			return err
		}
		resource = r
		return nil
	})
	if err != nil {
		return model.Resource{}, err
	}
	return resource, nil
}

// Update updates a resource's name, description, and (when non-empty) device icon
// while preserving any active booking state. An empty icon preserves the existing icon.
func (s *SQLiteStore) Update(ctx context.Context, id int64, name, description string, icon model.DeviceIcon) (model.Resource, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return model.Resource{}, fmt.Errorf("%w: resource name must not be empty", ErrInvalidInput)
	}

	var (
		updateIcon   bool
		resolvedIcon model.DeviceIcon
	)
	if rawIcon := strings.TrimSpace(string(icon)); rawIcon != "" {
		parsed, ok := model.ParseDeviceIcon(rawIcon)
		if !ok {
			return model.Resource{}, fmt.Errorf("%w: unsupported device icon %q (must be one of laptop, smartphone, chip, gear)", ErrInvalidInput, rawIcon)
		}
		updateIcon = true
		resolvedIcon = parsed
	}

	var updated model.Resource
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := s.Now()
		if err := expireStale(ctx, conn, now); err != nil {
			return err
		}

		var (
			res sql.Result
			err error
		)
		if updateIcon {
			res, err = conn.ExecContext(
				ctx,
				`UPDATE resources SET name = ?, description = ?, icon = ?, updated_at = ? WHERE id = ?`,
				name, description, string(resolvedIcon), formatTime(now), id,
			)
		} else {
			res, err = conn.ExecContext(
				ctx,
				`UPDATE resources SET name = ?, description = ?, updated_at = ? WHERE id = ?`,
				name, description, formatTime(now), id,
			)
		}
		if err != nil {
			if isUniqueConstraintErr(err) {
				return fmt.Errorf("%w: %s", ErrConflict, name)
			}
			return fmt.Errorf("update resource %d: %w", id, err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected on update %d: %w", id, err)
		}
		if affected == 0 {
			return ErrNotFound
		}

		r, err := getByID(ctx, conn, id)
		if err != nil {
			return err
		}
		updated = r
		return nil
	})
	if err != nil {
		return model.Resource{}, err
	}
	return updated, nil
}

// Delete removes an available resource by ID. Actively booked resources are rejected
// with ErrResourceBooked after expiring any stale leases.
func (s *SQLiteStore) Delete(ctx context.Context, id int64) error {
	return s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		if err := expireStale(ctx, conn, s.Now()); err != nil {
			return err
		}

		res, err := conn.ExecContext(
			ctx,
			`DELETE FROM resources WHERE id = ? AND state = ?`,
			id, string(model.StateAvailable),
		)
		if err != nil {
			return fmt.Errorf("delete resource %d: %w", id, err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected on delete %d: %w", id, err)
		}
		if affected > 0 {
			return nil
		}

		exists, err := resourceExists(ctx, conn, id)
		if err != nil {
			return err
		}
		if !exists {
			return ErrNotFound
		}
		return ErrResourceBooked
	})
}

// Book atomically transitions an available resource to booked for duration d starting now.
// Stale leases are expired first; actively booked resources return ErrResourceBooked.
func (s *SQLiteStore) Book(ctx context.Context, id int64, bookedBy, rawDuration string, d time.Duration) (model.Resource, error) {
	bookedBy = strings.TrimSpace(bookedBy)
	rawDuration = strings.TrimSpace(rawDuration)
	if bookedBy == "" {
		return model.Resource{}, fmt.Errorf("%w: booked_by must not be empty", ErrInvalidInput)
	}
	if rawDuration == "" || d <= 0 {
		return model.Resource{}, fmt.Errorf("%w: booking duration must be positive", ErrInvalidInput)
	}

	var booked model.Resource
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := s.Now()
		if err := expireStale(ctx, conn, now); err != nil {
			return err
		}

		nowStr := formatTime(now)
		untilStr := formatTime(now.Add(d))

		res, err := conn.ExecContext(
			ctx,
			`UPDATE resources
			 SET state = ?,
			     booked_by = ?,
			     booking_duration = ?,
			     booked_at = ?,
			     booked_until = ?,
			     updated_at = ?
			 WHERE id = ? AND state = ?`,
			string(model.StateBooked), bookedBy, rawDuration, nowStr, untilStr, nowStr,
			id, string(model.StateAvailable),
		)
		if err != nil {
			return fmt.Errorf("book resource %d: %w", id, err)
		}

		affected, err := res.RowsAffected()
		if err != nil {
			return fmt.Errorf("rows affected on book %d: %w", id, err)
		}
		if affected == 0 {
			exists, err := resourceExists(ctx, conn, id)
			if err != nil {
				return err
			}
			if !exists {
				return ErrNotFound
			}
			return ErrResourceBooked
		}

		r, err := getByID(ctx, conn, id)
		if err != nil {
			return err
		}
		booked = r
		return nil
	})
	if err != nil {
		return model.Resource{}, err
	}
	return booked, nil
}

// Release transitions an actively booked resource back to available.
// Non-admin callers may release only bookings they own (booked_by == actorUsername);
// admins may force-release any active booking. Already available or expired resources
// return ErrNotBooked.
func (s *SQLiteStore) Release(ctx context.Context, id int64, actorUsername string, isAdmin bool) (model.Resource, error) {
	actorUsername = strings.TrimSpace(actorUsername)
	if actorUsername == "" {
		return model.Resource{}, fmt.Errorf("%w: actor username must not be empty", ErrInvalidInput)
	}

	var released model.Resource
	err := s.withImmediateTx(ctx, func(conn *sql.Conn) error {
		now := s.Now()
		if err := expireStale(ctx, conn, now); err != nil {
			return err
		}

		current, err := getByID(ctx, conn, id)
		if err != nil {
			return err
		}
		if current.State != model.StateBooked {
			return ErrNotBooked
		}
		if !isAdmin && (current.Booking == nil || current.Booking.BookedBy != actorUsername) {
			return ErrForbidden
		}

		_, err = conn.ExecContext(
			ctx,
			`UPDATE resources
			 SET state = ?,
			     booked_by = NULL,
			     booking_duration = NULL,
			     booked_at = NULL,
			     booked_until = NULL,
			     updated_at = ?
			 WHERE id = ?`,
			string(model.StateAvailable), formatTime(now), id,
		)
		if err != nil {
			return fmt.Errorf("release resource %d: %w", id, err)
		}

		r, err := getByID(ctx, conn, id)
		if err != nil {
			return err
		}
		released = r
		return nil
	})
	if err != nil {
		return model.Resource{}, err
	}
	return released, nil
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanResource(scanner rowScanner) (model.Resource, error) {
	var (
		r               model.Resource
		iconStr         string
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
		&iconStr,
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

	if parsedIcon, ok := model.ParseDeviceIcon(iconStr); ok {
		r.Icon = parsedIcon
	} else {
		r.Icon = model.DefaultDeviceIcon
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
