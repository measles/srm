package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"resource-manager/internal/model"
)

func TestOpenCreatesParentDirAppliesPragmasAndSchema(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "nested", "subdir", "resources.db")
	parentDir := filepath.Dir(dbPath)
	if _, err := os.Stat(parentDir); !os.IsNotExist(err) {
		t.Fatalf("expected parent dir %q not to exist before Open", parentDir)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q) unexpected error: %v", dbPath, err)
	}
	defer func() {
		if err := st.Close(); err != nil {
			t.Errorf("Close() error: %v", err)
		}
	}()

	info, err := os.Stat(parentDir)
	if err != nil {
		t.Fatalf("parent dir %q not created: %v", parentDir, err)
	}
	if !info.IsDir() {
		t.Fatalf("expected %q to be a directory", parentDir)
	}

	ctx := context.Background()
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping() unexpected error: %v", err)
	}

	var journalMode string
	if err := st.db.QueryRowContext(ctx, "PRAGMA journal_mode;").Scan(&journalMode); err != nil {
		t.Fatalf("query journal_mode: %v", err)
	}
	if strings.ToLower(journalMode) != "wal" {
		t.Errorf("journal_mode = %q, want %q", journalMode, "wal")
	}

	var busyTimeout int
	if err := st.db.QueryRowContext(ctx, "PRAGMA busy_timeout;").Scan(&busyTimeout); err != nil {
		t.Fatalf("query busy_timeout: %v", err)
	}
	if busyTimeout != 5000 {
		t.Errorf("busy_timeout = %d, want 5000", busyTimeout)
	}

	var foreignKeys int
	if err := st.db.QueryRowContext(ctx, "PRAGMA foreign_keys;").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign_keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Errorf("foreign_keys = %d, want 1", foreignKeys)
	}

	// Verify schema CHECK constraints reject invalid state and inconsistent booking columns.
	nowStr := formatTime(time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC))
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO resources (name, state, created_at, updated_at) VALUES ('bad-state', 'invalid', ?, ?)`,
		nowStr, nowStr); err == nil {
		t.Error("expected CHECK constraint failure for invalid state, got nil")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO resources (name, state, created_at, updated_at) VALUES ('incomplete-booked', 'booked', ?, ?)`,
		nowStr, nowStr); err == nil {
		t.Error("expected CHECK constraint failure for booked row with NULL booking fields, got nil")
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO resources (name, state, booked_by, created_at, updated_at) VALUES ('dirty-avail', 'available', 'user', ?, ?)`,
		nowStr, nowStr); err == nil {
		t.Error("expected CHECK constraint failure for available row with non-NULL booked_by, got nil")
	}
}

func TestOpenInvalidPath(t *testing.T) {
	for _, path := range []string{"", "   ", "\t\n"} {
		st, err := Open(path)
		if err == nil {
			_ = st.Close()
			t.Fatalf("Open(%q) expected error, got nil", path)
		}
		if !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Open(%q) error = %v, want ErrInvalidInput", path, err)
		}
	}
}

func TestCRUDHappyPathAndDeterministicClock(t *testing.T) {
	// Use a non-UTC zone with sub-second precision to verify UTC conversion & fixed-width round-trip.
	est := time.FixedZone("EST", -5*3600)
	current := time.Date(2026, 12, 30, 7, 15, 30, 123456789, est)
	clock := func() time.Time { return current }

	dbPath := filepath.Join(t.TempDir(), "crud.db")
	st, err := Open(dbPath, WithClock(clock))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	// Empty List must return a non-nil empty slice (JSON marshals as [], not null).
	empty, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List() on empty DB error: %v", err)
	}
	if empty == nil {
		t.Fatal("List() on empty DB returned nil slice, want non-nil empty slice")
	}
	if len(empty) != 0 {
		t.Fatalf("List() on empty DB len = %d, want 0", len(empty))
	}

	// Create first resource with padded name.
	created1, err := st.Create(ctx, "  Staging Server A  ", "Rack 2 build runner")
	if err != nil {
		t.Fatalf("Create(1) error: %v", err)
	}
	wantT1 := current.UTC()
	if created1.ID != 1 {
		t.Errorf("created1.ID = %d, want 1", created1.ID)
	}
	if created1.Name != "Staging Server A" {
		t.Errorf("created1.Name = %q, want %q", created1.Name, "Staging Server A")
	}
	if created1.Description != "Rack 2 build runner" {
		t.Errorf("created1.Description = %q, want %q", created1.Description, "Rack 2 build runner")
	}
	if created1.State != model.StateAvailable || created1.Booking != nil {
		t.Errorf("created1 state/booking = (%q, %+v), want (available, nil)", created1.State, created1.Booking)
	}
	if !created1.CreatedAt.Equal(wantT1) || !created1.UpdatedAt.Equal(wantT1) {
		t.Errorf("created1 timestamps = (%v, %v), want %v", created1.CreatedAt, created1.UpdatedAt, wantT1)
	}

	// Advance clock and create second resource with empty description.
	current = current.Add(10 * time.Minute)
	created2, err := st.Create(ctx, "GPU Node B", "")
	if err != nil {
		t.Fatalf("Create(2) error: %v", err)
	}
	if created2.ID != 2 {
		t.Errorf("created2.ID = %d, want 2", created2.ID)
	}

	// Get verifies UTC round-trip precision from SQLite storage.
	got1, err := st.Get(ctx, created1.ID)
	if err != nil {
		t.Fatalf("Get(1) error: %v", err)
	}
	if got1.Name != created1.Name || got1.Description != created1.Description || got1.State != model.StateAvailable || got1.Booking != nil {
		t.Errorf("Get(1) = %+v, want match with %+v", got1, created1)
	}
	if !got1.CreatedAt.Equal(wantT1) || got1.CreatedAt.Location() != time.UTC {
		t.Errorf("Get(1).CreatedAt = %v (loc=%v), want %v (UTC)", got1.CreatedAt, got1.CreatedAt.Location(), wantT1)
	}

	// List returns resources ordered by ascending ID.
	list, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(list) != 2 || list[0].ID != 1 || list[1].ID != 2 {
		t.Fatalf("List() = %+v, want 2 items ordered by ascending ID [1, 2]", list)
	}

	// Update resource 1 name and description at a later timestamp.
	current = current.Add(25 * time.Minute)
	wantT3 := current.UTC()
	updated1, err := st.Update(ctx, created1.ID, "  Staging Server A-v2 ", "Updated rack 3 runner")
	if err != nil {
		t.Fatalf("Update(1) error: %v", err)
	}
	if updated1.Name != "Staging Server A-v2" || updated1.Description != "Updated rack 3 runner" {
		t.Errorf("Update(1) = %+v, want trimmed name & updated description", updated1)
	}
	if !updated1.CreatedAt.Equal(wantT1) {
		t.Errorf("Update(1).CreatedAt changed to %v, want %v", updated1.CreatedAt, wantT1)
	}
	if !updated1.UpdatedAt.Equal(wantT3) {
		t.Errorf("Update(1).UpdatedAt = %v, want %v", updated1.UpdatedAt, wantT3)
	}

	// Updating only description while keeping the same name must succeed (no self-conflict).
	current = current.Add(5 * time.Minute)
	wantT4 := current.UTC()
	updatedSameName, err := st.Update(ctx, created1.ID, "Staging Server A-v2", "New description only")
	if err != nil {
		t.Fatalf("Update(1, same name) unexpected error: %v", err)
	}
	if updatedSameName.Description != "New description only" || !updatedSameName.UpdatedAt.Equal(wantT4) {
		t.Errorf("Update(1, same name) = %+v, want updated description & timestamp %v", updatedSameName, wantT4)
	}

	// Delete resource 1 and verify removal.
	if err := st.Delete(ctx, created1.ID); err != nil {
		t.Fatalf("Delete(1) error: %v", err)
	}
	if _, err := st.Get(ctx, created1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(deleted 1) err = %v, want ErrNotFound", err)
	}
	remaining, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List() after delete error: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != created2.ID {
		t.Errorf("List() after delete = %+v, want only ID %d", remaining, created2.ID)
	}
}

func TestCRUDValidationAndErrors(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "errors.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()

	// Create empty / whitespace name -> ErrInvalidInput.
	for _, badName := range []string{"", "   ", "\t\n"} {
		if _, err := st.Create(ctx, badName, "desc"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Create(%q) err = %v, want ErrInvalidInput", badName, err)
		}
	}

	r1, err := st.Create(ctx, "Server A", "first")
	if err != nil {
		t.Fatalf("Create(Server A) error: %v", err)
	}
	r2, err := st.Create(ctx, "Server B", "second")
	if err != nil {
		t.Fatalf("Create(Server B) error: %v", err)
	}

	// Duplicate name on Create (exact and whitespace-padded) -> ErrConflict.
	for _, dup := range []string{"Server A", "  Server A  "} {
		if _, err := st.Create(ctx, dup, "dup"); !errors.Is(err, ErrConflict) {
			t.Errorf("Create(%q) err = %v, want ErrConflict", dup, err)
		}
	}

	// Unknown ID on Get, Update, Delete -> ErrNotFound.
	for _, unknownID := range []int64{999, 0, -5} {
		if _, err := st.Get(ctx, unknownID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%d) err = %v, want ErrNotFound", unknownID, err)
		}
		if _, err := st.Update(ctx, unknownID, "Valid Name", "desc"); !errors.Is(err, ErrNotFound) {
			t.Errorf("Update(%d) err = %v, want ErrNotFound", unknownID, err)
		}
		if err := st.Delete(ctx, unknownID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Delete(%d) err = %v, want ErrNotFound", unknownID, err)
		}
	}

	// Update empty / whitespace name -> ErrInvalidInput.
	for _, badName := range []string{"", "   "} {
		if _, err := st.Update(ctx, r1.ID, badName, "desc"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Update(%d, %q) err = %v, want ErrInvalidInput", r1.ID, badName, err)
		}
	}

	// Update colliding name (exact and whitespace-padded) -> ErrConflict, and row stays unchanged.
	for _, dup := range []string{"Server A", "  Server A  "} {
		if _, err := st.Update(ctx, r2.ID, dup, "changed"); !errors.Is(err, ErrConflict) {
			t.Errorf("Update(%d, %q) err = %v, want ErrConflict", r2.ID, dup, err)
		}
	}
	stillR2, err := st.Get(ctx, r2.ID)
	if err != nil {
		t.Fatalf("Get(r2) error: %v", err)
	}
	if stillR2.Name != "Server B" || stillR2.Description != "second" {
		t.Errorf("r2 mutated after conflicting update: got %+v", stillR2)
	}

	// Double delete -> second returns ErrNotFound.
	if err := st.Delete(ctx, r1.ID); err != nil {
		t.Fatalf("first Delete(r1) error: %v", err)
	}
	if err := st.Delete(ctx, r1.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second Delete(r1) err = %v, want ErrNotFound", err)
	}
}

func TestPersistenceAcrossReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "persist.db")
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 987654321, time.UTC)
	t1 := t0.Add(2 * time.Hour)
	now := t0

	ctx := context.Background()

	st1, err := Open(dbPath, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("Open(1) error: %v", err)
	}
	r1, err := st1.Create(ctx, "Lab Router 1", "Cisco 2900")
	if err != nil {
		t.Fatalf("Create(1) error: %v", err)
	}
	r2, err := st1.Create(ctx, "Lab Router 2", "Juniper SRX")
	if err != nil {
		t.Fatalf("Create(2) error: %v", err)
	}
	now = t1
	r1, err = st1.Update(ctx, r1.ID, "Lab Router 1A", "Cisco 2900 updated")
	if err != nil {
		t.Fatalf("Update(1) error: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close(1) error: %v", err)
	}

	// Reopen fresh store instance against the same SQLite file.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(2) error: %v", err)
	}
	defer st2.Close()

	list, err := st2.List(ctx)
	if err != nil {
		t.Fatalf("List() after reopen error: %v", err)
	}
	if len(list) != 2 {
		t.Fatalf("List() len = %d, want 2", len(list))
	}

	got1, err := st2.Get(ctx, r1.ID)
	if err != nil {
		t.Fatalf("Get(1) after reopen error: %v", err)
	}
	if got1.Name != "Lab Router 1A" || got1.Description != "Cisco 2900 updated" || got1.State != model.StateAvailable {
		t.Errorf("Get(1) after reopen = %+v, want %+v", got1, r1)
	}
	if !got1.CreatedAt.Equal(t0) || !got1.UpdatedAt.Equal(t1) {
		t.Errorf("Get(1) timestamps = (%v, %v), want (%v, %v)", got1.CreatedAt, got1.UpdatedAt, t0, t1)
	}

	got2, err := st2.Get(ctx, r2.ID)
	if err != nil {
		t.Fatalf("Get(2) after reopen error: %v", err)
	}
	if got2.Name != "Lab Router 2" || got2.Description != "Juniper SRX" || !got2.CreatedAt.Equal(t0) {
		t.Errorf("Get(2) after reopen = %+v, want %+v", got2, r2)
	}
}

func TestConcurrentCRUDSerialization(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "concurrent.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	const workers = 12
	var wg sync.WaitGroup
	errCh := make(chan error, workers*2)

	for i := 0; i < workers; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := st.Create(ctx, fmt.Sprintf("Worker-Resource-%02d", i), "concurrent test")
			if err != nil {
				errCh <- fmt.Errorf("create %d: %w", i, err)
				return
			}
			if _, err := st.Get(ctx, res.ID); err != nil {
				errCh <- fmt.Errorf("get %d: %w", res.ID, err)
				return
			}
			if _, err := st.List(ctx); err != nil {
				errCh <- fmt.Errorf("list %d: %w", i, err)
				return
			}
		}()
	}

	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Error(err)
	}

	all, err := st.List(ctx)
	if err != nil {
		t.Fatalf("final List() error: %v", err)
	}
	if len(all) != workers {
		t.Fatalf("final List() len = %d, want %d", len(all), workers)
	}
}
