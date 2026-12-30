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

	// Verify schema CHECK and NOT NULL constraints on icon column.
	for _, badIcon := range []string{"server", "", "LAPTOP", "device-gear.svg"} {
		if _, err := st.db.ExecContext(ctx,
			`INSERT INTO resources (name, icon, state, created_at, updated_at) VALUES (?, ?, 'available', ?, ?)`,
			"bad-icon-"+badIcon, badIcon, nowStr, nowStr); err == nil {
			t.Errorf("expected CHECK constraint failure for invalid icon %q, got nil", badIcon)
		}
	}
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO resources (name, icon, state, created_at, updated_at) VALUES ('null-icon', NULL, 'available', ?, ?)`,
		nowStr, nowStr); err == nil {
		t.Error("expected NOT NULL constraint failure for NULL icon, got nil")
	}
	// Omitting icon in direct SQL INSERT defaults to 'gear'.
	if _, err := st.db.ExecContext(ctx,
		`INSERT INTO resources (name, state, created_at, updated_at) VALUES ('default-icon-row', 'available', ?, ?)`,
		nowStr, nowStr); err != nil {
		t.Fatalf("INSERT omitting icon failed: %v", err)
	}
	var defaultIcon string
	if err := st.db.QueryRowContext(ctx, `SELECT icon FROM resources WHERE name = 'default-icon-row'`).Scan(&defaultIcon); err != nil {
		t.Fatalf("select default icon: %v", err)
	}
	if defaultIcon != string(model.IconGear) {
		t.Errorf("default icon = %q, want %q", defaultIcon, model.IconGear)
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

	// Create first resource with padded name and empty icon (defaults to gear).
	created1, err := st.Create(ctx, "  Staging Server A  ", "Rack 2 build runner", "")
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
	if created1.Icon != model.DefaultDeviceIcon {
		t.Errorf("created1.Icon = %q, want %q", created1.Icon, model.DefaultDeviceIcon)
	}
	if created1.State != model.StateAvailable || created1.Booking != nil {
		t.Errorf("created1 state/booking = (%q, %+v), want (available, nil)", created1.State, created1.Booking)
	}
	if !created1.CreatedAt.Equal(wantT1) || !created1.UpdatedAt.Equal(wantT1) {
		t.Errorf("created1 timestamps = (%v, %v), want %v", created1.CreatedAt, created1.UpdatedAt, wantT1)
	}

	// Advance clock and create second resource with empty description and explicit chip icon.
	current = current.Add(10 * time.Minute)
	created2, err := st.Create(ctx, "GPU Node B", "", model.IconChip)
	if err != nil {
		t.Fatalf("Create(2) error: %v", err)
	}
	if created2.ID != 2 || created2.Icon != model.IconChip {
		t.Errorf("created2 = (ID=%d, Icon=%q), want (2, %q)", created2.ID, created2.Icon, model.IconChip)
	}

	// Get verifies UTC round-trip precision from SQLite storage.
	got1, err := st.Get(ctx, created1.ID)
	if err != nil {
		t.Fatalf("Get(1) error: %v", err)
	}
	if got1.Name != created1.Name || got1.Description != created1.Description || got1.Icon != created1.Icon || got1.State != model.StateAvailable || got1.Booking != nil {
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

	// Update resource 1 name, description, and icon at a later timestamp.
	current = current.Add(25 * time.Minute)
	wantT3 := current.UTC()
	updated1, err := st.Update(ctx, created1.ID, "  Staging Server A-v2 ", "Updated rack 3 runner", model.IconLaptop)
	if err != nil {
		t.Fatalf("Update(1) error: %v", err)
	}
	if updated1.Name != "Staging Server A-v2" || updated1.Description != "Updated rack 3 runner" || updated1.Icon != model.IconLaptop {
		t.Errorf("Update(1) = %+v, want trimmed name, updated description & laptop icon", updated1)
	}
	if !updated1.CreatedAt.Equal(wantT1) {
		t.Errorf("Update(1).CreatedAt changed to %v, want %v", updated1.CreatedAt, wantT1)
	}
	if !updated1.UpdatedAt.Equal(wantT3) {
		t.Errorf("Update(1).UpdatedAt = %v, want %v", updated1.UpdatedAt, wantT3)
	}

	// Updating only description while keeping the same name and empty icon preserves existing icon.
	current = current.Add(5 * time.Minute)
	wantT4 := current.UTC()
	updatedSameName, err := st.Update(ctx, created1.ID, "Staging Server A-v2", "New description only", "")
	if err != nil {
		t.Fatalf("Update(1, same name) unexpected error: %v", err)
	}
	if updatedSameName.Description != "New description only" || updatedSameName.Icon != model.IconLaptop || !updatedSameName.UpdatedAt.Equal(wantT4) {
		t.Errorf("Update(1, same name) = %+v, want updated description, preserved laptop icon & timestamp %v", updatedSameName, wantT4)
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
		if _, err := st.Create(ctx, badName, "desc", ""); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Create(%q) err = %v, want ErrInvalidInput", badName, err)
		}
	}

	r1, err := st.Create(ctx, "Server A", "first", "")
	if err != nil {
		t.Fatalf("Create(Server A) error: %v", err)
	}
	r2, err := st.Create(ctx, "Server B", "second", "")
	if err != nil {
		t.Fatalf("Create(Server B) error: %v", err)
	}

	// Duplicate name on Create (exact and whitespace-padded) -> ErrConflict.
	for _, dup := range []string{"Server A", "  Server A  "} {
		if _, err := st.Create(ctx, dup, "dup", ""); !errors.Is(err, ErrConflict) {
			t.Errorf("Create(%q) err = %v, want ErrConflict", dup, err)
		}
	}

	// Unknown ID on Get, Update, Delete -> ErrNotFound.
	for _, unknownID := range []int64{999, 0, -5} {
		if _, err := st.Get(ctx, unknownID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get(%d) err = %v, want ErrNotFound", unknownID, err)
		}
		if _, err := st.Update(ctx, unknownID, "Valid Name", "desc", ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("Update(%d) err = %v, want ErrNotFound", unknownID, err)
		}
		if err := st.Delete(ctx, unknownID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Delete(%d) err = %v, want ErrNotFound", unknownID, err)
		}
	}

	// Update empty / whitespace name -> ErrInvalidInput.
	for _, badName := range []string{"", "   "} {
		if _, err := st.Update(ctx, r1.ID, badName, "desc", ""); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Update(%d, %q) err = %v, want ErrInvalidInput", r1.ID, badName, err)
		}
	}

	// Update colliding name (exact and whitespace-padded) -> ErrConflict, and row stays unchanged.
	for _, dup := range []string{"Server A", "  Server A  "} {
		if _, err := st.Update(ctx, r2.ID, dup, "changed", ""); !errors.Is(err, ErrConflict) {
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
	r1, err := st1.Create(ctx, "Lab Router 1", "Cisco 2900", model.IconChip)
	if err != nil {
		t.Fatalf("Create(1) error: %v", err)
	}
	r2, err := st1.Create(ctx, "Lab Router 2", "Juniper SRX", "")
	if err != nil {
		t.Fatalf("Create(2) error: %v", err)
	}
	now = t1
	r1, err = st1.Update(ctx, r1.ID, "Lab Router 1A", "Cisco 2900 updated", model.IconLaptop)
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
	if got1.Name != "Lab Router 1A" || got1.Description != "Cisco 2900 updated" || got1.Icon != model.IconLaptop || got1.State != model.StateAvailable {
		t.Errorf("Get(1) after reopen = %+v, want %+v", got1, r1)
	}
	if !got1.CreatedAt.Equal(t0) || !got1.UpdatedAt.Equal(t1) {
		t.Errorf("Get(1) timestamps = (%v, %v), want (%v, %v)", got1.CreatedAt, got1.UpdatedAt, t0, t1)
	}

	got2, err := st2.Get(ctx, r2.ID)
	if err != nil {
		t.Fatalf("Get(2) after reopen error: %v", err)
	}
	if got2.Name != "Lab Router 2" || got2.Description != "Juniper SRX" || got2.Icon != model.IconGear || !got2.CreatedAt.Equal(t0) {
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
			res, err := st.Create(ctx, fmt.Sprintf("Worker-Resource-%02d", i), "concurrent test", model.IconChip)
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

func TestDeviceIconCRUDAndValidation(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "icons.db")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	now := t0

	st, err := Open(dbPath, WithClock(func() time.Time { return now }))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	ctx := context.Background()

	// 1. Explicit valid icons, empty/whitespace default, and mixed-case/padded normalization.
	createCases := []struct {
		name string
		in   model.DeviceIcon
		want model.DeviceIcon
	}{
		{name: "Explicit-Laptop", in: model.IconLaptop, want: model.IconLaptop},
		{name: "Explicit-Smartphone", in: model.IconSmartphone, want: model.IconSmartphone},
		{name: "Explicit-Chip", in: model.IconChip, want: model.IconChip},
		{name: "Explicit-Gear", in: model.IconGear, want: model.IconGear},
		{name: "Empty-Default", in: "", want: model.IconGear},
		{name: "Whitespace-Default", in: "  \t\n ", want: model.IconGear},
		{name: "Normalized-Laptop", in: "  LAPTOP  ", want: model.IconLaptop},
		{name: "Normalized-Smartphone", in: "\tSmartPhone\n", want: model.IconSmartphone},
		{name: "Normalized-Chip", in: "  ChIp ", want: model.IconChip},
		{name: "Normalized-Gear", in: " GEAR ", want: model.IconGear},
	}

	createdByName := make(map[string]model.Resource, len(createCases))
	for _, tc := range createCases {
		res, err := st.Create(ctx, tc.name, "desc-"+tc.name, tc.in)
		if err != nil {
			t.Fatalf("Create(%q, icon=%q) unexpected error: %v", tc.name, tc.in, err)
		}
		if res.Icon != tc.want {
			t.Errorf("Create(%q, icon=%q).Icon = %q, want %q", tc.name, tc.in, res.Icon, tc.want)
		}
		got, err := st.Get(ctx, res.ID)
		if err != nil {
			t.Fatalf("Get(%d) error: %v", res.ID, err)
		}
		if got.Icon != tc.want {
			t.Errorf("Get(%q).Icon = %q, want %q", tc.name, got.Icon, tc.want)
		}
		createdByName[tc.name] = res
	}

	// 2. Invalid icons on Create return ErrInvalidInput and do not insert a row.
	for _, badIcon := range []model.DeviceIcon{"server", "desktop", "../site.svg", "device-gear.svg", "gear; DROP TABLE resources"} {
		if _, err := st.Create(ctx, "Bad-"+string(badIcon), "bad", badIcon); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Create(icon=%q) err = %v, want ErrInvalidInput", badIcon, err)
		}
	}
	listBeforeUpdate, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List() error: %v", err)
	}
	if len(listBeforeUpdate) != len(createCases) {
		t.Fatalf("List() len = %d, want %d (invalid creates must not insert rows)", len(listBeforeUpdate), len(createCases))
	}

	// 3. Explicit Update changes icon (including mixed-case normalization).
	target := createdByName["Explicit-Laptop"]
	now = t0.Add(10 * time.Minute)
	updated, err := st.Update(ctx, target.ID, target.Name, "updated to smartphone", "  SmartPhone  ")
	if err != nil {
		t.Fatalf("Update(explicit icon) error: %v", err)
	}
	if updated.Icon != model.IconSmartphone {
		t.Errorf("Update(explicit icon).Icon = %q, want %q", updated.Icon, model.IconSmartphone)
	}

	// 4. Empty or whitespace icon on Update preserves existing icon.
	for _, emptyIcon := range []model.DeviceIcon{"", "   ", "\t\n"} {
		now = now.Add(5 * time.Minute)
		preserved, err := st.Update(ctx, target.ID, target.Name, "preserved-"+string(emptyIcon), emptyIcon)
		if err != nil {
			t.Fatalf("Update(empty icon=%q) error: %v", emptyIcon, err)
		}
		if preserved.Icon != model.IconSmartphone {
			t.Errorf("Update(empty icon=%q) reset Icon to %q, want preserved %q", emptyIcon, preserved.Icon, model.IconSmartphone)
		}
	}

	// 5. Invalid icon on Update returns ErrInvalidInput without mutating row or updated_at.
	beforeBadUpdate, err := st.Get(ctx, target.ID)
	if err != nil {
		t.Fatalf("Get(target) error: %v", err)
	}
	now = now.Add(10 * time.Minute)
	for _, badIcon := range []model.DeviceIcon{"invalid", "server", "device-chip.svg"} {
		if _, err := st.Update(ctx, target.ID, "Should-Not-Apply", "mutated", badIcon); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("Update(bad icon=%q) err = %v, want ErrInvalidInput", badIcon, err)
		}
	}
	afterBadUpdate, err := st.Get(ctx, target.ID)
	if err != nil {
		t.Fatalf("Get(target) after bad update error: %v", err)
	}
	if afterBadUpdate.Name != beforeBadUpdate.Name ||
		afterBadUpdate.Description != beforeBadUpdate.Description ||
		afterBadUpdate.Icon != beforeBadUpdate.Icon ||
		!afterBadUpdate.UpdatedAt.Equal(beforeBadUpdate.UpdatedAt) {
		t.Errorf("row mutated after invalid-icon Update: got %+v, want %+v", afterBadUpdate, beforeBadUpdate)
	}

	if err := st.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}

	// 6. Reopen and verify all icons persisted cleanly.
	stReopen, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(reopen) error: %v", err)
	}
	defer stReopen.Close()

	gotReopen, err := stReopen.Get(ctx, target.ID)
	if err != nil {
		t.Fatalf("Get(reopen) error: %v", err)
	}
	if gotReopen.Icon != model.IconSmartphone {
		t.Errorf("reopened target.Icon = %q, want %q", gotReopen.Icon, model.IconSmartphone)
	}

	reopenList, err := stReopen.List(ctx)
	if err != nil {
		t.Fatalf("List(reopen) error: %v", err)
	}
	if len(reopenList) != len(createCases) {
		t.Fatalf("List(reopen) len = %d, want %d", len(reopenList), len(createCases))
	}
}

func TestLegacyDBIconMigration(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	bookedAt := t0.Add(15 * time.Minute)
	bookedUntil := bookedAt.Add(2 * time.Hour)

	// 1. Seed a legacy SQLite database using the pre-icon schema (no `icon` column).
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open(legacy) error: %v", err)
	}
	const legacySchemaDDL = `
CREATE TABLE resources (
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
);`
	ctx := context.Background()
	if _, err := rawDB.ExecContext(ctx, legacySchemaDDL); err != nil {
		_ = rawDB.Close()
		t.Fatalf("create legacy table: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO resources (name, description, state, created_at, updated_at)
		 VALUES (?, ?, 'available', ?, ?)`,
		"Legacy Available Box", "Pre-icon available row", formatTime(t0), formatTime(t0),
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy available row: %v", err)
	}
	if _, err := rawDB.ExecContext(ctx,
		`INSERT INTO resources (name, description, state, booked_by, booking_duration, booked_at, booked_until, created_at, updated_at)
		 VALUES (?, ?, 'booked', 'user', '2h', ?, ?, ?, ?)`,
		"Legacy Booked Box", "Pre-icon booked row", formatTime(bookedAt), formatTime(bookedUntil), formatTime(t0), formatTime(bookedAt),
	); err != nil {
		_ = rawDB.Close()
		t.Fatalf("insert legacy booked row: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy rawDB: %v", err)
	}

	// 2. Open with SQLiteStore (clock before booking expiry) -> triggers automatic migration.
	clockAt := bookedAt.Add(30 * time.Minute)
	st1, err := Open(dbPath, WithClock(func() time.Time { return clockAt }))
	if err != nil {
		t.Fatalf("Open(legacy DB) error: %v", err)
	}

	// Verify `icon` column was added to resources table.
	rows, err := st1.db.QueryContext(ctx, `PRAGMA table_info(resources);`)
	if err != nil {
		_ = st1.Close()
		t.Fatalf("PRAGMA table_info error: %v", err)
	}
	foundIconCol := false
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
			_ = st1.Close()
			t.Fatalf("scan table_info: %v", err)
		}
		if name == "icon" {
			foundIconCol = true
			if notNull != 1 || !dfltVal.Valid || dfltVal.String != "'gear'" {
				t.Errorf("migrated icon column metadata: notNull=%d dflt=%+v, want notNull=1 dflt='gear'", notNull, dfltVal)
			}
		}
	}
	_ = rows.Close()
	if !foundIconCol {
		_ = st1.Close()
		t.Fatal("expected icon column to be added during legacy DB migration")
	}

	// Verify both existing rows were migrated with Icon == model.IconGear and booking state intact.
	list, err := st1.List(ctx)
	if err != nil {
		_ = st1.Close()
		t.Fatalf("List() after migration error: %v", err)
	}
	if len(list) != 2 {
		_ = st1.Close()
		t.Fatalf("List() len = %d, want 2", len(list))
	}
	if list[0].Name != "Legacy Available Box" || list[0].Icon != model.IconGear || list[0].State != model.StateAvailable || list[0].Booking != nil {
		t.Errorf("migrated row[0] = %+v, want Legacy Available Box with gear icon & available", list[0])
	}
	if list[1].Name != "Legacy Booked Box" || list[1].Icon != model.IconGear || list[1].State != model.StateBooked || list[1].Booking == nil || list[1].Booking.BookedBy != "user" {
		t.Errorf("migrated row[1] = %+v, want Legacy Booked Box with gear icon & active user booking", list[1])
	}

	// Verify direct SQL INSERT and UPDATE with invalid icon are rejected by migrated CHECK constraint.
	for _, badIcon := range []string{"invalid", "server", "", "LAPTOP"} {
		if _, err := st1.db.ExecContext(ctx,
			`INSERT INTO resources (name, icon, state, created_at, updated_at) VALUES (?, ?, 'available', ?, ?)`,
			"migrated-bad-"+badIcon, badIcon, formatTime(clockAt), formatTime(clockAt),
		); err == nil {
			t.Errorf("expected migrated CHECK constraint to reject INSERT with icon %q, got nil", badIcon)
		}
	}
	if _, err := st1.db.ExecContext(ctx,
		`UPDATE resources SET icon = 'invalid' WHERE id = ?`, list[0].ID,
	); err == nil {
		t.Error("expected migrated CHECK constraint to reject UPDATE with icon 'invalid', got nil")
	}

	// Update migrated row icon and create a new row with explicit icon.
	updatedLegacy, err := st1.Update(ctx, list[0].ID, list[0].Name, list[0].Description, model.IconChip)
	if err != nil {
		_ = st1.Close()
		t.Fatalf("Update(migrated row) error: %v", err)
	}
	if updatedLegacy.Icon != model.IconChip {
		t.Errorf("updatedLegacy.Icon = %q, want %q", updatedLegacy.Icon, model.IconChip)
	}
	newAfterMig, err := st1.Create(ctx, "Post-Migration Phone", "Pixel", model.IconSmartphone)
	if err != nil {
		_ = st1.Close()
		t.Fatalf("Create(post-migration) error: %v", err)
	}
	if newAfterMig.Icon != model.IconSmartphone {
		t.Errorf("newAfterMig.Icon = %q, want %q", newAfterMig.Icon, model.IconSmartphone)
	}

	if err := st1.Close(); err != nil {
		t.Fatalf("Close(1) error: %v", err)
	}

	// 3. Reopen a second time to verify ensureIconColumn is idempotent and data survives.
	st2, err := Open(dbPath, WithClock(func() time.Time { return clockAt }))
	if err != nil {
		t.Fatalf("Open(2nd time, idempotency check) error: %v", err)
	}
	defer st2.Close()

	list2, err := st2.List(ctx)
	if err != nil {
		t.Fatalf("List(2nd open) error: %v", err)
	}
	if len(list2) != 3 {
		t.Fatalf("List(2nd open) len = %d, want 3", len(list2))
	}
	if list2[0].Icon != model.IconChip || list2[1].Icon != model.IconGear || list2[2].Icon != model.IconSmartphone {
		t.Errorf("2nd open icons = [%q, %q, %q], want [chip, gear, smartphone]", list2[0].Icon, list2[1].Icon, list2[2].Icon)
	}
}
