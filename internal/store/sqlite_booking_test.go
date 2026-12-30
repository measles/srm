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
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"resource-manager/internal/model"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t.UTC()
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func TestBookHappyPathAndValidation(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 500000000, time.UTC)
	clk := newFakeClock(t0)

	st, err := Open(filepath.Join(t.TempDir(), "book.db"), WithClock(clk.Now))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	created, err := st.Create(ctx, "Lab Box 1", "Test rig", model.IconLaptop)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}

	// Invalid inputs must return ErrInvalidInput.
	invalidCases := []struct {
		name     string
		bookedBy string
		rawDur   string
		dur      time.Duration
	}{
		{name: "empty bookedBy", bookedBy: "", rawDur: "1h", dur: time.Hour},
		{name: "whitespace bookedBy", bookedBy: "   ", rawDur: "1h", dur: time.Hour},
		{name: "empty rawDuration", bookedBy: "user", rawDur: "", dur: time.Hour},
		{name: "whitespace rawDuration", bookedBy: "user", rawDur: "  ", dur: time.Hour},
		{name: "zero duration", bookedBy: "user", rawDur: "0s", dur: 0},
		{name: "negative duration", bookedBy: "user", rawDur: "-1h", dur: -time.Hour},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := st.Book(ctx, created.ID, tc.bookedBy, tc.rawDur, tc.dur); !errors.Is(err, ErrInvalidInput) {
				t.Errorf("Book() err = %v, want ErrInvalidInput", err)
			}
		})
	}

	// Unknown ID returns ErrNotFound.
	if _, err := st.Book(ctx, 9999, "user", "2h", 2*time.Hour); !errors.Is(err, ErrNotFound) {
		t.Errorf("Book(unknown ID) err = %v, want ErrNotFound", err)
	}

	// Happy path booking at t1.
	clk.Advance(10 * time.Minute)
	t1 := clk.Now()
	booked, err := st.Book(ctx, created.ID, "  user  ", "  2h  ", 2*time.Hour)
	if err != nil {
		t.Fatalf("Book() unexpected error: %v", err)
	}

	wantUntil := t1.Add(2 * time.Hour)
	if booked.State != model.StateBooked {
		t.Errorf("State = %q, want %q", booked.State, model.StateBooked)
	}
	if booked.Icon != model.IconLaptop {
		t.Errorf("Icon = %q, want %q", booked.Icon, model.IconLaptop)
	}
	if booked.Booking == nil {
		t.Fatal("Booking is nil, want non-nil")
	}
	if booked.Booking.BookedBy != "user" {
		t.Errorf("BookedBy = %q, want %q", booked.Booking.BookedBy, "user")
	}
	if booked.Booking.Duration != "2h" {
		t.Errorf("Duration = %q, want %q", booked.Booking.Duration, "2h")
	}
	if !booked.Booking.BookedAt.Equal(t1) {
		t.Errorf("BookedAt = %v, want %v", booked.Booking.BookedAt, t1)
	}
	if !booked.Booking.BookedUntil.Equal(wantUntil) {
		t.Errorf("BookedUntil = %v, want %v", booked.Booking.BookedUntil, wantUntil)
	}
	if !booked.CreatedAt.Equal(t0) {
		t.Errorf("CreatedAt = %v, want %v", booked.CreatedAt, t0)
	}
	if !booked.UpdatedAt.Equal(t1) {
		t.Errorf("UpdatedAt = %v, want %v", booked.UpdatedAt, t1)
	}

	// Double-booking by same user or another user must return ErrResourceBooked.
	clk.Advance(5 * time.Minute)
	if _, err := st.Book(ctx, created.ID, "user", "1h", time.Hour); !errors.Is(err, ErrResourceBooked) {
		t.Errorf("double-book (same user) err = %v, want ErrResourceBooked", err)
	}
	if _, err := st.Book(ctx, created.ID, "admin", "1h", time.Hour); !errors.Is(err, ErrResourceBooked) {
		t.Errorf("double-book (other user) err = %v, want ErrResourceBooked", err)
	}

	// Original booking must remain untouched.
	got, err := st.Get(ctx, created.ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if got.Booking == nil || got.Booking.BookedBy != "user" || !got.Booking.BookedUntil.Equal(wantUntil) {
		t.Errorf("booking altered after failed double-book: %+v", got)
	}
}

func TestDeterministicAutoExpiry(t *testing.T) {
	setupBooked := func(t *testing.T) (*SQLiteStore, *fakeClock, model.Resource, time.Time) {
		t.Helper()
		t0 := time.Date(2026, 12, 30, 14, 0, 0, 123456789, time.UTC)
		clk := newFakeClock(t0)
		st, err := Open(filepath.Join(t.TempDir(), "expiry.db"), WithClock(clk.Now))
		if err != nil {
			t.Fatalf("Open() error: %v", err)
		}
		t.Cleanup(func() { _ = st.Close() })

		ctx := context.Background()
		res, err := st.Create(ctx, "Server X", "Auto-expiry test", model.IconChip)
		if err != nil {
			t.Fatalf("Create() error: %v", err)
		}
		booked, err := st.Book(ctx, res.ID, "user", "1h", time.Hour)
		if err != nil {
			t.Fatalf("Book() error: %v", err)
		}
		return st, clk, booked, t0.Add(time.Hour)
	}

	ctx := context.Background()

	t.Run("still booked 1ns before booked_until", func(t *testing.T) {
		st, clk, booked, until := setupBooked(t)
		clk.Set(until.Add(-1 * time.Nanosecond))

		got, err := st.Get(ctx, booked.ID)
		if err != nil {
			t.Fatalf("Get() error: %v", err)
		}
		if got.State != model.StateBooked || got.Booking == nil {
			t.Fatalf("1ns before expiry: got state=%q booking=%+v, want booked", got.State, got.Booking)
		}

		list, err := st.List(ctx)
		if err != nil {
			t.Fatalf("List() error: %v", err)
		}
		if len(list) != 1 || list[0].State != model.StateBooked {
			t.Fatalf("List() 1ns before expiry = %+v, want booked", list)
		}

		if _, err := st.Book(ctx, booked.ID, "admin", "30m", 30*time.Minute); !errors.Is(err, ErrResourceBooked) {
			t.Errorf("Book() 1ns before expiry err = %v, want ErrResourceBooked", err)
		}
		if err := st.Delete(ctx, booked.ID); !errors.Is(err, ErrResourceBooked) {
			t.Errorf("Delete() 1ns before expiry err = %v, want ErrResourceBooked", err)
		}
	})

	t.Run("Get expires at exact booked_until", func(t *testing.T) {
		st, clk, booked, until := setupBooked(t)
		clk.Set(until)

		got, err := st.Get(ctx, booked.ID)
		if err != nil {
			t.Fatalf("Get() error: %v", err)
		}
		if got.State != model.StateAvailable || got.Booking != nil {
			t.Fatalf("at exact booked_until: got state=%q booking=%+v, want available & nil", got.State, got.Booking)
		}
		if !got.UpdatedAt.Equal(until) {
			t.Errorf("UpdatedAt = %v, want %v", got.UpdatedAt, until)
		}
	})

	t.Run("List expires at exact booked_until", func(t *testing.T) {
		st, clk, _, until := setupBooked(t)
		clk.Set(until)

		list, err := st.List(ctx)
		if err != nil {
			t.Fatalf("List() error: %v", err)
		}
		if len(list) != 1 || list[0].State != model.StateAvailable || list[0].Booking != nil {
			t.Fatalf("List() at exact booked_until = %+v, want single available resource", list)
		}
	})

	t.Run("Book immediately re-books at exact booked_until", func(t *testing.T) {
		st, clk, booked, until := setupBooked(t)
		clk.Set(until)

		rebooked, err := st.Book(ctx, booked.ID, "admin", "30m", 30*time.Minute)
		if err != nil {
			t.Fatalf("Book() at exact booked_until error: %v", err)
		}
		if rebooked.State != model.StateBooked || rebooked.Booking == nil {
			t.Fatalf("rebooked = %+v, want booked", rebooked)
		}
		if rebooked.Booking.BookedBy != "admin" || rebooked.Booking.Duration != "30m" {
			t.Errorf("rebooked Booking = %+v, want admin / 30m", rebooked.Booking)
		}
		if !rebooked.Booking.BookedAt.Equal(until) || !rebooked.Booking.BookedUntil.Equal(until.Add(30*time.Minute)) {
			t.Errorf("rebooked bounds = (%v, %v), want (%v, %v)",
				rebooked.Booking.BookedAt, rebooked.Booking.BookedUntil, until, until.Add(30*time.Minute))
		}
	})

	t.Run("Release returns ErrNotBooked at exact booked_until", func(t *testing.T) {
		st, clk, booked, until := setupBooked(t)
		clk.Set(until)

		// Owner, non-owner, and admin all receive ErrNotBooked once expired.
		if _, err := st.Release(ctx, booked.ID, "user", false); !errors.Is(err, ErrNotBooked) {
			t.Errorf("Release(owner) after expiry err = %v, want ErrNotBooked", err)
		}
		if _, err := st.Release(ctx, booked.ID, "other", false); !errors.Is(err, ErrNotBooked) {
			t.Errorf("Release(other) after expiry err = %v, want ErrNotBooked", err)
		}
		if _, err := st.Release(ctx, booked.ID, "admin", true); !errors.Is(err, ErrNotBooked) {
			t.Errorf("Release(admin) after expiry err = %v, want ErrNotBooked", err)
		}
	})

	t.Run("Delete succeeds at exact booked_until", func(t *testing.T) {
		st, clk, booked, until := setupBooked(t)
		clk.Set(until)

		if err := st.Delete(ctx, booked.ID); err != nil {
			t.Fatalf("Delete() at exact booked_until unexpected error: %v", err)
		}
		if _, err := st.Get(ctx, booked.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("Get() after expired Delete err = %v, want ErrNotFound", err)
		}
	})
}

func TestManualAndForceRelease(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)

	st, err := Open(filepath.Join(t.TempDir(), "release.db"), WithClock(clk.Now))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	res, err := st.Create(ctx, "Build Runner 1", "Linux", model.IconGear)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}

	// Invalid actor username -> ErrInvalidInput.
	if _, err := st.Release(ctx, res.ID, "  ", true); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("Release(empty actor) err = %v, want ErrInvalidInput", err)
	}

	// Unknown resource ID -> ErrNotFound.
	if _, err := st.Release(ctx, 9999, "admin", true); !errors.Is(err, ErrNotFound) {
		t.Errorf("Release(unknown ID) err = %v, want ErrNotFound", err)
	}

	// Releasing already available resource -> ErrNotBooked.
	if _, err := st.Release(ctx, res.ID, "user", false); !errors.Is(err, ErrNotBooked) {
		t.Errorf("Release(available, user) err = %v, want ErrNotBooked", err)
	}
	if _, err := st.Release(ctx, res.ID, "admin", true); !errors.Is(err, ErrNotBooked) {
		t.Errorf("Release(available, admin) err = %v, want ErrNotBooked", err)
	}

	// Book as user, then non-owner non-admin cannot release -> ErrForbidden.
	if _, err := st.Book(ctx, res.ID, "user", "2h", 2*time.Hour); err != nil {
		t.Fatalf("Book(user) error: %v", err)
	}
	clk.Advance(15 * time.Minute)
	if _, err := st.Release(ctx, res.ID, "someone-else", false); !errors.Is(err, ErrForbidden) {
		t.Errorf("Release(non-owner non-admin) err = %v, want ErrForbidden", err)
	}

	// Owner can release own booking.
	releaseTime := clk.Now()
	released, err := st.Release(ctx, res.ID, "  user  ", false)
	if err != nil {
		t.Fatalf("Release(owner) unexpected error: %v", err)
	}
	if released.State != model.StateAvailable || released.Booking != nil {
		t.Errorf("released = %+v, want available & nil booking", released)
	}
	if !released.UpdatedAt.Equal(releaseTime) {
		t.Errorf("UpdatedAt = %v, want %v", released.UpdatedAt, releaseTime)
	}

	// Book as user again; admin can force-release user's booking.
	clk.Advance(5 * time.Minute)
	if _, err := st.Book(ctx, res.ID, "user", "4h", 4*time.Hour); err != nil {
		t.Fatalf("re-Book(user) error: %v", err)
	}
	clk.Advance(10 * time.Minute)
	forceTime := clk.Now()
	forceReleased, err := st.Release(ctx, res.ID, "admin", true)
	if err != nil {
		t.Fatalf("Release(admin force-release) unexpected error: %v", err)
	}
	if forceReleased.State != model.StateAvailable || forceReleased.Booking != nil {
		t.Errorf("forceReleased = %+v, want available & nil booking", forceReleased)
	}
	if !forceReleased.UpdatedAt.Equal(forceTime) {
		t.Errorf("forceReleased.UpdatedAt = %v, want %v", forceReleased.UpdatedAt, forceTime)
	}

	// Book as admin; non-admin user gets ErrForbidden.
	if _, err := st.Book(ctx, res.ID, "admin", "1h", time.Hour); err != nil {
		t.Fatalf("Book(admin) error: %v", err)
	}
	if _, err := st.Release(ctx, res.ID, "user", false); !errors.Is(err, ErrForbidden) {
		t.Errorf("Release(user on admin booking) err = %v, want ErrForbidden", err)
	}
	stillBooked, err := st.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() error: %v", err)
	}
	if stillBooked.State != model.StateBooked || stillBooked.Booking == nil || stillBooked.Booking.BookedBy != "admin" {
		t.Errorf("booking altered after forbidden release: %+v", stillBooked)
	}
}

func TestAdminOperationsWhileBooked(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 8, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)

	st, err := Open(filepath.Join(t.TempDir(), "admin_booked.db"), WithClock(clk.Now))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	res, err := st.Create(ctx, "Rack Server 1", "Initial desc", model.IconLaptop)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	booked, err := st.Book(ctx, res.ID, "user", "3h", 3*time.Hour)
	if err != nil {
		t.Fatalf("Book() error: %v", err)
	}

	// Update with empty icon succeeds while booked and preserves icon and active booking fields.
	clk.Advance(30 * time.Minute)
	updateTime := clk.Now()
	updated, err := st.Update(ctx, res.ID, "Rack Server 1 (Renamed)", "Updated while booked", "")
	if err != nil {
		t.Fatalf("Update(while booked) unexpected error: %v", err)
	}
	if updated.Name != "Rack Server 1 (Renamed)" || updated.Description != "Updated while booked" || updated.Icon != model.IconLaptop {
		t.Errorf("updated metadata = (%q, %q, %q), want renamed, updated desc & preserved laptop icon", updated.Name, updated.Description, updated.Icon)
	}
	if updated.State != model.StateBooked || updated.Booking == nil {
		t.Fatalf("Update(while booked) lost booking state: %+v", updated)
	}
	if updated.Booking.BookedBy != "user" || updated.Booking.Duration != "3h" ||
		!updated.Booking.BookedAt.Equal(booked.Booking.BookedAt) ||
		!updated.Booking.BookedUntil.Equal(booked.Booking.BookedUntil) {
		t.Errorf("Update(while booked) altered booking: got %+v, want %+v", updated.Booking, booked.Booking)
	}
	if !updated.UpdatedAt.Equal(updateTime) {
		t.Errorf("updated.UpdatedAt = %v, want %v", updated.UpdatedAt, updateTime)
	}

	// Delete while actively booked returns ErrResourceBooked and preserves the row.
	if err := st.Delete(ctx, res.ID); !errors.Is(err, ErrResourceBooked) {
		t.Errorf("Delete(while booked) err = %v, want ErrResourceBooked", err)
	}
	got, err := st.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() after blocked Delete error: %v", err)
	}
	if got.State != model.StateBooked || got.Name != "Rack Server 1 (Renamed)" {
		t.Errorf("row altered after blocked Delete: %+v", got)
	}

	// Once lease expires, Update also reflects the auto-expired available state and can change icon.
	clk.Set(booked.Booking.BookedUntil)
	afterExpiry, err := st.Update(ctx, res.ID, "Rack Server 1 Final", "Post-expiry desc", model.IconChip)
	if err != nil {
		t.Fatalf("Update(after expiry) error: %v", err)
	}
	if afterExpiry.State != model.StateAvailable || afterExpiry.Booking != nil || afterExpiry.Icon != model.IconChip {
		t.Errorf("Update(after expiry) state=%q icon=%q booking=%+v, want available, chip & nil", afterExpiry.State, afterExpiry.Icon, afterExpiry.Booking)
	}
}

func TestActiveBookingPersistsAcrossReopen(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "booking_persist.db")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 250000000, time.UTC)
	until := t0.Add(2 * time.Hour)

	ctx := context.Background()

	st1, err := Open(dbPath, WithClock(func() time.Time { return t0 }))
	if err != nil {
		t.Fatalf("Open(1) error: %v", err)
	}
	res, err := st1.Create(ctx, "Persistent GPU", "A100", model.IconSmartphone)
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}
	if _, err := st1.Book(ctx, res.ID, "user", "2h", 2*time.Hour); err != nil {
		t.Fatalf("Book() error: %v", err)
	}
	if err := st1.Close(); err != nil {
		t.Fatalf("Close(1) error: %v", err)
	}

	// Reopen before expiry -> booking is intact.
	st2, err := Open(dbPath, WithClock(func() time.Time { return t0.Add(time.Hour) }))
	if err != nil {
		t.Fatalf("Open(2) error: %v", err)
	}
	got, err := st2.Get(ctx, res.ID)
	if err != nil {
		_ = st2.Close()
		t.Fatalf("Get() after reopen error: %v", err)
	}
	if got.State != model.StateBooked || got.Booking == nil || got.Icon != model.IconSmartphone {
		_ = st2.Close()
		t.Fatalf("after reopen before expiry: got %+v, want booked with smartphone icon", got)
	}
	if got.Booking.BookedBy != "user" || got.Booking.Duration != "2h" ||
		!got.Booking.BookedAt.Equal(t0) || !got.Booking.BookedUntil.Equal(until) {
		_ = st2.Close()
		t.Fatalf("reopened booking mismatch: %+v", got.Booking)
	}
	if err := st2.Close(); err != nil {
		t.Fatalf("Close(2) error: %v", err)
	}

	// Reopen at exact expiry -> auto-expires on read.
	st3, err := Open(dbPath, WithClock(func() time.Time { return until }))
	if err != nil {
		t.Fatalf("Open(3) error: %v", err)
	}
	defer st3.Close()

	expired, err := st3.Get(ctx, res.ID)
	if err != nil {
		t.Fatalf("Get() after reopen at expiry error: %v", err)
	}
	if expired.State != model.StateAvailable || expired.Booking != nil {
		t.Errorf("after reopen at expiry: got state=%q booking=%+v, want available & nil", expired.State, expired.Booking)
	}
}

func TestConcurrentBookSingleWinner(t *testing.T) {
	t0 := time.Date(2026, 12, 30, 15, 0, 0, 0, time.UTC)
	clk := newFakeClock(t0)

	st, err := Open(filepath.Join(t.TempDir(), "race_book.db"), WithClock(clk.Now))
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer st.Close()

	ctx := context.Background()
	res, err := st.Create(ctx, "Contended Node", "Single winner test", "")
	if err != nil {
		t.Fatalf("Create() error: %v", err)
	}

	runContendedBook := func(t *testing.T, workers int, prefix string) string {
		t.Helper()
		start := make(chan struct{})
		type result struct {
			actor string
			err   error
		}
		results := make(chan result, workers)

		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			actor := fmt.Sprintf("%s-%02d", prefix, i)
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				_, err := st.Book(ctx, res.ID, actor, "1h", time.Hour)
				results <- result{actor: actor, err: err}
			}()
		}

		close(start)
		wg.Wait()
		close(results)

		var winners []string
		var conflicts int
		for r := range results {
			switch {
			case r.err == nil:
				winners = append(winners, r.actor)
			case errors.Is(r.err, ErrResourceBooked):
				conflicts++
			default:
				t.Errorf("unexpected error for %s: %v", r.actor, r.err)
			}
		}

		if len(winners) != 1 {
			t.Fatalf("got %d winners (%v), want exactly 1", len(winners), winners)
		}
		if conflicts != workers-1 {
			t.Fatalf("got %d ErrResourceBooked, want %d", conflicts, workers-1)
		}

		got, err := st.Get(ctx, res.ID)
		if err != nil {
			t.Fatalf("Get() after contended book error: %v", err)
		}
		if got.State != model.StateBooked || got.Booking == nil || got.Booking.BookedBy != winners[0] {
			t.Fatalf("persisted winner = %+v, want booked_by=%q", got, winners[0])
		}
		return winners[0]
	}

	// Round 1: 20 goroutines race to book an available resource.
	runContendedBook(t, 20, "round1-user")

	// Round 2: advance clock to exact expiry and race 20 goroutines to re-book simultaneously.
	clk.Advance(time.Hour)
	runContendedBook(t, 20, "round2-user")
}
