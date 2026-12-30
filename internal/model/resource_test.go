package model

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

func TestStateConstants(t *testing.T) {
	if got, want := string(StateAvailable), "available"; got != want {
		t.Fatalf("StateAvailable = %q, want %q", got, want)
	}
	if got, want := string(StateBooked), "booked"; got != want {
		t.Fatalf("StateBooked = %q, want %q", got, want)
	}
	if StateAvailable == StateBooked {
		t.Fatal("StateAvailable and StateBooked must be distinct")
	}
}

func TestResourceJSONAvailableOmitsBooking(t *testing.T) {
	createdAt := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)

	res := Resource{
		ID:          42,
		Name:        "Build Node 1",
		Description: "",
		State:       StateAvailable,
		Booking:     nil,
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
	}

	data, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(available resource) error = %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("json.Unmarshal into map error = %v", err)
	}

	if _, exists := raw["booking"]; exists {
		t.Fatalf("expected 'booking' field to be omitted for available resource, got %s", string(data))
	}

	wantKeys := []string{"id", "name", "description", "state", "created_at", "updated_at"}
	if len(raw) != len(wantKeys) {
		t.Fatalf("got %d JSON keys (%v), want %d (%v)", len(raw), raw, len(wantKeys), wantKeys)
	}
	for _, k := range wantKeys {
		if _, ok := raw[k]; !ok {
			t.Errorf("missing expected JSON key %q in %s", k, string(data))
		}
	}

	if raw["id"] != float64(42) {
		t.Errorf("id = %v, want 42", raw["id"])
	}
	if raw["name"] != "Build Node 1" {
		t.Errorf("name = %v, want %q", raw["name"], "Build Node 1")
	}
	if raw["description"] != "" {
		t.Errorf("description = %v, want empty string", raw["description"])
	}
	if raw["state"] != "available" {
		t.Errorf("state = %v, want %q", raw["state"], "available")
	}
	if raw["created_at"] != "2026-12-30T10:00:00Z" {
		t.Errorf("created_at = %v, want %q", raw["created_at"], "2026-12-30T10:00:00Z")
	}
	if raw["updated_at"] != "2026-12-30T11:30:00Z" {
		t.Errorf("updated_at = %v, want %q", raw["updated_at"], "2026-12-30T11:30:00Z")
	}

	var decoded Resource
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("round-trip json.Unmarshal error = %v", err)
	}
	if decoded.Booking != nil {
		t.Errorf("round-trip Booking = %+v, want nil", decoded.Booking)
	}
	if decoded.ID != res.ID || decoded.Name != res.Name || decoded.Description != res.Description || decoded.State != res.State {
		t.Errorf("round-trip mismatch: got %+v, want %+v", decoded, res)
	}
	if !decoded.CreatedAt.Equal(res.CreatedAt) || !decoded.UpdatedAt.Equal(res.UpdatedAt) {
		t.Errorf("round-trip timestamps mismatch: got (%v, %v), want (%v, %v)", decoded.CreatedAt, decoded.UpdatedAt, res.CreatedAt, res.UpdatedAt)
	}
}

func TestResourceJSONBookedIncludesBooking(t *testing.T) {
	createdAt := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	bookedAt := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	bookedUntil := time.Date(2026, 12, 30, 14, 0, 0, 0, time.UTC)

	res := Resource{
		ID:          1,
		Name:        "Staging Server A",
		Description: "Linux build runner in lab rack 2",
		State:       StateBooked,
		Booking: &Booking{
			BookedBy:    "user",
			Duration:    "2h",
			BookedAt:    bookedAt,
			BookedUntil: bookedUntil,
		},
		CreatedAt: createdAt,
		UpdatedAt: bookedAt,
	}

	data, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("json.Marshal(booked resource) error = %v", err)
	}

	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("json.Unmarshal into map error = %v", err)
	}

	if raw["state"] != "booked" {
		t.Errorf("state = %v, want %q", raw["state"], "booked")
	}
	if raw["created_at"] != "2026-12-30T10:00:00Z" {
		t.Errorf("created_at = %v, want %q", raw["created_at"], "2026-12-30T10:00:00Z")
	}
	if raw["updated_at"] != "2026-12-30T12:00:00Z" {
		t.Errorf("updated_at = %v, want %q", raw["updated_at"], "2026-12-30T12:00:00Z")
	}

	bookingVal, exists := raw["booking"]
	if !exists {
		t.Fatalf("expected 'booking' field in booked resource JSON: %s", string(data))
	}
	bookingMap, ok := bookingVal.(map[string]any)
	if !ok {
		t.Fatalf("booking field is %T, want object", bookingVal)
	}

	wantBooking := map[string]string{
		"booked_by":    "user",
		"duration":     "2h",
		"booked_at":    "2026-12-30T12:00:00Z",
		"booked_until": "2026-12-30T14:00:00Z",
	}
	if len(bookingMap) != len(wantBooking) {
		t.Fatalf("booking object has %d keys (%v), want %d", len(bookingMap), bookingMap, len(wantBooking))
	}
	for k, want := range wantBooking {
		got, ok := bookingMap[k]
		if !ok {
			t.Errorf("booking missing key %q", k)
			continue
		}
		if got != want {
			t.Errorf("booking[%q] = %v, want %q", k, got, want)
		}
		if k == "booked_at" || k == "booked_until" {
			if _, err := time.Parse(time.RFC3339, got.(string)); err != nil {
				t.Errorf("booking[%q] = %q is not valid RFC3339: %v", k, got, err)
			}
		}
	}

	var decoded Resource
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatalf("round-trip json.Unmarshal error = %v", err)
	}
	if decoded.Booking == nil {
		t.Fatal("round-trip Booking is nil, want non-nil")
	}
	if decoded.Booking.BookedBy != "user" || decoded.Booking.Duration != "2h" {
		t.Errorf("round-trip Booking = %+v, want booked_by=user duration=2h", decoded.Booking)
	}
	if !decoded.Booking.BookedAt.Equal(bookedAt) || !decoded.Booking.BookedUntil.Equal(bookedUntil) {
		t.Errorf("round-trip Booking timestamps mismatch: got (%v, %v), want (%v, %v)",
			decoded.Booking.BookedAt, decoded.Booking.BookedUntil, bookedAt, bookedUntil)
	}
}

func TestRequestDTOsJSON(t *testing.T) {
	t.Run("CreateResourceRequest with optional description", func(t *testing.T) {
		var req CreateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Lab GPU 1"}`), &req); err != nil {
			t.Fatalf("unmarshal error = %v", err)
		}
		if req.Name != "Lab GPU 1" || req.Description != "" {
			t.Errorf("got %+v, want Name='Lab GPU 1' Description=''", req)
		}

		var full CreateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Lab GPU 1","description":"A100 80GB"}`), &full); err != nil {
			t.Fatalf("unmarshal full error = %v", err)
		}
		if full.Name != "Lab GPU 1" || full.Description != "A100 80GB" {
			t.Errorf("got %+v, want Name='Lab GPU 1' Description='A100 80GB'", full)
		}

		encoded, err := json.Marshal(full)
		if err != nil {
			t.Fatalf("marshal error = %v", err)
		}
		if string(encoded) != `{"name":"Lab GPU 1","description":"A100 80GB"}` {
			t.Errorf("encoded = %s, want exact JSON keys", string(encoded))
		}
	})

	t.Run("UpdateResourceRequest round-trip", func(t *testing.T) {
		var req UpdateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Renamed","description":"Updated desc"}`), &req); err != nil {
			t.Fatalf("unmarshal error = %v", err)
		}
		if req.Name != "Renamed" || req.Description != "Updated desc" {
			t.Errorf("got %+v, want Name='Renamed' Description='Updated desc'", req)
		}

		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal error = %v", err)
		}
		if string(encoded) != `{"name":"Renamed","description":"Updated desc"}` {
			t.Errorf("encoded = %s, want exact JSON keys", string(encoded))
		}
	})

	t.Run("BookResourceRequest only accepts duration and excludes booked_by", func(t *testing.T) {
		rt := reflect.TypeOf(BookResourceRequest{})
		if rt.NumField() != 1 {
			t.Fatalf("BookResourceRequest has %d fields, want exactly 1 (Duration)", rt.NumField())
		}
		field := rt.Field(0)
		if field.Name != "Duration" || field.Tag.Get("json") != "duration" {
			t.Fatalf("BookResourceRequest field = %s (`json:%q`), want Duration (`json:\"duration\"`)",
				field.Name, field.Tag.Get("json"))
		}

		// Standard unmarshal ignores spoofed booked_by and decodes duration.
		payload := []byte(`{"duration":"1h30m","booked_by":"admin"}`)
		var req BookResourceRequest
		if err := json.Unmarshal(payload, &req); err != nil {
			t.Fatalf("unmarshal error = %v", err)
		}
		if req.Duration != "1h30m" {
			t.Errorf("Duration = %q, want %q", req.Duration, "1h30m")
		}

		// Strict decoder confirms booked_by is not a known field on BookResourceRequest.
		dec := json.NewDecoder(bytes.NewReader(payload))
		dec.DisallowUnknownFields()
		var strictReq BookResourceRequest
		if err := dec.Decode(&strictReq); err == nil {
			t.Fatal("expected DisallowUnknownFields decode to reject spoofed booked_by field, got nil error")
		}
	})
}

func TestErrorResponseJSON(t *testing.T) {
	in := ErrorResponse{Error: "resource is currently booked"}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatalf("json.Marshal(ErrorResponse) error = %v", err)
	}
	if string(data) != `{"error":"resource is currently booked"}` {
		t.Fatalf("marshaled ErrorResponse = %s, want %s", string(data), `{"error":"resource is currently booked"}`)
	}

	var out ErrorResponse
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatalf("json.Unmarshal(ErrorResponse) error = %v", err)
	}
	if out != in {
		t.Errorf("round-trip ErrorResponse = %+v, want %+v", out, in)
	}
}
