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

func TestDeviceIconConstantsAndOptions(t *testing.T) {
	if got, want := string(IconLaptop), "laptop"; got != want {
		t.Fatalf("IconLaptop = %q, want %q", got, want)
	}
	if got, want := string(IconSmartphone), "smartphone"; got != want {
		t.Fatalf("IconSmartphone = %q, want %q", got, want)
	}
	if got, want := string(IconChip), "chip"; got != want {
		t.Fatalf("IconChip = %q, want %q", got, want)
	}
	if got, want := string(IconGear), "gear"; got != want {
		t.Fatalf("IconGear = %q, want %q", got, want)
	}
	if DefaultDeviceIcon != IconGear {
		t.Fatalf("DefaultDeviceIcon = %q, want %q", DefaultDeviceIcon, IconGear)
	}

	wantOptions := []DeviceIconOption{
		{Value: IconLaptop, Label: "Laptop", File: "device-laptop.svg"},
		{Value: IconSmartphone, Label: "Smartphone", File: "device-smartphone.svg"},
		{Value: IconChip, Label: "Chip", File: "device-chip.svg"},
		{Value: IconGear, Label: "Gear", File: "device-gear.svg"},
	}

	gotOptions := DeviceIconOptions()
	if !reflect.DeepEqual(gotOptions, wantOptions) {
		t.Fatalf("DeviceIconOptions() = %+v, want %+v", gotOptions, wantOptions)
	}

	// Mutating the returned slice must not affect subsequent calls.
	gotOptions[0].Label = "Mutated"
	gotAgain := DeviceIconOptions()
	if !reflect.DeepEqual(gotAgain, wantOptions) {
		t.Fatalf("DeviceIconOptions() mutated across calls: got %+v, want %+v", gotAgain, wantOptions)
	}
}

func TestParseDeviceIcon(t *testing.T) {
	validCases := []struct {
		raw  string
		want DeviceIcon
	}{
		{raw: "laptop", want: IconLaptop},
		{raw: "smartphone", want: IconSmartphone},
		{raw: "chip", want: IconChip},
		{raw: "gear", want: IconGear},
		{raw: "  LAPTOP  ", want: IconLaptop},
		{raw: "\tSmartPhone\n", want: IconSmartphone},
		{raw: "  ChIp ", want: IconChip},
		{raw: "GEAR", want: IconGear},
	}
	for _, tc := range validCases {
		got, ok := ParseDeviceIcon(tc.raw)
		if !ok || got != tc.want {
			t.Errorf("ParseDeviceIcon(%q) = (%q, %v), want (%q, true)", tc.raw, got, ok, tc.want)
		}
	}

	invalidCases := []string{
		"",
		"   ",
		"\t\n",
		"server",
		"desktop",
		"laptops",
		"device-gear.svg",
		"../site.svg",
		"gear; DROP TABLE resources",
		"gear\x00",
	}
	for _, raw := range invalidCases {
		got, ok := ParseDeviceIcon(raw)
		if ok || got != "" {
			t.Errorf("ParseDeviceIcon(%q) = (%q, %v), want (\"\", false)", raw, got, ok)
		}
	}
}

func TestDeviceIconMeta(t *testing.T) {
	cases := []struct {
		in   DeviceIcon
		want DeviceIconOption
	}{
		{in: IconLaptop, want: DeviceIconOption{Value: IconLaptop, Label: "Laptop", File: "device-laptop.svg"}},
		{in: IconSmartphone, want: DeviceIconOption{Value: IconSmartphone, Label: "Smartphone", File: "device-smartphone.svg"}},
		{in: IconChip, want: DeviceIconOption{Value: IconChip, Label: "Chip", File: "device-chip.svg"}},
		{in: IconGear, want: DeviceIconOption{Value: IconGear, Label: "Gear", File: "device-gear.svg"}},
		// Unknown, empty, and non-canonical values fall back to DefaultDeviceIcon (gear).
		{in: "", want: DeviceIconOption{Value: IconGear, Label: "Gear", File: "device-gear.svg"}},
		{in: DeviceIcon("unknown"), want: DeviceIconOption{Value: IconGear, Label: "Gear", File: "device-gear.svg"}},
		{in: DeviceIcon("LAPTOP"), want: DeviceIconOption{Value: IconGear, Label: "Gear", File: "device-gear.svg"}},
	}
	for _, tc := range cases {
		got := DeviceIconMeta(tc.in)
		if got != tc.want {
			t.Errorf("DeviceIconMeta(%q) = %+v, want %+v", tc.in, got, tc.want)
		}
	}
}

func TestResourceJSONAvailableOmitsBooking(t *testing.T) {
	createdAt := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	updatedAt := time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)

	res := Resource{
		ID:          42,
		Name:        "Build Node 1",
		Description: "",
		Icon:        IconLaptop,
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

	wantKeys := []string{"id", "name", "description", "icon", "state", "created_at", "updated_at"}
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
	if raw["icon"] != "laptop" {
		t.Errorf("icon = %v, want %q", raw["icon"], "laptop")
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
	if decoded.ID != res.ID || decoded.Name != res.Name || decoded.Description != res.Description || decoded.Icon != res.Icon || decoded.State != res.State {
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
		Icon:        IconChip,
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

	if raw["icon"] != "chip" {
		t.Errorf("icon = %v, want %q", raw["icon"], "chip")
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
	if decoded.Icon != IconChip {
		t.Errorf("round-trip Icon = %q, want %q", decoded.Icon, IconChip)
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
	t.Run("CreateResourceRequest with optional description and icon omitempty", func(t *testing.T) {
		var req CreateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Lab GPU 1"}`), &req); err != nil {
			t.Fatalf("unmarshal error = %v", err)
		}
		if req.Name != "Lab GPU 1" || req.Description != "" || req.Icon != "" {
			t.Errorf("got %+v, want Name='Lab GPU 1' Description='' Icon=''", req)
		}

		var full CreateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Lab GPU 1","description":"A100 80GB"}`), &full); err != nil {
			t.Fatalf("unmarshal full error = %v", err)
		}
		if full.Name != "Lab GPU 1" || full.Description != "A100 80GB" || full.Icon != "" {
			t.Errorf("got %+v, want Name='Lab GPU 1' Description='A100 80GB' Icon=''", full)
		}

		encoded, err := json.Marshal(full)
		if err != nil {
			t.Fatalf("marshal error = %v", err)
		}
		if string(encoded) != `{"name":"Lab GPU 1","description":"A100 80GB"}` {
			t.Errorf("encoded (empty icon) = %s, want icon omitted", string(encoded))
		}

		var withIcon CreateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Lab GPU 1","description":"A100 80GB","icon":"chip"}`), &withIcon); err != nil {
			t.Fatalf("unmarshal with icon error = %v", err)
		}
		if withIcon.Icon != IconChip {
			t.Errorf("withIcon.Icon = %q, want %q", withIcon.Icon, IconChip)
		}
		encodedWithIcon, err := json.Marshal(withIcon)
		if err != nil {
			t.Fatalf("marshal with icon error = %v", err)
		}
		if string(encodedWithIcon) != `{"name":"Lab GPU 1","description":"A100 80GB","icon":"chip"}` {
			t.Errorf("encoded (with icon) = %s, want exact JSON keys", string(encodedWithIcon))
		}
	})

	t.Run("UpdateResourceRequest round-trip with and without icon", func(t *testing.T) {
		var req UpdateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Renamed","description":"Updated desc"}`), &req); err != nil {
			t.Fatalf("unmarshal error = %v", err)
		}
		if req.Name != "Renamed" || req.Description != "Updated desc" || req.Icon != "" {
			t.Errorf("got %+v, want Name='Renamed' Description='Updated desc' Icon=''", req)
		}

		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal error = %v", err)
		}
		if string(encoded) != `{"name":"Renamed","description":"Updated desc"}` {
			t.Errorf("encoded (empty icon) = %s, want icon omitted", string(encoded))
		}

		var withIcon UpdateResourceRequest
		if err := json.Unmarshal([]byte(`{"name":"Renamed","description":"Updated desc","icon":"smartphone"}`), &withIcon); err != nil {
			t.Fatalf("unmarshal with icon error = %v", err)
		}
		if withIcon.Icon != IconSmartphone {
			t.Errorf("withIcon.Icon = %q, want %q", withIcon.Icon, IconSmartphone)
		}
		encodedWithIcon, err := json.Marshal(withIcon)
		if err != nil {
			t.Fatalf("marshal with icon error = %v", err)
		}
		if string(encodedWithIcon) != `{"name":"Renamed","description":"Updated desc","icon":"smartphone"}` {
			t.Errorf("encoded (with icon) = %s, want exact JSON keys", string(encodedWithIcon))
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
