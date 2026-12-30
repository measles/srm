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
	"strings"
	"time"
)

// State represents the booking lifecycle state of a managed resource.
type State string

const (
	StateAvailable State = "available"
	StateBooked    State = "booked"
)

// DeviceIcon identifies the schematic icon assigned to a managed resource/device.
type DeviceIcon string

const (
	IconLaptop     DeviceIcon = "laptop"
	IconSmartphone DeviceIcon = "smartphone"
	IconChip       DeviceIcon = "chip"
	IconGear       DeviceIcon = "gear"

	DefaultDeviceIcon DeviceIcon = IconGear
)

// DeviceIconOption describes a selectable device icon for UI forms and rendering.
type DeviceIconOption struct {
	Value DeviceIcon
	Label string
	File  string
}

// DeviceIconOptions returns the ordered list of supported device icons.
func DeviceIconOptions() []DeviceIconOption {
	return []DeviceIconOption{
		{Value: IconLaptop, Label: "Laptop", File: "device-laptop.svg"},
		{Value: IconSmartphone, Label: "Smartphone", File: "device-smartphone.svg"},
		{Value: IconChip, Label: "Chip", File: "device-chip.svg"},
		{Value: IconGear, Label: "Gear", File: "device-gear.svg"},
	}
}

// ParseDeviceIcon trims and lowercases raw and validates it against the supported device icons.
func ParseDeviceIcon(raw string) (DeviceIcon, bool) {
	icon := DeviceIcon(strings.ToLower(strings.TrimSpace(raw)))
	switch icon {
	case IconLaptop, IconSmartphone, IconChip, IconGear:
		return icon, true
	default:
		return "", false
	}
}

// DeviceIconMeta returns the display label and static SVG filename for icon,
// falling back to DefaultDeviceIcon if icon is unknown.
func DeviceIconMeta(icon DeviceIcon) DeviceIconOption {
	switch icon {
	case IconLaptop:
		return DeviceIconOption{Value: IconLaptop, Label: "Laptop", File: "device-laptop.svg"}
	case IconSmartphone:
		return DeviceIconOption{Value: IconSmartphone, Label: "Smartphone", File: "device-smartphone.svg"}
	case IconChip:
		return DeviceIconOption{Value: IconChip, Label: "Chip", File: "device-chip.svg"}
	default:
		return DeviceIconOption{Value: IconGear, Label: "Gear", File: "device-gear.svg"}
	}
}

// Booking describes an active lease on a booked resource.
type Booking struct {
	BookedBy    string    `json:"booked_by"`
	Duration    string    `json:"duration"`
	BookedAt    time.Time `json:"booked_at"`
	BookedUntil time.Time `json:"booked_until"`
}

// Resource represents a managed object stored in SQLite and returned by the API.
type Resource struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Icon        DeviceIcon `json:"icon"`
	State       State      `json:"state"`
	Booking     *Booking   `json:"booking,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

// CreateResourceRequest is the JSON payload for POST /api/v1/resources.
type CreateResourceRequest struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Icon        DeviceIcon `json:"icon,omitempty"`
}

// UpdateResourceRequest is the JSON payload for PUT /api/v1/resources/:id.
type UpdateResourceRequest struct {
	Name        string     `json:"name"`
	Description string     `json:"description"`
	Icon        DeviceIcon `json:"icon,omitempty"`
}

// BookResourceRequest is the JSON payload for POST /api/v1/resources/:id/book.
// BookedBy is intentionally excluded; it is always derived from HTTP Basic Auth.
type BookResourceRequest struct {
	Duration string `json:"duration"`
}

// ErrorResponse is the consistent JSON error envelope.
type ErrorResponse struct {
	Error string `json:"error"`
}
