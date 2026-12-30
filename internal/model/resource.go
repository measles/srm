package model

import "time"

// State represents the booking lifecycle state of a managed resource.
type State string

const (
	StateAvailable State = "available"
	StateBooked    State = "booked"
)

// Booking describes an active lease on a booked resource.
type Booking struct {
	BookedBy    string    `json:"booked_by"`
	Duration    string    `json:"duration"`
	BookedAt    time.Time `json:"booked_at"`
	BookedUntil time.Time `json:"booked_until"`
}

// Resource represents a managed object stored in SQLite and returned by the API.
type Resource struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	State       State     `json:"state"`
	Booking     *Booking  `json:"booking,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// CreateResourceRequest is the JSON payload for POST /api/v1/resources.
type CreateResourceRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

// UpdateResourceRequest is the JSON payload for PUT /api/v1/resources/:id.
type UpdateResourceRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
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
