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

package duration

import (
	"testing"
	"time"
)

func TestParseValid(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  time.Duration
	}{
		{name: "seconds", input: "30s", want: 30 * time.Second},
		{name: "minutes", input: "45m", want: 45 * time.Minute},
		{name: "hours", input: "2h", want: 2 * time.Hour},
		{name: "hours and minutes", input: "1h30m", want: 90 * time.Minute},
		{name: "hours minutes seconds", input: "1h30m15s", want: time.Hour + 30*time.Minute + 15*time.Second},
		{name: "fractional hours", input: "1.5h", want: 90 * time.Minute},
		{name: "whitespace trimmed", input: " 2h ", want: 2 * time.Hour},
		{name: "tabs and newline trimmed", input: "\t45m\n", want: 45 * time.Minute},
		{name: "single day", input: "1d", want: 24 * time.Hour},
		{name: "days and hours", input: "2d12h", want: 60 * time.Hour},
		{name: "seven days", input: "7d", want: 7 * 24 * time.Hour},
		{name: "zero days with minutes", input: "0d30m", want: 30 * time.Minute},
		{name: "day minutes seconds", input: "1d30m15s", want: 24*time.Hour + 30*time.Minute + 15*time.Second},
		{name: "day with explicit zero seconds", input: "1d0s", want: 24 * time.Hour},
		{name: "day combo trimmed", input: "  2d6h  ", want: 54 * time.Hour},
		{name: "max whole days boundary", input: "106751d", want: 106751 * 24 * time.Hour},
		{name: "max days plus valid remainder", input: "106751d23h47m16s", want: 106751*24*time.Hour + 23*time.Hour + 47*time.Minute + 16*time.Second},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.input)
			if err != nil {
				t.Fatalf("Parse(%q) unexpected error: %v", tc.input, err)
			}
			if got != tc.want {
				t.Errorf("Parse(%q) = %v, want %v", tc.input, got, tc.want)
			}
		})
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct {
		name  string
		input string
	}{
		// Empty and whitespace
		{name: "empty string", input: ""},
		{name: "spaces only", input: "   "},
		{name: "tabs and newlines only", input: "\t\n"},

		// Zero durations
		{name: "bare zero", input: "0"},
		{name: "zero seconds", input: "0s"},
		{name: "zero minutes", input: "0m"},
		{name: "zero hours", input: "0h"},
		{name: "zero days", input: "0d"},
		{name: "zero days zero seconds", input: "0d0s"},
		{name: "zero days zero hms", input: "0d0h0m0s"},

		// Negative durations
		{name: "negative seconds", input: "-1s"},
		{name: "negative hours", input: "-1h"},
		{name: "negative days", input: "-1d"},
		{name: "negative days with hours", input: "-1d2h"},
		{name: "day with negative remainder", input: "1d-2h"},
		{name: "embedded minus sign", input: "1h-30m"},

		// Explicitly signed positive durations
		{name: "plus hours", input: "+1h"},
		{name: "plus days", input: "+1d"},
		{name: "day with plus remainder", input: "1d+2h"},

		// Duplicate / misplaced / malformed day unit
		{name: "duplicate day unit", input: "1d2d"},
		{name: "non-leading day unit", input: "2h1d"},
		{name: "day unit twice with middle unit", input: "1d2h3d"},
		{name: "non-integer day", input: "1.5d"},
		{name: "bare day unit", input: "d"},
		{name: "day unit without number before hours", input: "d2h"},
		{name: "space between day and hours", input: "1d 2h"},
		{name: "uppercase day unit", input: "1D"},

		// Missing unit after day
		{name: "day with unitless zero suffix", input: "1d0"},
		{name: "day with unitless nonzero suffix", input: "1d5"},
		{name: "day with unitless double-zero suffix", input: "1d00"},

		// Overflow boundaries
		{name: "maxDays plus one", input: "106752d"},
		{name: "huge day count", input: "999999999999d"},
		{name: "int64 overflow day count", input: "99999999999999999999999999999d"},
		{name: "maxDays plus overflowing seconds", input: "106751d23h47m17s"},
		{name: "maxDays plus 23h59m59s overflow", input: "106751d23h59m59s"},
		{name: "day plus near-max hours overflow", input: "1d2562047h"},

		// Unknown units and garbage
		{name: "unknown unit weeks", input: "1w"},
		{name: "unknown unit years", input: "2y"},
		{name: "unknown unit months", input: "3mo"},
		{name: "unitless number", input: "10"},
		{name: "garbage text", input: "abc"},
		{name: "partial garbage unit", input: "1h2x"},
		{name: "natural language", input: "one hour"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Parse(tc.input)
			if err == nil {
				t.Fatalf("Parse(%q) = %v, want error", tc.input, got)
			}
		})
	}
}
