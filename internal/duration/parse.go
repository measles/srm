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
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
)

const day = 24 * time.Hour
const maxDays = int64(math.MaxInt64) / int64(day)

// Parse parses a strictly positive booking duration string.
// Supported inputs include standard Go duration expressions (e.g. "30s", "45m",
// "2h", "1h30m") and an optional leading integer day component "Nd" where 1d = 24h
// (e.g. "1d", "2d12h", "7d").
func Parse(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, errors.New("duration must not be empty")
	}
	if strings.ContainsAny(s, "+-") {
		return 0, fmt.Errorf("invalid duration %q: must be positive without sign", raw)
	}

	if idx := strings.IndexByte(s, 'd'); idx != -1 {
		if strings.IndexByte(s[idx+1:], 'd') != -1 {
			return 0, fmt.Errorf("invalid duration %q: duplicate day unit", raw)
		}
		dayPart := s[:idx]
		if dayPart == "" || !isASCIIUnsignedInt(dayPart) {
			return 0, fmt.Errorf("invalid duration %q: day count must be a non-negative integer", raw)
		}
		days, err := strconv.ParseInt(dayPart, 10, 64)
		if err != nil || days < 0 || days > maxDays {
			return 0, fmt.Errorf("invalid duration %q: day count overflows duration", raw)
		}
		dayDur := time.Duration(days) * day

		rest := s[idx+1:]
		if rest == "" {
			if dayDur <= 0 {
				return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
			}
			return dayDur, nil
		}

		if rest == "0" {
			return 0, fmt.Errorf("invalid duration %q: missing unit", raw)
		}
		remDur, err := time.ParseDuration(rest)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
		}
		if remDur < 0 {
			return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
		}
		if int64(dayDur) > math.MaxInt64-int64(remDur) {
			return 0, fmt.Errorf("invalid duration %q: duration overflow", raw)
		}
		total := dayDur + remDur
		if total <= 0 {
			return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
		}
		return total, nil
	}

	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q: %w", raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("invalid duration %q: must be positive", raw)
	}
	return d, nil
}

func isASCIIUnsignedInt(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return len(s) > 0
}
