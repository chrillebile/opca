package ca

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	day  = 24 * time.Hour
	week = 7 * day
	year = 365 * day
)

// ParseTTL parses duration strings supporting years (y), weeks (w), days (d),
// and standard Go duration units (h, m, s). Example: "10y", "90d", "1y6w", "8h".
func ParseTTL(raw string) (time.Duration, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" {
		return 0, fmt.Errorf("ttl cannot be empty")
	}
	if strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		if strings.HasPrefix(s, "-") {
			return 0, fmt.Errorf("ttl must be positive: %q", raw)
		}
		s = strings.TrimPrefix(s, "+")
	}

	var total time.Duration
	i := 0
	for i < len(s) {
		numStart := i
		hasDot := false
		for i < len(s) && (unicode.IsDigit(rune(s[i])) || (s[i] == '.' && !hasDot)) {
			if s[i] == '.' {
				hasDot = true
			}
			i++
		}
		if i == numStart {
			return 0, fmt.Errorf("invalid ttl %q: expected number at position %d", raw, i)
		}
		numStr := s[numStart:i]
		val, err := strconv.ParseFloat(numStr, 64)
		if err != nil {
			return 0, fmt.Errorf("invalid ttl number %q: %w", numStr, err)
		}

		unitStart := i
		for i < len(s) && !unicode.IsDigit(rune(s[i])) && s[i] != '.' {
			i++
		}
		if i == unitStart {
			return 0, fmt.Errorf("invalid ttl %q: missing unit after %s", raw, numStr)
		}
		unit := s[unitStart:i]

		var mult time.Duration
		switch unit {
		case "y", "yr", "yrs", "year", "years":
			mult = year
		case "w", "wk", "wks", "week", "weeks":
			mult = week
		case "d", "day", "days":
			mult = day
		case "h", "hr", "hrs", "hour", "hours":
			mult = time.Hour
		case "m", "min", "mins", "minute", "minutes":
			mult = time.Minute
		case "s", "sec", "secs", "second", "seconds":
			mult = time.Second
		default:
			return 0, fmt.Errorf("invalid ttl unit %q in %q (supported: y, w, d, h, m, s)", unit, raw)
		}

		total += time.Duration(val * float64(mult))
	}

	if total <= 0 {
		return 0, fmt.Errorf("ttl must be positive: %q", raw)
	}
	return total, nil
}
