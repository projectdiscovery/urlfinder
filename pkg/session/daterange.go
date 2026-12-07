package session

import (
	"errors"
	"fmt"
	"time"
)

// DateRange limits results to captures between From and To. Both are
// YYYY, YYYYMM or YYYYMMDD prefixes, the form the CDX APIs take for from
// and to, and To covers its whole year, month or day.
type DateRange struct {
	From string
	To   string
}

// IsSet reports whether either bound is set
func (d DateRange) IsSet() bool {
	return d.From != "" || d.To != ""
}

// Validate checks both bounds parse and From is not after To
func (d DateRange) Validate() error {
	start, end, err := d.bounds()
	if err != nil {
		return err
	}
	if !start.Before(end) {
		return errors.New("-from must not be after -to")
	}
	return nil
}

// Overlaps reports whether the period [start, end] overlaps the range
func (d DateRange) Overlaps(start, end time.Time) bool {
	rangeStart, rangeEnd, err := d.bounds()
	if err != nil {
		return false
	}
	return start.Before(rangeEnd) && !end.Before(rangeStart)
}

// bounds returns the range as [start, end), unbounded sides as the zero time
// and the far future
func (d DateRange) bounds() (start, end time.Time, err error) {
	end = time.Date(9999, 1, 1, 0, 0, 0, 0, time.UTC)
	if d.From != "" {
		if start, _, err = parseDatePrefix(d.From); err != nil {
			return start, end, fmt.Errorf("invalid -from: %w", err)
		}
	}
	if d.To != "" {
		var periodStart time.Time
		var period func(time.Time) time.Time
		if periodStart, period, err = parseDatePrefix(d.To); err != nil {
			return start, end, fmt.Errorf("invalid -to: %w", err)
		}
		end = period(periodStart)
	}
	return start, end, nil
}

// parseDatePrefix returns the start of the period the prefix names and a
// function that steps past its end
func parseDatePrefix(value string) (time.Time, func(time.Time) time.Time, error) {
	var layout string
	var next func(time.Time) time.Time
	switch len(value) {
	case 4:
		layout, next = "2006", func(t time.Time) time.Time { return t.AddDate(1, 0, 0) }
	case 6:
		layout, next = "200601", func(t time.Time) time.Time { return t.AddDate(0, 1, 0) }
	case 8:
		layout, next = "20060102", func(t time.Time) time.Time { return t.AddDate(0, 0, 1) }
	default:
		return time.Time{}, nil, fmt.Errorf("%q is not YYYY, YYYYMM or YYYYMMDD", value)
	}
	t, err := time.Parse(layout, value)
	if err != nil {
		return time.Time{}, nil, fmt.Errorf("%q is not YYYY, YYYYMM or YYYYMMDD", value)
	}
	return t, next, nil
}
