package session

import (
	"testing"
	"time"
)

func TestDateRangeValidate(t *testing.T) {
	tests := []struct {
		dateRange DateRange
		wantErr   bool
	}{
		{DateRange{}, false},
		{DateRange{From: "2024"}, false},
		{DateRange{To: "202402"}, false},
		{DateRange{From: "20240229", To: "20240229"}, false},
		{DateRange{From: "202405", To: "2024"}, false},
		{DateRange{From: "2025", To: "2024"}, true},
		{DateRange{From: "202413"}, true},
		{DateRange{From: "2024-01"}, true},
		{DateRange{To: "24"}, true},
		{DateRange{To: "20230229"}, true},
	}
	for _, tt := range tests {
		if err := tt.dateRange.Validate(); (err != nil) != tt.wantErr {
			t.Errorf("Validate(%+v) = %v, want error %v", tt.dateRange, err, tt.wantErr)
		}
	}
}

func TestDateRangeOverlaps(t *testing.T) {
	day := func(s string) time.Time {
		d, _ := time.Parse("20060102", s)
		return d
	}
	tests := []struct {
		dateRange  DateRange
		start, end string
		want       bool
	}{
		{DateRange{To: "202401"}, "20240131", "20240205", true},
		{DateRange{To: "202401"}, "20240201", "20240205", false},
		{DateRange{From: "202402"}, "20240125", "20240201", true},
		{DateRange{From: "202402"}, "20240125", "20240131", false},
		{DateRange{From: "2023", To: "2023"}, "20230601", "20230615", true},
	}
	for _, tt := range tests {
		if got := tt.dateRange.Overlaps(day(tt.start), day(tt.end)); got != tt.want {
			t.Errorf("%+v.Overlaps(%s, %s) = %v, want %v", tt.dateRange, tt.start, tt.end, got, tt.want)
		}
	}
}
