package session

import (
	"slices"
	"testing"
)

func TestStatusCodesValidate(t *testing.T) {
	tests := []struct {
		codes   StatusCodes
		wantErr bool
	}{
		{StatusCodes{}, false},
		{StatusCodes{Match: []string{"200", "301"}}, false},
		{StatusCodes{Filter: []string{"404"}}, false},
		{StatusCodes{Match: []string{"100"}, Filter: []string{"599"}}, false},
		{StatusCodes{Match: []string{"20"}}, true},
		{StatusCodes{Match: []string{"2xx"}}, true},
		{StatusCodes{Filter: []string{"099"}}, true},
		{StatusCodes{Filter: []string{"600"}}, true},
		{StatusCodes{Filter: []string{"40|"}}, true},
	}
	for _, tt := range tests {
		if err := tt.codes.Validate(); (err != nil) != tt.wantErr {
			t.Errorf("Validate(%+v) = %v, want error %v", tt.codes, err, tt.wantErr)
		}
	}
}

func TestStatusCodesCDXFilters(t *testing.T) {
	tests := []struct {
		codes    StatusCodes
		field    string
		modifier string
		want     []string
	}{
		{StatusCodes{}, "statuscode", "", nil},
		{StatusCodes{Match: []string{"200", "301"}}, "statuscode", "", []string{"statuscode:^(200|301)$"}},
		{StatusCodes{Filter: []string{"404"}}, "status", "~", []string{"!~status:^(404)$"}},
		{StatusCodes{Match: []string{"200"}, Filter: []string{"404", "500"}}, "status", "~", []string{"~status:^(200)$", "!~status:^(404|500)$"}},
	}
	for _, tt := range tests {
		if got := tt.codes.CDXFilters(tt.field, tt.modifier); !slices.Equal(got, tt.want) {
			t.Errorf("CDXFilters(%+v, %q, %q) = %q, want %q", tt.codes, tt.field, tt.modifier, got, tt.want)
		}
	}
}
