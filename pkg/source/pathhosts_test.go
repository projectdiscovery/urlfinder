package source

import (
	"slices"
	"testing"
)

func TestPathPrefixHosts(t *testing.T) {
	for _, tt := range []struct {
		host string
		want []string
	}{
		{"example.com", []string{"example.com", "www.example.com"}},
		{"www.example.com", []string{"www.example.com", "example.com"}},
		{"WWW.Example.com", []string{"WWW.Example.com", "Example.com"}},
		{"192.0.2.1", []string{"192.0.2.1"}},
		{"2001:db8::1", []string{"2001:db8::1"}},
	} {
		if got := PathPrefixHosts(tt.host); !slices.Equal(got, tt.want) {
			t.Errorf("PathPrefixHosts(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}
