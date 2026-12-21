package source

import (
	"slices"
	"testing"
)

func TestPathPrefixHosts(t *testing.T) {
	tests := []struct {
		host string
		want []string
	}{
		{"example.com", []string{"example.com", "www.example.com"}},
		{"www.example.com", []string{"example.com", "www.example.com"}},
		{"WWW.Example.com", []string{"example.com", "www.example.com"}},
	}
	for _, tt := range tests {
		if got := PathPrefixHosts(tt.host); !slices.Equal(got, tt.want) {
			t.Errorf("PathPrefixHosts(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
}
