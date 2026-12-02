package extractor

import (
	"reflect"
	"testing"
)

func TestRegexUrlExtractorExtract(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
	}{
		// kept before the fix
		{"https with path", "https://example.com/a", []string{"https://example.com/a"}},
		{"bare host", "example.com", []string{"example.com"}},
		{"scheme only host", "https://example.com", []string{"https://example.com"}},
		{"www", "https://www.example.com/a", []string{"https://www.example.com/a"}},
		{"deep subdomain", "https://a.b.example.com/x", []string{"https://a.b.example.com/x"}},
		// dropped before the fix
		{"port with path", "https://example.com:8443/admin", []string{"https://example.com:8443/admin"}},
		{"subdomain port", "http://app.example.com:8080/", []string{"http://app.example.com:8080/"}},
		{"bare host and port", "example.com:443", []string{"example.com:443"}},
		{"query without path", "https://example.com?x=1", []string{"https://example.com?x=1"}},
		{"fragment without path", "https://example.com#top", []string{"https://example.com#top"}},
		{"underscore label", "https://api_v2.example.com/x", []string{"https://api_v2.example.com/x"}},
		{"upper case", "HTTPS://EXAMPLE.COM/x", []string{"HTTPS://EXAMPLE.COM/x"}},
		{"trailing dot", "https://example.com./x", []string{"https://example.com./x"}},
		{"userinfo", "https://user:pw@example.com/x", []string{"https://user:pw@example.com/x"}},
		{"userinfo with empty username", "https://:pw@example.com/x", []string{"https://:pw@example.com/x"}},
		{"bare at sign is not userinfo", "@example.com", nil},
		// must stay dropped
		{"suffix of another label", "https://evilexample.com/x", nil},
		{"query as a prefix of another domain", "https://example.com.evil.com/x", nil},
		{"other domain with query in path", "https://evil.com/example.com", nil},
		{"other domain with query in query string", "https://evil.com/?u=example.com", nil},
		{"userinfo hides another host", "https://example.com@evil.com/x", nil},
		{"backslash hides another host", `https://evil.com\@example.com/x`, nil},
		{"backslash in password hides another host", `https://user:pw\@example.com/x`, nil},
		{"port is not a number", "https://example.com:abc/x", nil},
		{"other tld", "https://example.com.au/x", nil},
		{"other scheme", "ftp://example.com/x", nil},
		{"empty", "", nil},
	}
	extractor, err := NewRegexUrlExtractor("example.com")
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractor.Extract(tt.in); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Extract(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}
