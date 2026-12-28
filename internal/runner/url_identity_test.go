package runner

import "testing"

// The queue merges what a server cannot tell apart, and keeps everything else
// apart: a wrong merge loses a finding, a missed merge prints a duplicate.
func TestDedupeKeyMergesSpellingsOfOneResource(t *testing.T) {
	merged := [][2]string{
		{"HTTP://Example.COM/a", "http://example.com/a"},
		{"https://example.com:443/a", "https://example.com/a"},
		{"http://example.com:80/a", "http://example.com/a"},
		{"https://example.com/a#top", "https://example.com/a"},
		{"https://example.com/a?x=1#frag", "https://example.com/a?x=1"},
		{"https://EXAMPLE.com/a", "https://example.com/a"},
	}
	for _, pair := range merged {
		if got, want := dedupeKey(pair[0]), dedupeKey(pair[1]); got != want {
			t.Errorf("dedupeKey(%q) = %q, want the same key as %q (%q)", pair[0], got, pair[1], want)
		}
	}
}

func TestDedupeKeyKeepsDifferentResourcesApart(t *testing.T) {
	distinct := [][2]string{
		{"https://example.com/A", "https://example.com/a"},
		{"https://example.com/a/", "https://example.com/a"},
		{"https://example.com/a?x=1&y=2", "https://example.com/a?y=2&x=1"},
		{"https://example.com:8443/a", "https://example.com/a"},
		{"http://example.com/a", "https://example.com/a"},
	}
	for _, pair := range distinct {
		if dedupeKey(pair[0]) == dedupeKey(pair[1]) {
			t.Errorf("dedupeKey merged %q and %q, which can name different resources", pair[0], pair[1])
		}
	}
}

func TestDedupeKeyKeepsUnparseableURLsAndIPv6(t *testing.T) {
	if got := dedupeKey("://not a url"); got != "://not a url" {
		t.Errorf("unparseable url key = %q, want the raw form", got)
	}
	if got, want := dedupeKey("HTTPS://[2001:DB8::1]:443/a"), dedupeKey("https://[2001:db8::1]/a"); got != want {
		t.Errorf("IPv6 key = %q, want %q", got, want)
	}
	if dedupeKey("https://[2001:db8::1]:8443/a") == dedupeKey("https://[2001:db8::1]/a") {
		t.Error("a non-default port must keep its own key")
	}
}
