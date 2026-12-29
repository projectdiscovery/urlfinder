package runner

import (
	"bytes"
	"strings"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/resolve"
)

// -cs output prints the URL a source returned, not the queue's identity key.
func TestWriteSourceHostPrintsTheFirstSeenSpelling(t *testing.T) {
	raw := "https://EXAMPLE.com:443/a#top"
	key := dedupeKey(raw)
	sourceMap := map[string]map[string]struct{}{key: {"github": {}}}
	urls := map[string]resolve.HostEntry{key: {Host: raw, Source: "github"}}

	var plain bytes.Buffer
	if err := writeSourcePlainHost("example.com", sourceMap, urls, &plain); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(plain.String(), raw) {
		t.Fatalf("plain output = %q, want the first-seen spelling %q", plain.String(), raw)
	}

	var asJSON bytes.Buffer
	if err := writeSourceJSONHost("example.com", sourceMap, urls, &asJSON); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(asJSON.String(), raw) {
		t.Fatalf("json output = %q, want the first-seen spelling %q", asJSON.String(), raw)
	}
}
