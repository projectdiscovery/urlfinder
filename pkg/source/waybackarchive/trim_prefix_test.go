package waybackarchive

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

// CDX originals can be schemeless hosts. One whose first label starts with
// "25" or "2f" must come through untouched: the TrimPrefix("25"/"2f") hack
// was meant for triple-encoded URLs that the anchored extractor can never
// match, so it only ever corrupts legitimate results.
func TestRunKeepsSchemelessHostWithDigitPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, cdxPage("", "2fa.example.com/login", "25hours.example.com/", "https://example.com/a"))
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "2fa.example.com/login", "25hours.example.com/", "https://example.com/a")
	if errs != 0 {
		t.Fatalf("errors = %d, want 0", errs)
	}
}
