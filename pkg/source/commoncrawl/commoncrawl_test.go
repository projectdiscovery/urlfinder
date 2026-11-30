package commoncrawl

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/extractor"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestGetURLsFetchesEveryPage(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("showNumPages") == "true" {
			_, _ = fmt.Fprint(w, `{"pages": 3, "pageSize": 1, "blocks": 3}`)
			return
		}
		switch query.Get("page") {
		case "", "0":
			_, _ = fmt.Fprintln(w, "https://example.com/a")
		case "1":
			w.WriteHeader(http.StatusBadGateway)
		case "2":
			_, _ = fmt.Fprintln(w, "https://example.com/c")
		}
	}))
	defer server.Close()

	urls, errs := getURLs(t, server)
	if want := []string{"https://example.com/a", "https://example.com/c"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
	if errs != 1 {
		t.Fatalf("errors = %d, want 1 for the failed page", errs)
	}
}

func getURLs(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	src := &Source{}
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, src.Name())
	limiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         src.Name(),
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create a rate limiter: %v", err)
	}
	t.Cleanup(func() { limiter.Stop() })
	urlExtractor, err := extractor.NewRegexUrlExtractor("example.com")
	if err != nil {
		t.Fatalf("failed to create a URL extractor: %v", err)
	}
	sess := &session.Session{Client: server.Client(), Extractor: urlExtractor, MultiRateLimiter: limiter}

	results := make(chan source.Result)
	go func() {
		src.getURLs(ctx, server.URL+"/CC-MAIN-test-index", "example.com", sess, results)
		close(results)
	}()
	for result := range results {
		switch result.Type {
		case source.Url:
			urls = append(urls, result.Value)
		case source.Error:
			errs++
		}
	}
	return urls, errs
}
