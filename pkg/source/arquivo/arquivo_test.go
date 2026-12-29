package arquivo

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/extractor"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestRunEmitsEachURLOnce(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if r.URL.Path != "/wayback/cdx" || query.Get("url") != "*.example.com" || query.Get("output") != "json" || query.Get("fl") != "url" {
			t.Errorf("unexpected request %s", r.URL)
		}
		_, _ = fmt.Fprintln(w, `{"url": "https://example.com/a"}`)
		_, _ = fmt.Fprintln(w, `{"url": "https://www.example.com/b?q=a+b"}`)
		_, _ = fmt.Fprintln(w, `{"url": "https://example.com/a"}`)
	}))
	defer server.Close()

	urls, errs := run(t, server)
	if want := []string{"https://example.com/a", "https://www.example.com/b?q=a+b"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
	if errs != 0 {
		t.Fatalf("errors = %d, want 0", errs)
	}
}

func TestRunReportsCaptureLimit(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, strings.Repeat(`{"url": "https://example.com/a"}`+"\n", maxCaptures))
	}))
	defer server.Close()

	urls, errs := run(t, server)
	if len(urls) != 1 || errs != 1 {
		t.Fatalf("got %d urls and %d errors, want 1 url and 1 error for the truncated response", len(urls), errs)
	}
}

func TestRunReportsMalformedRecords(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintln(w, `{"url": "https://example.com/a"}`)
		_, _ = fmt.Fprintln(w, `<html>`)
		_, _ = fmt.Fprintln(w, `{"status": "200"}`)
	}))
	defer server.Close()

	urls, errs := run(t, server)
	if len(urls) != 1 || errs != 1 {
		t.Fatalf("got %d urls and %d errors, want 1 url and 1 error for the malformed records", len(urls), errs)
	}
}

func TestRunReportsFailedRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	if urls, errs := run(t, server); len(urls) != 0 || errs != 1 {
		t.Fatalf("got %d urls and %d errors, want 0 urls and 1 error", len(urls), errs)
	}
}

func run(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	src := &Source{baseURL: server.URL}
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

	for result := range src.Run(ctx, "example.com", sess) {
		switch result.Type {
		case source.Url:
			urls = append(urls, result.Value)
		case source.Error:
			errs++
		}
	}
	if stats := src.Statistics(); stats.Results != len(urls) || stats.Errors != errs {
		t.Fatalf("statistics = %+v, want %d results and %d errors", stats, len(urls), errs)
	}
	return urls, errs
}
