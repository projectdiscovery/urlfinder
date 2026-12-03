package commoncrawl

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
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

func TestGetURLsRetriesFailedPage(t *testing.T) {
	var pageOneRequests atomic.Int32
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
			switch pageOneRequests.Add(1) {
			case 1:
				w.WriteHeader(http.StatusBadGateway)
			case 2:
				w.WriteHeader(http.StatusGatewayTimeout)
			default:
				_, _ = fmt.Fprintln(w, "https://example.com/b")
			}
		case "2":
			_, _ = fmt.Fprintln(w, "https://example.com/c")
		}
	}))
	defer server.Close()

	urls, errs := getURLs(t, server)
	if want := []string{"https://example.com/a", "https://example.com/b", "https://example.com/c"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
	if errs != 0 {
		t.Fatalf("errors = %d, want 0 once the page succeeds on a retry", errs)
	}
	if got := pageOneRequests.Load(); got != 3 {
		t.Fatalf("page 1 requested %d times, want 3", got)
	}
}

func TestGetURLsRetriesFailedPageCount(t *testing.T) {
	var numPagesRequests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("showNumPages") == "true" {
			if numPagesRequests.Add(1) == 1 {
				w.WriteHeader(http.StatusGatewayTimeout)
				return
			}
			_, _ = fmt.Fprint(w, `{"pages": 1, "pageSize": 1, "blocks": 1}`)
			return
		}
		_, _ = fmt.Fprintln(w, "https://example.com/a")
	}))
	defer server.Close()

	urls, errs := getURLs(t, server)
	if want := []string{"https://example.com/a"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
	if errs != 0 {
		t.Fatalf("errors = %d, want 0 once the page count succeeds on a retry", errs)
	}
}

func TestGetURLsKeepsURLsAsArchived(t *testing.T) {
	archived := []string{"https://example.com/a?q=a+b&next=%2Fx%26y%3D1", "https://example.com/100%"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("showNumPages") == "true" {
			_, _ = fmt.Fprint(w, `{"pages": 1, "pageSize": 1, "blocks": 1}`)
			return
		}
		for _, u := range archived {
			_, _ = fmt.Fprintln(w, u)
		}
	}))
	defer server.Close()

	urls, _ := getURLs(t, server)
	if !slices.Equal(urls, archived) {
		t.Fatalf("urls = %q, want %q", urls, archived)
	}
}

func getURLs(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	src := &Source{retryDelay: time.Millisecond}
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
