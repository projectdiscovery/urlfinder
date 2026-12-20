package waybackarchive

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/extractor"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestRunFollowsResumeKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("showResumeKey") != "true" || query.Get("limit") == "" || query.Get("output") != "json" {
			t.Errorf("expected paged query, got %q", r.URL.RawQuery)
		}
		switch query.Get("resumeKey") {
		case "":
			_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a", "https://example.com/b"))
		case "key-1":
			_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/c"))
		default:
			t.Errorf("unexpected resumeKey %q", query.Get("resumeKey"))
		}
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "https://example.com/a", "https://example.com/b", "https://example.com/c")
	if errs != 0 {
		t.Fatalf("errors = %d, want 0", errs)
	}
}

func TestRunRetriesFailedPageWithoutDuplicates(t *testing.T) {
	var secondPageCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("resumeKey") {
		case "":
			_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a"))
		case "key-1":
			if secondPageCalls.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/b"))
		}
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "https://example.com/a", "https://example.com/b")
	if errs != 0 {
		t.Fatalf("errors = %d, want 0", errs)
	}
	if got := secondPageCalls.Load(); got != 2 {
		t.Fatalf("second page requests = %d, want 2", got)
	}
}

func TestRunReportsPageThatKeepsFailing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("resumeKey") == "" {
			_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a"))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "https://example.com/a")
	if errs != 1 {
		t.Fatalf("errors = %d, want 1", errs)
	}
}

func TestRunSendsDateRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("from") != "2023" || query.Get("to") != "202406" {
			t.Errorf("from, to = %q, %q, want 2023, 202406", query.Get("from"), query.Get("to"))
		}
		_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/a"))
	}))
	defer server.Close()

	urls, _ := runWithDateRange(t, server, session.DateRange{From: "2023", To: "202406"})
	assertURLs(t, urls, "https://example.com/a")
}

func run(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	return runWithDateRange(t, server, session.DateRange{})
}

func runWithDateRange(t *testing.T, server *httptest.Server, dateRange session.DateRange) (urls []string, errs int) {
	t.Helper()
	src := &Source{baseURL: server.URL, retryDelay: time.Millisecond}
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
	sess := &session.Session{Client: server.Client(), Extractor: urlExtractor, MultiRateLimiter: limiter, DateRange: dateRange}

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

func assertURLs(t *testing.T, got []string, want ...string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("urls = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("urls = %v, want %v", got, want)
		}
	}
}

func TestRunRetriesCutPage(t *testing.T) {
	for name, cut := range map[string]string{
		"mid rows":        "[[\"original\"],\n[\"https://example.com/a\"],\n",
		"after separator": "[[\"original\"],\n[\"https://example.com/a\"],\n[],\n",
		"html error page": "<html><body>We apologize for the inconvenience.</body></html>",
	} {
		t.Run(name, func(t *testing.T) { testRunRetriesCutPage(t, cut) })
	}
}

func testRunRetriesCutPage(t *testing.T, cut string) {
	var firstPageCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("resumeKey") {
		case "":
			if firstPageCalls.Add(1) == 1 {
				_, _ = fmt.Fprint(w, cut)
				return
			}
			_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a"))
		case "key-1":
			_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/b"))
		}
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "https://example.com/a", "https://example.com/b")
	if errs != 0 {
		t.Fatalf("errors = %d, want 0", errs)
	}
}

func TestRunStopsOnRepeatedResumeKey(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a"))
	}))
	defer server.Close()

	urls, errs := run(t, server)
	assertURLs(t, urls, "https://example.com/a")
	if errs != 1 {
		t.Fatalf("errors = %d, want 1", errs)
	}
}

// cdxPage renders a CDX JSON page: a header row, one row per URL, and on every
// page but the last an empty row followed by the resume key.
func cdxPage(resumeKey string, urls ...string) string {
	rows := [][]string{{"original"}}
	for _, u := range urls {
		rows = append(rows, []string{u})
	}
	if resumeKey != "" {
		rows = append(rows, []string{}, []string{resumeKey})
	}
	body, _ := json.Marshal(rows)
	return string(body)
}

func TestRunKeepsURLsAsArchived(t *testing.T) {
	archived := []string{"https://example.com/a?q=a+b&next=%2Fx%26y%3D1", "https://example.com/100%"}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, cdxPage("", archived...))
	}))
	defer server.Close()

	urls, _ := run(t, server)
	assertURLs(t, urls, archived...)
}

func TestPageURLScopesToPathPrefix(t *testing.T) {
	src := &Source{baseURL: "https://cdx.test"}
	for _, tt := range []struct {
		pathPrefix, wantURL, wantMatchType string
	}{
		{"", "*.example.com/*", ""},
		{"/api", "example.com/api", "prefix"},
	} {
		parsed, err := url.Parse(src.pageURL("example.com", tt.pathPrefix, "", session.DateRange{}))
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		if query.Get("url") != tt.wantURL || query.Get("matchType") != tt.wantMatchType {
			t.Errorf("pathPrefix %q: url, matchType = %q, %q, want %q, %q", tt.pathPrefix, query.Get("url"), query.Get("matchType"), tt.wantURL, tt.wantMatchType)
		}
	}
}

func TestRunQueriesBothHostFormsForPathPrefix(t *testing.T) {
	for _, tt := range []struct {
		name, root string
		hosts      []string
	}{
		{"bare host also queries www", "example.com", []string{"example.com", "www.example.com"}},
		{"www host also queries bare", "www.example.com", []string{"www.example.com", "example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var queried []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if query.Get("matchType") != "prefix" {
					t.Errorf("matchType = %q, want prefix", query.Get("matchType"))
				}
				if query.Get("resumeKey") == "" {
					queried = append(queried, query.Get("url"))
					_, _ = fmt.Fprint(w, cdxPage("key-1", "https://"+query.Get("url")+"/v1"))
					return
				}
				_, _ = fmt.Fprint(w, cdxPage("", "https://"+query.Get("url")+"/v2"))
			}))
			defer server.Close()

			src := &Source{baseURL: server.URL, retryDelay: time.Millisecond}
			ctx := context.WithValue(context.Background(), session.CtxSourceArg, src.Name())
			limiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
				Key:         src.Name(),
				IsUnlimited: true,
				MaxCount:    math.MaxUint32,
				Duration:    time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { limiter.Stop() })
			urlExtractor, err := extractor.NewRegexUrlExtractor("example.com")
			if err != nil {
				t.Fatal(err)
			}
			sess := &session.Session{Client: server.Client(), Extractor: urlExtractor, MultiRateLimiter: limiter, PathPrefix: "/api"}

			var got []string
			for result := range src.Run(ctx, tt.root, sess) {
				switch result.Type {
				case source.Url:
					got = append(got, result.Value)
				case source.Error:
					t.Fatalf("unexpected error: %v", result.Error)
				}
			}
			if want := []string{tt.hosts[0] + "/api", tt.hosts[1] + "/api"}; !slices.Equal(queried, want) {
				t.Errorf("queried urls = %v, want %v", queried, want)
			}
			want := []string{
				"https://" + tt.hosts[0] + "/api/v1",
				"https://" + tt.hosts[0] + "/api/v2",
				"https://" + tt.hosts[1] + "/api/v1",
				"https://" + tt.hosts[1] + "/api/v2",
			}
			if !slices.Equal(got, want) {
				t.Errorf("urls = %v, want %v", got, want)
			}
		})
	}
}
