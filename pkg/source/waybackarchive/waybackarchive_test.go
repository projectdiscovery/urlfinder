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
	"sync"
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

func TestRunWaitsAfterRefusal(t *testing.T) {
	const refusalDelay = 100 * time.Millisecond
	for name, statuses := range map[string][]int{
		"refused once":       {200, 429, 200},
		"refused repeatedly": {200, 429, 429, 429, 429, 200},
		"on the last retry":  {200, 503, 503, 429, 200},
	} {
		t.Run(name, func(t *testing.T) {
			var requests int
			var refusedAt time.Time
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if since := time.Since(refusedAt); since < refusalDelay {
					t.Errorf("request %s after a refusal", since)
				}
				status := statuses[requests]
				requests++
				if status == http.StatusTooManyRequests {
					refusedAt = time.Now()
				}
				if status != http.StatusOK {
					w.WriteHeader(status)
					return
				}
				if r.URL.Query().Get("resumeKey") == "" {
					_, _ = fmt.Fprint(w, cdxPage("key-1", "https://example.com/a"))
					return
				}
				_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/b"))
			}))
			defer server.Close()

			src := &Source{baseURL: server.URL, retryDelay: time.Millisecond, refusalDelay: refusalDelay}
			urls, errs := runSource(t, t.Context(), src, server, "example.com", func(*session.Session) {})
			assertURLs(t, urls, "https://example.com/a", "https://example.com/b")
			if errs != 0 || requests != len(statuses) {
				t.Errorf("errors, requests = %d, %d, want 0, %d", errs, requests, len(statuses))
			}
			if src.refusals != 0 {
				t.Errorf("refusals = %d after the server answered, want 0", src.refusals)
			}
		})
	}
}

func TestRunSkipsServerThatKeepsRefusing(t *testing.T) {
	server, requests := newRefusingServer(t)
	src := &Source{baseURL: server.URL, refusalDelay: time.Hour, refusals: maxRefusals - 1}
	runInput := func(wantRequests int32) {
		t.Helper()
		// a path is searched on two hosts
		urls, errs := runSource(t, t.Context(), src, server, "example.com", func(sess *session.Session) { sess.PathPrefix = "/api" })
		assertURLs(t, urls)
		if got := requests.Load(); errs != 2 || got != wantRequests {
			t.Errorf("errors, requests = %d, %d, want 2, %d", errs, got, wantRequests)
		}
	}
	runInput(1)
	if pause, _ := src.pauseLeft(); pause < 9*time.Hour || pause > 10*time.Hour {
		t.Errorf("skipped for %s, want 10h", pause)
	}
	src.answered() // a late answer to a request from before
	runInput(1)
	src.pausedUntil = time.Now()
	runInput(2)
}

func TestRunKeepsPauseOfCancelledInput(t *testing.T) {
	server, requests := newRefusingServer(t)
	src := &Source{baseURL: server.URL, refusalDelay: time.Hour}
	runInput := func(ctx context.Context) {
		t.Helper()
		urls, errs := runSource(t, ctx, src, server, "example.com", func(*session.Session) {})
		assertURLs(t, urls)
		if errs != 1 {
			t.Errorf("errors = %d, want 1", errs)
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for pause := time.Duration(0); pause <= 0 && cancelled.Err() == nil; pause, _ = src.pauseLeft() {
			time.Sleep(time.Millisecond)
		}
		cancel()
	}()
	runInput(cancelled)
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	runInput(short)
	if got := requests.Load(); got != 1 {
		t.Errorf("requests = %d, want 1", got)
	}
}

func TestRefusalsAtTheSameTimeCountOnce(t *testing.T) {
	src := &Source{refusalDelay: time.Hour}
	for range maxRefusals {
		src.refused() // the pause starts with the first
	}
	if _, skipped := src.pauseLeft(); skipped {
		t.Error("the server is skipped after one round of refusals")
	}
}

func newRefusingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(server.Close)
	return server, &requests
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

func TestRunSendsStatusCodeFilters(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := []string{"statuscode:^(200|301)$", "!statuscode:^(404)$"}
		if got := r.URL.Query()["filter"]; !slices.Equal(got, want) {
			t.Errorf("filter = %q, want %q", got, want)
		}
		_, _ = fmt.Fprint(w, cdxPage("", "https://example.com/a"))
	}))
	defer server.Close()

	urls, _ := runWithSession(t, context.Background(), server, "example.com", func(sess *session.Session) {
		sess.StatusCodes = session.StatusCodes{Match: []string{"200", "301"}, Filter: []string{"404"}}
	})
	assertURLs(t, urls, "https://example.com/a")
}

func run(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	return runWithDateRange(t, server, session.DateRange{})
}

func runWithDateRange(t *testing.T, server *httptest.Server, dateRange session.DateRange) (urls []string, errs int) {
	t.Helper()
	return runWithPathPrefix(t, server, "example.com", "", dateRange)
}

func runWithPathPrefix(t *testing.T, server *httptest.Server, root, pathPrefix string, dateRange session.DateRange) (urls []string, errs int) {
	t.Helper()
	return runWithContext(t, context.Background(), server, root, pathPrefix, dateRange)
}

func runWithContext(t *testing.T, parent context.Context, server *httptest.Server, root, pathPrefix string, dateRange session.DateRange) (urls []string, errs int) {
	t.Helper()
	return runWithSession(t, parent, server, root, func(sess *session.Session) {
		sess.DateRange = dateRange
		sess.PathPrefix = pathPrefix
	})
}

func runWithSession(t *testing.T, parent context.Context, server *httptest.Server, root string, configure func(*session.Session)) (urls []string, errs int) {
	t.Helper()
	return runSource(t, parent, &Source{baseURL: server.URL, retryDelay: time.Millisecond}, server, root, configure)
}

func runSource(t *testing.T, parent context.Context, src *Source, server *httptest.Server, root string, configure func(*session.Session)) (urls []string, errs int) {
	t.Helper()
	ctx := context.WithValue(parent, session.CtxSourceArg, src.Name())
	limiter, err := ratelimit.NewMultiLimiter(context.WithValue(context.Background(), session.CtxSourceArg, src.Name()), &ratelimit.Options{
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
	configure(sess)

	for result := range src.Run(ctx, root, sess) {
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
		parsed, err := url.Parse(src.pageURL("example.com", tt.pathPrefix, "", session.DateRange{}, session.StatusCodes{}))
		if err != nil {
			t.Fatal(err)
		}
		query := parsed.Query()
		if query.Get("url") != tt.wantURL || query.Get("matchType") != tt.wantMatchType {
			t.Errorf("pathPrefix %q: url, matchType = %q, %q, want %q, %q", tt.pathPrefix, query.Get("url"), query.Get("matchType"), tt.wantURL, tt.wantMatchType)
		}
	}
}

func TestRunPrefixQueryCoversBareAndWWWHosts(t *testing.T) {
	for _, root := range []string{"example.com", "www.example.com", "WWW.Example.com"} {
		t.Run(root, func(t *testing.T) {
			var mu sync.Mutex
			queried := make(map[string]int)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				query := r.URL.Query()
				if query.Get("matchType") != "prefix" {
					t.Errorf("matchType = %q, want prefix", query.Get("matchType"))
				}
				hostURL := query.Get("url")
				if query.Get("resumeKey") == "" {
					mu.Lock()
					queried[hostURL]++
					mu.Unlock()
					_, _ = fmt.Fprint(w, cdxPage("next-"+hostURL, "https://"+hostURL+"/v1"))
					return
				}
				_, _ = fmt.Fprint(w, cdxPage("", "https://"+hostURL+"/v2"))
			}))
			defer server.Close()

			urls, errs := runWithPathPrefix(t, server, root, "/api", session.DateRange{})
			if errs != 0 {
				t.Fatalf("errors = %d, want 0", errs)
			}
			if queried["example.com/api"] != 1 || queried["www.example.com/api"] != 1 || len(queried) != 2 {
				t.Fatalf("queried = %v, want one query each for example.com/api and www.example.com/api", queried)
			}
			assertURLs(t, urls,
				"https://example.com/api/v1",
				"https://example.com/api/v2",
				"https://www.example.com/api/v1",
				"https://www.example.com/api/v2",
			)
		})
	}
}

func TestRunStopsHostsOnCancelledContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		cancel()
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer server.Close()

	urls, errs := runWithContext(t, ctx, server, "example.com", "/api", session.DateRange{})
	assertURLs(t, urls)
	if errs != 1 {
		t.Fatalf("errors = %d, want 1 for the cancelled host", errs)
	}
	if got := requests.Load(); got != 1 {
		t.Fatalf("requests = %d, want 1", got)
	}
}

func TestRunFirstHostErrorStillQueriesSecondHost(t *testing.T) {
	var mu sync.Mutex
	queried := make(map[string]int)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostURL := r.URL.Query().Get("url")
		mu.Lock()
		queried[hostURL]++
		mu.Unlock()
		if hostURL == "example.com/api" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = fmt.Fprint(w, cdxPage("", "https://www.example.com/api/v1"))
	}))
	defer server.Close()

	urls, errs := runWithPathPrefix(t, server, "example.com", "/api", session.DateRange{})
	assertURLs(t, urls, "https://www.example.com/api/v1")
	if errs != 1 {
		t.Fatalf("errors = %d, want 1", errs)
	}
	if queried["example.com/api"] == 0 || queried["www.example.com/api"] == 0 || len(queried) != 2 {
		t.Fatalf("queried = %v, want both example.com/api and www.example.com/api", queried)
	}
}
