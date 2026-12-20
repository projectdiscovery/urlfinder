package commoncrawl

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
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

func TestGetURLsSendsDateRange(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("from") != "2023" || query.Get("to") != "202406" {
			t.Errorf("from, to = %q, %q, want 2023, 202406", query.Get("from"), query.Get("to"))
		}
		if query.Get("showNumPages") == "true" {
			_, _ = fmt.Fprint(w, `{"pages": 1, "pageSize": 1, "blocks": 1}`)
			return
		}
		_, _ = fmt.Fprintln(w, "https://example.com/a")
	}))
	defer server.Close()

	urls, _ := getURLsWithDateRange(t, server, session.DateRange{From: "2023", To: "202406"})
	if want := []string{"https://example.com/a"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
}

func TestSearchYears(t *testing.T) {
	current := strconv.Itoa(year)
	tests := []struct {
		dateRange session.DateRange
		want      []string
	}{
		{session.DateRange{}, []string{current, strconv.Itoa(year - 1), strconv.Itoa(year - 2), strconv.Itoa(year - 3), strconv.Itoa(year - 4)}},
		{session.DateRange{From: "2019", To: "202103"}, []string{"2021", "2020", "2019"}},
		{session.DateRange{To: "2015"}, []string{"2015", "2014", "2013", "2012", "2011"}},
		{session.DateRange{From: current + "0101"}, []string{current}},
	}
	for _, tt := range tests {
		if got := searchYears(tt.dateRange); !slices.Equal(got, tt.want) {
			t.Errorf("searchYears(%+v) = %v, want %v", tt.dateRange, got, tt.want)
		}
	}
}

func TestIndexOverlaps(t *testing.T) {
	index := indexResponse{From: "2024-05-17T00:00:00", To: "2024-05-31T12:00:00"}
	tests := []struct {
		dateRange session.DateRange
		want      bool
	}{
		{session.DateRange{}, true},
		{session.DateRange{From: "202405", To: "202405"}, true},
		{session.DateRange{From: "20240531"}, true},
		{session.DateRange{To: "20240516"}, false},
		{session.DateRange{From: "202406"}, false},
	}
	for _, tt := range tests {
		if got := index.overlaps(tt.dateRange); got != tt.want {
			t.Errorf("overlaps(%+v) = %v, want %v", tt.dateRange, got, tt.want)
		}
	}
	if (indexResponse{}).overlaps(session.DateRange{From: "2024"}) {
		t.Error("an index without crawl dates overlaps a date range")
	}
}

// TestIndexOverlapsBoundaries pins how a collection's crawl dates meet the
// edges of a range: the range bounds are inclusive, and a missing or invalid
// bound never matches.
func TestIndexOverlapsBoundaries(t *testing.T) {
	index := indexResponse{From: "2024-05-17T00:00:00", To: "2024-05-31T12:00:00"}
	tests := []struct {
		name      string
		index     indexResponse
		dateRange session.DateRange
		want      bool
	}{
		{"range inside the crawl", index, session.DateRange{From: "20240520", To: "20240522"}, true},
		{"range contains the crawl", index, session.DateRange{From: "2024", To: "2024"}, true},
		{"range starts inside the crawl", index, session.DateRange{From: "20240525"}, true},
		{"range ends inside the crawl", index, session.DateRange{To: "20240520"}, true},
		{"range ends on the first crawl day", index, session.DateRange{To: "20240517"}, true},
		{"range ends the day before the crawl", index, session.DateRange{To: "20240516"}, false},
		{"range starts on the last crawl day", index, session.DateRange{From: "20240531"}, true},
		{"range starts the day after the crawl", index, session.DateRange{From: "20240601"}, false},
		{"range starts in the month after", index, session.DateRange{From: "202406"}, false},
		{"range ends in the month before", index, session.DateRange{To: "202404"}, false},
		{"range ends in the year before", index, session.DateRange{To: "2023"}, false},
		{"range starts in the year after", index, session.DateRange{From: "2025"}, false},
		{"crawl ends at the start of the range", indexResponse{From: "2024-05-01T00:00:00", To: "2024-05-31T00:00:00"}, session.DateRange{From: "20240531"}, true},
		{"crawl starts at the end of the range", indexResponse{From: "2024-06-01T00:00:00", To: "2024-06-10T00:00:00"}, session.DateRange{To: "20240531"}, false},
		{"no range", index, session.DateRange{}, true},
		{"no range and no crawl dates", indexResponse{}, session.DateRange{}, true},
		{"no crawl dates", indexResponse{}, session.DateRange{To: "2024"}, false},
		{"crawl dates are not parseable", indexResponse{From: "2024-05-17", To: "2024-05-31"}, session.DateRange{To: "2024"}, false},
		{"only the start is parseable", indexResponse{From: "2024-05-17T00:00:00"}, session.DateRange{To: "2024"}, false},
		{"from has a bad length", index, session.DateRange{From: "2"}, false},
		{"from is not a date", index, session.DateRange{From: "abcd"}, false},
		{"from is not a month", index, session.DateRange{From: "202413"}, false},
		{"to is not a day", index, session.DateRange{To: "20240230"}, false},
		{"to has a bad length", index, session.DateRange{To: "2024-05"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.index.overlaps(tt.dateRange); got != tt.want {
				t.Errorf("overlaps(%+v) = %v, want %v", tt.dateRange, got, tt.want)
			}
		})
	}
}

// TestRunQueriesOnlyIndexesOverlappingDateRange runs the source against a fake
// collinfo.json and records which collections it queries.
func TestRunQueriesOnlyIndexesOverlappingDateRange(t *testing.T) {
	oldIndexURL, oldYear := indexURL, year
	year = 2024
	t.Cleanup(func() { indexURL, year = oldIndexURL, oldYear })

	collections := []struct{ id, from, to string }{
		{"CC-MAIN-2024-30", "2024-07-12T00:00:00", "2024-07-26T00:00:00"},
		{"CC-MAIN-2024-22", "2024-05-17T00:00:00", "2024-05-31T12:00:00"},
		{"CC-MAIN-2023-50", "2023-11-28T00:00:00", "2023-12-12T00:00:00"},
		{"CC-MAIN-2022-40", "2022-09-24T00:00:00", "2022-10-08T00:00:00"},
		{"CC-MAIN-2021-43", "2021-10-15T00:00:00", "2021-10-28T00:00:00"},
		{"CC-MAIN-2020-45", "2020-10-19T00:00:00", "2020-11-01T00:00:00"},
	}
	tests := []struct {
		name      string
		dateRange session.DateRange
		want      []string
	}{
		{
			name: "no range queries the newest collection of each of the last five years",
			want: []string{"CC-MAIN-2024-30", "CC-MAIN-2023-50", "CC-MAIN-2022-40", "CC-MAIN-2021-43", "CC-MAIN-2020-45"},
		},
		{
			name:      "collection fully inside the range",
			dateRange: session.DateRange{From: "20231201", To: "20231231"},
			want:      []string{"CC-MAIN-2023-50"},
		},
		{
			name:      "range inside one collection",
			dateRange: session.DateRange{From: "20240520", To: "20240522"},
			want:      []string{"CC-MAIN-2024-22"},
		},
		{
			name:      "newer collection outside the range is skipped for an older one in the same year",
			dateRange: session.DateRange{From: "202405", To: "202405"},
			want:      []string{"CC-MAIN-2024-22"},
		},
		{
			name:      "collection straddling the start of the range",
			dateRange: session.DateRange{From: "20231205", To: "2024"},
			want:      []string{"CC-MAIN-2024-30", "CC-MAIN-2023-50"},
		},
		{
			name:      "collection straddling the end of the range",
			dateRange: session.DateRange{From: "2022", To: "20231130"},
			want:      []string{"CC-MAIN-2023-50", "CC-MAIN-2022-40"},
		},
		{
			name:      "collections fully outside the range",
			dateRange: session.DateRange{From: "20230101", To: "20230630"},
			want:      nil,
		},
		{
			name:      "range ends the day before a collection starts",
			dateRange: session.DateRange{From: "2022", To: "20220923"},
			want:      nil,
		},
		{
			name:      "range ends on the first day of a collection",
			dateRange: session.DateRange{From: "2022", To: "20220924"},
			want:      []string{"CC-MAIN-2022-40"},
		},
		{
			name:      "range starts on the last day of a collection",
			dateRange: session.DateRange{From: "20221008", To: "2022"},
			want:      []string{"CC-MAIN-2022-40"},
		},
		{
			name:      "range starts the day after a collection ends",
			dateRange: session.DateRange{From: "20221009", To: "2022"},
			want:      nil,
		},
		{
			name:      "from alone reaches back past five years",
			dateRange: session.DateRange{From: "2020"},
			want:      []string{"CC-MAIN-2024-30", "CC-MAIN-2023-50", "CC-MAIN-2022-40", "CC-MAIN-2021-43", "CC-MAIN-2020-45"},
		},
		{
			name:      "to alone reaches five years back from it",
			dateRange: session.DateRange{To: "2022"},
			want:      []string{"CC-MAIN-2022-40", "CC-MAIN-2021-43", "CC-MAIN-2020-45"},
		},
		{
			name:      "invalid range with a year-sized bound matches nothing",
			dateRange: session.DateRange{From: "abcd"},
			want:      nil,
		},
		{
			name:      "invalid range with an unparsable bound matches nothing",
			dateRange: session.DateRange{From: "2024-05"},
			want:      nil,
		},
		{
			name:      "invalid month matches nothing",
			dateRange: session.DateRange{From: "202413", To: "2024"},
			want:      nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var queried []string
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/collinfo.json" {
					var entries []string
					for _, c := range collections {
						entries = append(entries, fmt.Sprintf(`{"id": %q, "cdx-api": %q, "from": %q, "to": %q}`, c.id, server.URL+"/"+c.id+"-index", c.from, c.to))
					}
					_, _ = fmt.Fprintf(w, "[%s]", strings.Join(entries, ","))
					return
				}
				if r.URL.Query().Get("showNumPages") == "true" {
					mu.Lock()
					queried = append(queried, strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/"), "-index"))
					mu.Unlock()
					_, _ = fmt.Fprint(w, `{"pages": 0}`)
				}
			}))
			defer server.Close()
			indexURL = server.URL + "/collinfo.json"

			ctx, src, sess := newTestSession(t, server, tt.dateRange)
			for result := range src.Run(ctx, "example.com", sess) {
				if result.Type == source.Error {
					t.Errorf("unexpected error: %v", result.Error)
				}
			}
			if !slices.Equal(queried, tt.want) {
				t.Fatalf("queried collections = %v, want %v", queried, tt.want)
			}
		})
	}
}

func getURLs(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	return getURLsWithDateRange(t, server, session.DateRange{})
}

func newTestSession(t *testing.T, server *httptest.Server, dateRange session.DateRange) (context.Context, *Source, *session.Session) {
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
	return ctx, src, &session.Session{Client: server.Client(), Extractor: urlExtractor, MultiRateLimiter: limiter, DateRange: dateRange}
}

func getURLsWithDateRange(t *testing.T, server *httptest.Server, dateRange session.DateRange) (urls []string, errs int) {
	t.Helper()
	ctx, src, sess := newTestSession(t, server, dateRange)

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

func TestGetURLsSendsPathPrefix(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		if query.Get("url") != "example.com/api" || query.Get("matchType") != "prefix" {
			t.Errorf("url, matchType = %q, %q, want example.com/api, prefix", query.Get("url"), query.Get("matchType"))
		}
		if query.Get("showNumPages") == "true" {
			_, _ = fmt.Fprint(w, `{"pages": 1, "pageSize": 1, "blocks": 1}`)
			return
		}
		_, _ = fmt.Fprintln(w, "https://example.com/api/v1")
	}))
	defer server.Close()

	ctx, src, sess := newTestSession(t, server, session.DateRange{})
	sess.PathPrefix = "/api"
	results := make(chan source.Result)
	go func() {
		src.getURLs(ctx, server.URL+"/CC-MAIN-test-index", "example.com", sess, results)
		close(results)
	}()
	var urls []string
	for result := range results {
		if result.Type == source.Url {
			urls = append(urls, result.Value)
		}
	}
	if want := []string{"https://example.com/api/v1"}; !slices.Equal(urls, want) {
		t.Fatalf("urls = %v, want %v", urls, want)
	}
}

func TestRunQueriesBothHostFormsForPathPrefix(t *testing.T) {
	oldIndexURL, oldYear := indexURL, year
	year = 2024
	t.Cleanup(func() { indexURL, year = oldIndexURL, oldYear })

	for _, tt := range []struct {
		name, root string
		hosts      []string
	}{
		{"bare host also queries www", "example.com", []string{"example.com", "www.example.com"}},
		{"www host also queries bare", "www.example.com", []string{"www.example.com", "example.com"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var mu sync.Mutex
			var queried []string
			var server *httptest.Server
			server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/collinfo.json" {
					_, _ = fmt.Fprintf(w, `[{"id":"CC-MAIN-2024-30","cdx-api":%q,"from":"2024-07-12T00:00:00","to":"2024-07-26T00:00:00"}]`, server.URL+"/CC-MAIN-2024-30-index")
					return
				}
				query := r.URL.Query()
				if query.Get("matchType") != "prefix" {
					t.Errorf("matchType = %q, want prefix", query.Get("matchType"))
				}
				if query.Get("showNumPages") == "true" {
					mu.Lock()
					queried = append(queried, query.Get("url"))
					mu.Unlock()
					_, _ = fmt.Fprint(w, `{"pages": 2, "pageSize": 1, "blocks": 2}`)
					return
				}
				_, _ = fmt.Fprintln(w, "https://"+query.Get("url")+"/v"+query.Get("page"))
			}))
			defer server.Close()
			indexURL = server.URL + "/collinfo.json"

			ctx, src, sess := newTestSession(t, server, session.DateRange{})
			sess.PathPrefix = "/api"
			var got []string
			for result := range src.Run(ctx, tt.root, sess) {
				switch result.Type {
				case source.Url:
					got = append(got, result.Value)
				case source.Error:
					t.Fatalf("unexpected error: %v", result.Error)
				}
			}
			mu.Lock()
			gotQueried := append([]string(nil), queried...)
			mu.Unlock()
			if want := []string{tt.hosts[0] + "/api", tt.hosts[1] + "/api"}; !slices.Equal(gotQueried, want) {
				t.Errorf("queried urls = %v, want %v", gotQueried, want)
			}
			want := []string{
				"https://" + tt.hosts[0] + "/api/v0",
				"https://" + tt.hosts[0] + "/api/v1",
				"https://" + tt.hosts[1] + "/api/v0",
				"https://" + tt.hosts[1] + "/api/v1",
			}
			if !slices.Equal(got, want) {
				t.Errorf("urls = %v, want %v", got, want)
			}
		})
	}
}
