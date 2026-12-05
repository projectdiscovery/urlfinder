package commoncrawl

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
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

func getURLs(t *testing.T, server *httptest.Server) (urls []string, errs int) {
	t.Helper()
	return getURLsWithDateRange(t, server, session.DateRange{})
}

func getURLsWithDateRange(t *testing.T, server *httptest.Server, dateRange session.DateRange) (urls []string, errs int) {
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
	sess := &session.Session{Client: server.Client(), Extractor: urlExtractor, MultiRateLimiter: limiter, DateRange: dateRange}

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
