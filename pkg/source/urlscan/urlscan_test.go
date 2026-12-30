package urlscan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/extractor"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

const (
	searchPath = "/api/v1/search/"
	// searchQuery is the query for example.com
	searchQuery = "page.domain:example.com OR task.domain:example.com"
)

func TestBuildSearchURL(t *testing.T) {
	src := &Source{
		searchURL: "http://127.0.0.1:3000" + searchPath,
	}

	const rootURL = "example.com"
	searchURL, err := src.buildSearchURL(rootURL, "123,abc")
	if err != nil {
		t.Fatalf("buildSearchURL returned an unexpected error: %v", err)
	}

	parsedURL, err := neturl.Parse(searchURL)
	if err != nil {
		t.Fatalf("failed to parse generated search URL: %v", err)
	}

	if parsedURL.Host != "127.0.0.1:3000" {
		t.Fatalf("expected generated URL host %q, got %q", "127.0.0.1:3000", parsedURL.Host)
	}

	if parsedURL.Path != searchPath {
		t.Fatalf("expected generated URL path %q, got %q", searchPath, parsedURL.Path)
	}

	query := parsedURL.Query()
	if query.Get("q") != searchQuery {
		t.Fatalf("expected q query parameter %q, got %q", searchQuery, query.Get("q"))
	}

	if query.Get("size") != "10000" {
		t.Fatalf("expected size query parameter %q, got %q", "10000", query.Get("size"))
	}

	if query.Get("search_after") != "123,abc" {
		t.Fatalf("expected '123,abc' in search_after query parameter, got %q", query.Get("search_after"))
	}
}

func TestRunValidResponse(t *testing.T) {
	src := &Source{}
	src.AddApiKeys([]string{"test-key"})

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != searchPath {
			t.Errorf("expected %q path, got %q path", searchPath, r.URL.Path)
			return
		}
		query := r.URL.Query()
		if query.Get("q") != searchQuery {
			t.Errorf("expected %q query(q), got %q", searchQuery, query.Get("q"))
			return
		}
		if query.Get("size") != "10000" {
			t.Errorf("expected %q size, got %q", "10000", query.Get("size"))
			return
		}
		if r.Header.Get("API-Key") != "test-key" {
			t.Errorf("expected %q API Key, got %q", "test-key", r.Header.Get("API-Key"))
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("expected %q method, got %q", http.MethodGet, r.Method)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{
			"results": [
				{
					"page": {
						"url": "https://blog.example.com/test"
					},
					"sort": [123]
				}
			],
			"has_more": false
		}`))
	}))
	defer server.Close()

	src.searchURL = server.URL + searchPath
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, src.Name())
	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         src.Name(),
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create a rate limiter: %v", err)
	}
	defer multiRateLimiter.Stop()

	urlExtractor, err := extractor.NewRegexUrlExtractor("example.com")
	if err != nil {
		t.Fatalf("failed to create a URL extractor: %v", err)
	}

	sess := &session.Session{
		Client:           server.Client(),
		Extractor:        urlExtractor,
		MultiRateLimiter: multiRateLimiter,
	}

	resultsChan := src.Run(ctx, "example.com", sess)

	var results []source.Result
	for result := range resultsChan {
		results = append(results, result)
	}

	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if results[0].Reference == "" {
		t.Fatalf("expected non-empty reference")
	}
	if results[0].Error != nil {
		t.Fatalf("expected nil error, got %v", results[0].Error)
	}
	if results[0].Source != src.Name() {
		t.Fatalf("expected %q source, got %v", src.Name(), results[0].Source)
	}
	if results[0].Value != "https://blog.example.com/test" {
		t.Fatalf("expected %q value, got %v", "https://blog.example.com/test", results[0].Value)
	}

	referenceURL, err := neturl.Parse(results[0].Reference)
	if err != nil {
		t.Fatalf("failed to parse result reference: %v", err)
	}

	if referenceURL.Path != searchPath {
		t.Fatalf("expected reference path %q, got %q", searchPath, referenceURL.Path)
	}

	referenceQuery := referenceURL.Query()
	if referenceQuery.Get("q") != searchQuery {
		t.Fatalf("expected reference q query parameter %q, got %q", searchQuery, referenceQuery.Get("q"))
	}

	if referenceQuery.Get("size") != "10000" {
		t.Fatalf("expected reference size query parameter %q, got %q", "10000", referenceQuery.Get("size"))
	}

}

func TestRunPaginatesWithoutAccumulatingSearchAfter(t *testing.T) {
	src := &Source{}
	src.AddApiKeys([]string{"test-key"})

	var requests int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != searchPath {
			t.Errorf("expected %q path, got %q path", searchPath, r.URL.Path)
			return
		}

		query := r.URL.Query()
		// Regardless of the page, there must never be more than one
		// search_after value: the previous implementation appended a new
		// search_after parameter on every iteration instead of replacing it.
		if got := query["search_after"]; len(got) > 1 {
			t.Errorf("expected at most one search_after value, got %d: %v", len(got), got)
			return
		}

		switch atomic.AddInt32(&requests, 1) {
		case 1:
			if query.Get("search_after") != "" {
				t.Errorf("expected empty search_after on first page, got %q", query.Get("search_after"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"results": [
					{"page": {"url": "https://blog.example.com/page1"}, "sort": [123, "abc"]}
				],
				"has_more": true
			}`))
		default:
			if query.Get("search_after") != "123,abc" {
				t.Errorf("expected search_after %q on second page, got %q", "123,abc", query.Get("search_after"))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{
				"results": [
					{"page": {"url": "https://blog.example.com/page2"}, "sort": [456, "def"]}
				],
				"has_more": false
			}`))
		}
	}))
	defer server.Close()

	src.searchURL = server.URL + searchPath
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, src.Name())
	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         src.Name(),
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create a rate limiter: %v", err)
	}
	defer multiRateLimiter.Stop()

	urlExtractor, err := extractor.NewRegexUrlExtractor("example.com")
	if err != nil {
		t.Fatalf("failed to create a URL extractor: %v", err)
	}

	sess := &session.Session{
		Client:           server.Client(),
		Extractor:        urlExtractor,
		MultiRateLimiter: multiRateLimiter,
	}

	var results []source.Result
	for result := range src.Run(ctx, "example.com", sess) {
		if result.Error != nil {
			t.Fatalf("expected nil error, got %v", result.Error)
		}
		results = append(results, result)
	}

	if atomic.LoadInt32(&requests) != 2 {
		t.Fatalf("expected 2 paginated requests, got %d", atomic.LoadInt32(&requests))
	}

	if len(results) != 2 {
		t.Fatalf("expected 2 results across pages, got %d", len(results))
	}

	values := map[string]bool{}
	for _, result := range results {
		values[result.Value] = true
	}
	for _, expected := range []string{"https://blog.example.com/page1", "https://blog.example.com/page2"} {
		if !values[expected] {
			t.Fatalf("expected result value %q to be present, got %v", expected, results)
		}
	}
}

func TestRunRejectsInvalidPagination(t *testing.T) {
	tests := []struct {
		name          string
		response      string
		expectedError string
		expectedURLs  int
	}{
		{
			name:          "has more without results",
			response:      `{"results":[],"has_more":true}`,
			expectedError: "has_more without results",
		},
		{
			name:          "total without results",
			response:      `{"results":[],"total":57,"has_more":false}`,
			expectedError: "counted 57 results but returned none",
		},
		{
			name:          "missing sort",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"}}],"has_more":true}`,
			expectedError: "expected at least 2 values",
			expectedURLs:  1,
		},
		{
			name:          "missing second sort value",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"},"sort":[123]}],"has_more":true}`,
			expectedError: "expected at least 2 values",
			expectedURLs:  1,
		},
		{
			name:          "invalid first sort value",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"},"sort":["123","cursor"]}],"has_more":true}`,
			expectedError: "first value must be a number",
			expectedURLs:  1,
		},
		{
			name:          "fractional first sort value",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"},"sort":[123.5,"cursor"]}],"has_more":true}`,
			expectedError: "first value must be a finite integer",
			expectedURLs:  1,
		},
		{
			name:          "invalid second sort value",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"},"sort":[123,456]}],"has_more":true}`,
			expectedError: "second value must be a string",
			expectedURLs:  1,
		},
		{
			name:          "empty second sort value",
			response:      `{"results":[{"page":{"url":"https://blog.example.com/test"},"sort":[123,""]}],"has_more":true}`,
			expectedError: "second value must not be empty",
			expectedURLs:  1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var requests atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				requests.Add(1)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(test.response))
			}))
			defer server.Close()

			src := &Source{searchURL: server.URL + searchPath}
			src.AddApiKeys([]string{"test-key"})
			sess := newTestSession(t, server.Client())

			var urls, errors int
			for result := range src.Run(context.WithValue(context.Background(), session.CtxSourceArg, src.Name()), "example.com", sess) {
				switch result.Type {
				case source.Url:
					urls++
				case source.Error:
					errors++
					if result.Error == nil || !strings.Contains(result.Error.Error(), test.expectedError) {
						t.Fatalf("error = %v, want error containing %q", result.Error, test.expectedError)
					}
				default:
					t.Fatalf("unexpected result type %d", result.Type)
				}
			}

			if requests.Load() != 1 {
				t.Fatalf("requests = %d, want 1", requests.Load())
			}
			if urls != test.expectedURLs {
				t.Fatalf("URL results = %d, want %d", urls, test.expectedURLs)
			}
			if errors != 1 {
				t.Fatalf("error results = %d, want 1", errors)
			}
			stats := src.Statistics()
			if stats.Results != test.expectedURLs || stats.Errors != 1 {
				t.Fatalf("statistics = {Results:%d Errors:%d}, want {Results:%d Errors:1}", stats.Results, stats.Errors, test.expectedURLs)
			}
		})
	}
}

func TestRunStopsOnRepeatedPage(t *testing.T) {
	// with a total of 2 the repeated page looks like the last one
	for _, total := range []int{2, 10} {
		t.Run(fmt.Sprintf("total %d", total), func(t *testing.T) {
			row := fmt.Sprintf(`{"results":[{"page":{"url":"https://example.com/"},"sort":[1,"id"]}],"total":%d,"has_more":false}`, total)
			var requests int
			client := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
				requests++
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(row))}, nil
			})}
			src := newTestSource()
			var last source.Result
			for result := range src.Run(context.WithValue(t.Context(), session.CtxSourceArg, src.Name()), "example.com", newTestSession(t, client)) {
				last = result
			}
			if last.Type != source.Error || requests != 2 {
				t.Fatalf("last result = %#v after %d requests, want an error after 2", last, requests)
			}
		})
	}
}

func TestRunBuildSearchURLErrorIsTyped(t *testing.T) {
	src := &Source{searchURL: "%"}
	src.AddApiKeys([]string{"test-key"})

	results := src.Run(context.WithValue(context.Background(), session.CtxSourceArg, src.Name()), "example.com", nil)
	result, ok := <-results
	if !ok {
		t.Fatal("expected an error result")
	}
	if result.Type != source.Error || result.Error == nil {
		t.Fatalf("result = %#v, want typed source error", result)
	}
	if _, ok := <-results; ok {
		t.Fatal("expected exactly one result")
	}
	if stats := src.Statistics(); stats.Errors != 1 {
		t.Fatalf("errors = %d, want 1", stats.Errors)
	}
}

func TestRunResponseErrorsAreTyped(t *testing.T) {
	tests := []struct {
		name      string
		transport roundTripFunc
	}{
		{
			name: "request error",
			transport: func(*http.Request) (*http.Response, error) {
				return nil, errors.New("request failed")
			},
		},
		{
			name: "unexpected status",
			transport: func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusTooManyRequests,
					Body:       io.NopCloser(strings.NewReader(`{}`)),
					Header:     make(http.Header),
				}, nil
			},
		},
		{
			name: "decode error",
			transport: func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader("not-json")),
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			src := &Source{searchURL: "https://example.invalid" + searchPath}
			src.AddApiKeys([]string{"test-key"})
			sess := newTestSession(t, &http.Client{Transport: test.transport})

			results := src.Run(context.WithValue(context.Background(), session.CtxSourceArg, src.Name()), "example.com", sess)
			result, ok := <-results
			if !ok {
				t.Fatal("expected an error result")
			}
			if result.Type != source.Error || result.Error == nil {
				t.Fatalf("result = %#v, want typed source error", result)
			}
			if _, ok := <-results; ok {
				t.Fatal("expected exactly one result")
			}
			if stats := src.Statistics(); stats.Errors != 1 {
				t.Fatalf("errors = %d, want 1", stats.Errors)
			}
		})
	}
}

// fakeSearch answers like urlscan: a page has at most pageLimit results whatever
// size asks for, and has_more only tells whether there are more than 10,000.
type fakeSearch struct {
	results   []string
	pageLimit int
	total     int
	hasMore   bool
	// limited answers the request with this number with 429 and the headers
	limited map[int]http.Header

	requests int
	headers  []http.Header
}

func (f *fakeSearch) RoundTrip(req *http.Request) (*http.Response, error) {
	f.requests++
	f.headers = append(f.headers, req.Header.Clone())
	if header, ok := f.limited[f.requests]; ok {
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: header, Body: io.NopCloser(strings.NewReader("{}")), Request: req}, nil
	}

	start := 0
	if after := req.URL.Query().Get("search_after"); after != "" {
		if _, err := fmt.Sscanf(after, "%d,", &start); err != nil {
			return nil, err
		}
	}
	end := min(start+f.pageLimit, len(f.results))
	rows := make([]string, 0, f.pageLimit)
	for n, result := range f.results[start:end] {
		rows = append(rows, fmt.Sprintf(`{%s,"sort":[%d,"id"]}`, result, start+n+1))
	}
	body := fmt.Sprintf(`{"results":[%s],"total":%d,"has_more":%t}`, strings.Join(rows, ","), f.total, f.hasMore)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(body)), Request: req}, nil
}

func (f *fakeSearch) run(t *testing.T, src *Source) (urls []string, errs []error) {
	t.Helper()
	ctx := context.WithValue(t.Context(), session.CtxSourceArg, src.Name())
	for result := range src.Run(ctx, "example.com", newTestSession(t, &http.Client{Transport: f})) {
		if result.Type == source.Error {
			errs = append(errs, result.Error)
			continue
		}
		urls = append(urls, result.Value)
	}
	return urls, errs
}

// numbered returns count results and the URLs they hold.
func numbered(count int) (results, urls []string) {
	for i := range count {
		url := fmt.Sprintf("https://example.com/%d", i)
		results = append(results, fmt.Sprintf(`"task":{"url":%q},"page":{"url":%q}`, url, url))
		urls = append(urls, url)
	}
	return results, urls
}

func TestRunReadsEveryPage(t *testing.T) {
	results, want := numbered(25)
	tests := []struct {
		name     string
		total    int
		hasMore  bool
		requests int
	}{
		{name: "has_more is false although more pages follow", total: 25, requests: 3},
		{name: "a result set above the exact count ends with an empty page", total: 10, hasMore: true, requests: 4},
		{name: "fewer results than counted end with an empty page", total: 30, requests: 4},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			search := &fakeSearch{results: results, pageLimit: 10, total: test.total, hasMore: test.hasMore}
			urls, errs := search.run(t, newTestSource())
			if len(errs) != 0 {
				t.Fatalf("errors = %v, want none", errs)
			}
			if !slices.Equal(urls, want) {
				t.Fatalf("URLs = %v, want %v", urls, want)
			}
			if search.requests != test.requests {
				t.Fatalf("requests = %d, want %d", search.requests, test.requests)
			}
		})
	}
}

func TestRunReturnsSubmittedURL(t *testing.T) {
	search := &fakeSearch{pageLimit: 10, total: 3, results: []string{
		`"task":{"url":"http://example.com/old"},"page":{"url":"https://www.example.com/new"}`,
		`"task":{"url":"https://example.com/left"},"page":{"url":"https://other.test/"}`,
		`"task":{"url":"https://example.com/same"},"page":{"url":"https://example.com/same"}`,
	}}
	urls, errs := search.run(t, newTestSource())
	if len(errs) != 0 {
		t.Fatalf("errors = %v, want none", errs)
	}
	want := []string{"https://www.example.com/new", "http://example.com/old", "https://example.com/left", "https://example.com/same"}
	if !slices.Equal(urls, want) {
		t.Fatalf("URLs = %v, want %v", urls, want)
	}
}

func TestRunRequestHeaders(t *testing.T) {
	results, _ := numbered(1)
	search := &fakeSearch{results: results, pageLimit: 10, total: 1}
	if urls, errs := search.run(t, newTestSource()); len(urls) != 1 || len(errs) != 0 {
		t.Fatalf("URLs = %v, errors = %v, want one URL", urls, errs)
	}
	header := search.headers[0]
	if got := header.Get("API-Key"); got != "test-key" {
		t.Errorf("API-Key = %q, want %q", got, "test-key")
	}
	if got := header.Get("User-Agent"); got != userAgent {
		t.Errorf("User-Agent = %q, want %q", got, userAgent)
	}
}

func TestRunSkipsWithoutKey(t *testing.T) {
	if !(&Source{}).NeedsKey() {
		t.Error("the source works without a key, want it to need one")
	}
	for _, keys := range [][]string{nil, {""}} {
		t.Run(fmt.Sprintf("keys %q", keys), func(t *testing.T) {
			results, _ := numbered(1)
			search := &fakeSearch{results: results, pageLimit: 10, total: 1}
			src := &Source{}
			src.AddApiKeys(keys)
			if urls, errs := search.run(t, src); len(urls) != 0 || len(errs) != 0 {
				t.Fatalf("URLs = %v, errors = %v, want none", urls, errs)
			}
			if search.requests != 0 {
				t.Fatalf("requests = %d, want 0", search.requests)
			}
		})
	}
}

func TestRunRateLimit(t *testing.T) {
	results, want := numbered(20)
	limit := func(window, resetAfter string) http.Header {
		return http.Header{"X-Rate-Limit-Window": {window}, "X-Rate-Limit-Reset-After": {resetAfter}}
	}

	t.Run("waits for the limit per minute", func(t *testing.T) {
		search := &fakeSearch{results: results, pageLimit: 10, total: 20, limited: map[int]http.Header{2: limit("minute", "0")}}
		urls, errs := search.run(t, newTestSource())
		if len(errs) != 0 || !slices.Equal(urls, want) {
			t.Fatalf("URLs = %v, errors = %v, want all URLs", urls, errs)
		}
		if search.requests != 3 {
			t.Fatalf("requests = %d, want 3", search.requests)
		}
	})

	t.Run("reports the limit per hour and keeps the results", func(t *testing.T) {
		search := &fakeSearch{results: results, pageLimit: 10, total: 20, limited: map[int]http.Header{2: limit("hour", "1951")}}
		urls, errs := search.run(t, newTestSource())
		if !slices.Equal(urls, want[:10]) {
			t.Fatalf("URLs = %v, want those of the first page", urls)
		}
		if len(errs) != 1 || !strings.Contains(errs[0].Error(), "limit per hour reached, it resets in 32m31s") {
			t.Fatalf("errors = %v, want the limit per hour", errs)
		}
		if search.requests != 2 {
			t.Fatalf("requests = %d, want 2", search.requests)
		}
	})

	t.Run("does not ask again before the limit per hour resets", func(t *testing.T) {
		search := &fakeSearch{results: results, pageLimit: 20, total: 20, limited: map[int]http.Header{1: limit("hour", "1951")}}
		src := newTestSource()
		for range 2 {
			if urls, errs := search.run(t, src); len(urls) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "limit per hour reached") {
				t.Fatalf("URLs = %v, errors = %v, want only the limit per hour", urls, errs)
			}
		}
		if search.requests != 1 {
			t.Fatalf("requests = %d, want 1", search.requests)
		}

		src.AddApiKeys([]string{"other-key"})
		if urls, errs := search.run(t, src); len(errs) != 0 || !slices.Equal(urls, want) {
			t.Fatalf("URLs = %v, errors = %v, want all URLs with a key that has no limit", urls, errs)
		}

		src.AddApiKeys([]string{"test-key"})
		src.limits.Store("test-key", rateLimit{window: "hour", reset: time.Now()})
		if urls, errs := search.run(t, src); len(errs) != 0 || !slices.Equal(urls, want) {
			t.Fatalf("URLs = %v, errors = %v, want all URLs after the reset", urls, errs)
		}
	})

	t.Run("does not trust a negative reset", func(t *testing.T) {
		search := &fakeSearch{results: results, pageLimit: 10, total: 20, limited: map[int]http.Header{1: limit("minute", "-5")}}
		urls, errs := search.run(t, newTestSource())
		if len(urls) != 0 || len(errs) != 1 || search.requests != 1 {
			t.Fatalf("URLs = %v, errors = %v after %d requests, want an error after 1", urls, errs, search.requests)
		}
	})

	t.Run("gives up when the limit per minute stays", func(t *testing.T) {
		limited := map[int]http.Header{}
		for n := range 10 {
			limited[n+1] = limit("minute", "0")
		}
		search := &fakeSearch{results: results, pageLimit: 10, total: 20, limited: limited}
		urls, errs := search.run(t, newTestSource())
		if len(urls) != 0 || len(errs) != 1 || !strings.Contains(errs[0].Error(), "limit per minute reached") {
			t.Fatalf("URLs = %v, errors = %v, want only the limit per minute", urls, errs)
		}
		if search.requests != maxAttempts {
			t.Fatalf("requests = %d, want %d", search.requests, maxAttempts)
		}
	})

	t.Run("stops waiting when the context ends", func(t *testing.T) {
		search := &fakeSearch{results: results, pageLimit: 10, total: 20, limited: map[int]http.Header{1: limit("minute", "50")}}
		src := newTestSource()
		ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), session.CtxSourceArg, src.Name()), 50*time.Millisecond)
		defer cancel()
		var errs []error
		for result := range src.Run(ctx, "example.com", newTestSession(t, &http.Client{Transport: search})) {
			errs = append(errs, result.Error)
		}
		if len(errs) != 1 || !errors.Is(errs[0], context.DeadlineExceeded) {
			t.Fatalf("errors = %v, want the end of the context", errs)
		}
	})
}

func TestBuildSearchAfter(t *testing.T) {
	tests := []struct {
		name      string
		sort      []interface{}
		expected  string
		shouldErr bool
	}{
		{
			name:     "valid values",
			sort:     []interface{}{float64(123), "abc"},
			expected: "123,abc",
		},
		{
			name:     "zero numeric value",
			sort:     []interface{}{float64(0), "abc"},
			expected: "0,abc",
		},
		{
			name:     "millisecond timestamp",
			sort:     []interface{}{float64(1788196934056), "cursor"},
			expected: "1788196934056,cursor",
		},
		{
			name:      "missing sort values",
			sort:      nil,
			shouldErr: true,
		},
		{
			name:      "missing second value",
			sort:      []interface{}{float64(123)},
			shouldErr: true,
		},
		{
			name:      "invalid first value type",
			sort:      []interface{}{"123", "abc"},
			shouldErr: true,
		},
		{
			name:      "invalid second value type",
			sort:      []interface{}{float64(123), 456},
			shouldErr: true,
		},
		{
			name:      "empty second value",
			sort:      []interface{}{float64(123), ""},
			shouldErr: true,
		},
		{
			name:      "fractional first value",
			sort:      []interface{}{123.5, "abc"},
			shouldErr: true,
		},
		{
			name:      "positive infinite first value",
			sort:      []interface{}{math.Inf(1), "abc"},
			shouldErr: true,
		},
		{
			name:      "negative infinite first value",
			sort:      []interface{}{math.Inf(-1), "abc"},
			shouldErr: true,
		},
		{
			name:      "NaN first value",
			sort:      []interface{}{math.NaN(), "abc"},
			shouldErr: true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value, err := buildSearchAfter(Result{Sort: test.sort})

			if test.shouldErr {
				if err == nil {
					t.Fatalf("expected an error, got nil")
				}
				return
			}

			if err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}

			if value != test.expected {
				t.Fatalf("expected %q, got %q", test.expected, value)
			}
		})
	}
}

func newTestSource() *Source {
	src := &Source{}
	src.AddApiKeys([]string{"test-key"})
	return src
}

func newTestSession(t *testing.T, client *http.Client) *session.Session {
	t.Helper()

	ctx := context.WithValue(context.Background(), session.CtxSourceArg, "urlscan")
	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         "urlscan",
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create a rate limiter: %v", err)
	}
	t.Cleanup(func() {
		multiRateLimiter.Stop()
	})

	urlExtractor, err := extractor.NewRegexUrlExtractor("example.com")
	if err != nil {
		t.Fatalf("failed to create a URL extractor: %v", err)
	}

	return &session.Session{
		Client:           client,
		Extractor:        urlExtractor,
		MultiRateLimiter: multiRateLimiter,
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
