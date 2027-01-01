package alienvault

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestRunReturnsTypedErrors(t *testing.T) {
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
			ctx := context.WithValue(context.Background(), session.CtxSourceArg, "alienvault")
			multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
				Key:         "alienvault",
				IsUnlimited: true,
				MaxCount:    math.MaxUint32,
				Duration:    time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer multiRateLimiter.Stop()

			src := &Source{}

			src.AddApiKeys([]string{testKey})

			sess := &session.Session{
				Client:           &http.Client{Transport: test.transport},
				MultiRateLimiter: multiRateLimiter,
			}

			results := src.Run(ctx, "example.com", sess)
			result, ok := <-results
			if !ok {
				t.Fatal("expected an error result")
			}
			if result.Type != source.Error || result.Error == nil {
				t.Fatalf("result = %#v, want typed source error", result)
			}
			if result.Source != src.Name() {
				t.Fatalf("source = %q, want %q", result.Source, src.Name())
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

const testKey = "otx-key"

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRunSendsAPIKey(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		keys []string
		want string
	}{
		{name: "with key", keys: []string{testKey}, want: testKey},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ctx := context.WithValue(context.Background(), session.CtxSourceArg, "alienvault")
			multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
				Key:         "alienvault",
				IsUnlimited: true,
				MaxCount:    math.MaxUint32,
				Duration:    time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer multiRateLimiter.Stop()

			var got string
			src := &Source{}
			src.AddApiKeys(test.keys)
			sess := &session.Session{
				Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
					got = req.Header.Get("X-OTX-API-KEY")
					return &http.Response{
						StatusCode: http.StatusOK,
						Body:       io.NopCloser(strings.NewReader(`{"url_list":[],"has_next":false}`)),
						Header:     make(http.Header),
					}, nil
				})},
				MultiRateLimiter: multiRateLimiter,
			}

			for range src.Run(ctx, "example.com", sess) {
			}
			if got != test.want {
				t.Fatalf("X-OTX-API-KEY = %q, want %q", got, test.want)
			}
		})
	}
}

func TestRunRequestsFullPages(t *testing.T) {
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, "alienvault")
	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         "alienvault",
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer multiRateLimiter.Stop()

	var limit string

	src := &Source{}
	src.AddApiKeys([]string{testKey})

	sess := &session.Session{
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			limit = req.URL.Query().Get("limit")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{"url_list":[],"has_next":false}`)),
				Header:     make(http.Header),
			}, nil
		})},
		MultiRateLimiter: multiRateLimiter,
	}

	for range src.Run(ctx, "example.com", sess) {
	}
	if limit != "500" {
		t.Fatalf("limit = %q, want 500", limit)
	}
}

// OTX answers 403 "Authentication required" to a request without a key.
func TestRequiresKey(t *testing.T) {
	t.Parallel()

	src := new(Source)
	if got := src.KeyRequirement(); got != source.RequiredKey {
		t.Fatalf("KeyRequirement = %v, want RequiredKey", got)
	}
}

var errUnexpectedRequest = errors.New("unexpected request")

func TestRunSkipsWithoutKey(t *testing.T) {
	t.Parallel()

	ctx := context.WithValue(context.Background(), session.CtxSourceArg, "alienvault")

	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         "alienvault",
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer multiRateLimiter.Stop()

	requests := 0
	transport := roundTripFunc(func(*http.Request) (*http.Response, error) {
		requests++

		return nil, errUnexpectedRequest
	})
	client := new(http.Client)
	client.Transport = transport

	sess := new(session.Session)
	sess.Client = client
	sess.MultiRateLimiter = multiRateLimiter

	for result := range new(Source).Run(ctx, "example.com", sess) {
		t.Fatalf("unexpected result %#v", result)
	}

	if requests != 0 {
		t.Fatalf("requests = %d, want 0", requests)
	}
}

func newPaginationTestSession(t *testing.T, query string) *session.Session {
	t.Helper()
	rl, err := ratelimit.NewMultiLimiter(context.Background(), &ratelimit.Options{
		Key:         "alienvault",
		IsUnlimited: true,
		MaxCount:    1000,
		Duration:    time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := session.NewSession(query, "", rl, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sess.Close)
	return sess
}

func TestRunStopsOnEmptyPageWithHasNext(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_, _ = w.Write([]byte(`{"url_list":[{"url":"https://example.com/a"}],"has_next":true}`))
			return
		}
		if n >= 5 {
			t.Errorf("pagination did not stop after empty page with has_next=true (hit %d)", n)
			_, _ = w.Write([]byte(`{"url_list":[],"has_next":false}`))
			return
		}
		_, _ = w.Write([]byte(`{"url_list":[],"has_next":true}`))
	}))
	defer srv.Close()

	src := &Source{baseURL: srv.URL, apiKeys: []string{"test-key"}}
	sess := newPaginationTestSession(t, "example.com")
	var got []string
	for res := range src.Run(context.WithValue(context.Background(), session.CtxSourceArg, "alienvault"), "example.com", sess) {
		if res.Error != nil {
			t.Fatalf("unexpected error: %v", res.Error)
		}
		got = append(got, res.Value)
	}
	if len(got) != 1 || got[0] != "https://example.com/a" {
		t.Fatalf("got %v, want [https://example.com/a]", got)
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 requests (stop on empty page), got %d", hits.Load())
	}
}

func TestRunEscapesDomainInPath(t *testing.T) {
	var gotEscapedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotEscapedPath = r.URL.EscapedPath()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"url_list":[],"has_next":false}`))
	}))
	defer srv.Close()

	src := &Source{baseURL: srv.URL, apiKeys: []string{"test-key"}}
	sess := newPaginationTestSession(t, "example.com")
	for range src.Run(context.WithValue(context.Background(), session.CtxSourceArg, "alienvault"), "a?b=1#frag", sess) {
	}
	if !strings.Contains(gotEscapedPath, "a%3Fb=1%23frag") {
		t.Fatalf("expected escaped domain path segment, got %q", gotEscapedPath)
	}
}
