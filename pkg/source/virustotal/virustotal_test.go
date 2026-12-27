package virustotal

import (
	"context"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestRunRedactsAPIKeyInErrors(t *testing.T) {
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
			name: "non-200 response",
			transport: func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Body:       io.NopCloser(strings.NewReader("not-json")),
					Header:     make(http.Header),
				}, nil
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := context.WithValue(context.Background(), session.CtxSourceArg, "virustotal")
			multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
				Key:         "virustotal",
				IsUnlimited: true,
				MaxCount:    math.MaxUint32,
				Duration:    time.Millisecond,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer multiRateLimiter.Stop()

			src := &Source{}
			src.AddApiKeys([]string{"secret-key"})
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
			if strings.Contains(result.Error.Error(), "secret-key") {
				t.Fatalf("API key leaked: %v", result.Error)
			}
			want := "request failed"
			if test.name == "non-200 response" {
				want = "unexpected status code 403"
			}
			if !strings.Contains(result.Error.Error(), want) {
				t.Fatalf("lost failure reason: %v", result.Error)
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

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestRunEncodesQueryParameters(t *testing.T) {
	ctx := context.WithValue(context.Background(), session.CtxSourceArg, "virustotal")
	multiRateLimiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         "virustotal",
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer multiRateLimiter.Stop()

	var gotKey, gotDomain string
	sess := &session.Session{
		Client: &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			q := req.URL.Query()
			gotKey = q.Get("apikey")
			gotDomain = q.Get("domain")
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(strings.NewReader(`{}`)),
				Header:     make(http.Header),
			}, nil
		})},
		MultiRateLimiter: multiRateLimiter,
	}

	src := &Source{}
	src.AddApiKeys([]string{"k+1&extra=2"})
	for range src.Run(ctx, "example.com&other=1#frag", sess) {
	}
	if gotKey != "k+1&extra=2" || gotDomain != "example.com&other=1#frag" {
		t.Fatalf("query params = (apikey=%q, domain=%q), want preserved values", gotKey, gotDomain)
	}
}
