package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

// requestSource sends one request for each input
type requestSource struct {
	source.Source
	url string
}

func (s *requestSource) Name() string { return "request" }

func (s *requestSource) KeyRequirement() source.KeyRequirement { return source.NoKey }

func (s *requestSource) NeedsKey() bool { return false }

func (s *requestSource) Run(ctx context.Context, _ string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	go func() {
		defer close(results)
		resp, err := sess.SimpleGet(ctx, s.url)
		sess.DiscardHTTPResponse(resp)
		if err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		}
	}()
	return results
}

func TestRateLimitsHoldForAllInputs(t *testing.T) {
	for _, tt := range []struct {
		name   string
		limit  func(*Options) error
		window time.Duration
	}{
		{"-rls", func(options *Options) error { return options.RateLimits.Set("request=2/500ms") }, 500 * time.Millisecond},
		{"-rl", func(options *Options) error { options.RateLimit = 2; return nil }, time.Second},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var requests []time.Time
			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				requests = append(requests, time.Now())
			}))
			defer server.Close()
			src := &requestSource{url: server.URL}
			agent.AllSources[src.Name()] = src
			t.Cleanup(func() { delete(agent.AllSources, src.Name()) })

			providerConfig := filepath.Join(t.TempDir(), "provider-config.yaml")
			if err := os.WriteFile(providerConfig, []byte("{}\n"), 0600); err != nil {
				t.Fatal(err)
			}
			options := &Options{
				URLs:               []string{"a.com", "b.com", "c.com"},
				Sources:            []string{src.Name()},
				Timeout:            5,
				MaxEnumerationTime: 1,
				ProviderConfig:     providerConfig,
				NoScope:            true,
			}
			if err := tt.limit(options); err != nil {
				t.Fatal(err)
			}
			start := time.Now()
			runner, err := NewRunner(options)
			if err != nil {
				t.Fatal(err)
			}
			if err := runner.RunEnumerationWithCtx(t.Context()); err != nil {
				t.Fatal(err)
			}
			if len(requests) != 3 {
				t.Fatalf("sent %d requests, want 3", len(requests))
			}
			if waited := requests[2].Sub(start); waited < tt.window {
				t.Errorf("sent the third request after %s with a limit of 2", waited)
			}
		})
	}
}
