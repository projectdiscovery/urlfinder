package alienvault

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/session"
)

func newTestSession(t *testing.T, query string) *session.Session {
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
	sess := newTestSession(t, "example.com")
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
	sess := newTestSession(t, "example.com")
	for range src.Run(context.WithValue(context.Background(), session.CtxSourceArg, "alienvault"), "a?b=1#frag", sess) {
	}
	if !strings.Contains(gotEscapedPath, "a%3Fb=1%23frag") {
		t.Fatalf("expected escaped domain path segment, got %q", gotEscapedPath)
	}
}
