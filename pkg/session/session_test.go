package session

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/ratelimit"
)

func TestRedirectKeepsKeyHeaderOnSameHost(t *testing.T) {
	var got string
	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/start" {
			to := server.URL + "/end"
			if strings.HasPrefix(r.Host, "localhost") {
				to = r.URL.Query().Get("to")
			}
			http.Redirect(w, r, to, http.StatusFound)
			return
		}
		got = r.Header.Get("X-Api-Key")
	}))
	defer server.Close()

	_, port, _ := net.SplitHostPort(server.Listener.Addr().String())
	for _, target := range []string{server.URL, "http://localhost:" + port} {
		got = ""
		// the redirect goes to the same host spelled in upper case
		get(t, target+"/start?to="+url.QueryEscape("http://LOCALHOST:"+port+"/end"))
		if got != "secret" {
			t.Fatalf("key header on same-host redirect from %s = %q, want it kept", target, got)
		}
	}
}

func TestRedirectDropsKeyHeaderOnOtherHost(t *testing.T) {
	var got, userAgent string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("X-Api-Key")
		userAgent = r.Header.Get("User-Agent")
	}))
	defer other.Close()
	_, port, _ := net.SplitHostPort(other.Listener.Addr().String())
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// localhost and 127.0.0.1 reach the same listener but are different hosts
		http.Redirect(w, r, "http://localhost:"+port, http.StatusFound)
	}))
	defer origin.Close()

	get(t, origin.URL)
	if got != "" {
		t.Fatalf("key header reached the redirect target on another host: %q", got)
	}
	if userAgent == "" {
		t.Fatal("session headers should still be sent after a cross-host redirect")
	}
}

func get(t *testing.T, getURL string) {
	t.Helper()
	ctx := context.WithValue(context.Background(), CtxSourceArg, "test")
	limiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
		Key:         "test",
		IsUnlimited: true,
		MaxCount:    math.MaxUint32,
		Duration:    time.Millisecond,
	})
	if err != nil {
		t.Fatalf("failed to create a rate limiter: %v", err)
	}
	t.Cleanup(func() { limiter.Stop() })
	sess, err := NewSession("example.com", "", limiter, 5)
	if err != nil {
		t.Fatalf("failed to create a session: %v", err)
	}
	resp, err := sess.Get(ctx, getURL, "", map[string]string{"X-Api-Key": "secret"})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	sess.DiscardHTTPResponse(resp)
}

func newTestSession(t *testing.T) (*Session, context.Context) {
	t.Helper()
	ctx := context.Background()
	limiter, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{Key: "test", IsUnlimited: true})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := NewSession("example.com", "", limiter, 5)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(sess.Close)
	return sess, context.WithValue(ctx, CtxSourceArg, "test")
}

func TestSessionVerifiesCertificates(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("https://example.com/secret"))
	}))
	defer srv.Close()

	sess, ctx := newTestSession(t)
	resp, err := sess.SimpleGet(ctx, srv.URL)
	if err == nil {
		sess.DiscardHTTPResponse(resp)
		t.Fatal("request to a server with an untrusted certificate succeeded")
	}
	var verifyErr *tls.CertificateVerificationError
	if !errors.As(err, &verifyErr) {
		t.Fatalf("expected a certificate verification error, got %v", err)
	}
}

func TestSessionPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	sess, ctx := newTestSession(t)
	resp, err := sess.SimpleGet(ctx, srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	sess.DiscardHTTPResponse(resp)
}

type logRecorder struct{ strings.Builder }

func (r *logRecorder) Write(data []byte, _ levels.Level) { _, _ = r.Builder.Write(data) }

func recordLogs(t *testing.T) *logRecorder {
	t.Helper()
	recorder := &logRecorder{}
	gologger.DefaultLogger.SetWriter(recorder)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})
	return recorder
}

func TestInvalidProxyWarningOmitsCredentials(t *testing.T) {
	for _, proxy := range []string{"http://user:password@example.com:invalid", "http://user:password%zz@example.com"} {
		t.Run(proxy, func(t *testing.T) {
			logs := recordLogs(t)
			sess, err := NewSession("example.com", proxy, nil, 5)
			if err != nil {
				t.Fatal(err)
			}
			defer sess.Client.CloseIdleConnections()
			if !strings.Contains(logs.String(), "Invalid proxy provided") {
				t.Fatalf("missing warning: %s", logs.String())
			}
			if strings.Contains(logs.String(), "password") || strings.Contains(logs.String(), "user") {
				t.Fatalf("proxy credentials leaked: %s", logs.String())
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestRequestErrorsRedactAPIKey(t *testing.T) {
	failure := errors.New("connection failed")
	for _, transportFailure := range []bool{true, false} {
		for _, query := range []string{"apikey=secret&domain=example.com", "domain=example.com&apikey=secret%2Bkey&apikey=secondsecret", "apikey=secret;key&domain=example.com"} {
			t.Run(fmt.Sprintf("transport=%v/%s", transportFailure, query), func(t *testing.T) {
				logs := recordLogs(t)
				sess, ctx := newTestSession(t)
				sess.Client.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
					if req.URL.RawQuery != query {
						t.Fatalf("request query changed: %s", req.URL.RawQuery)
					}
					if transportFailure {
						return nil, failure
					}
					return &http.Response{StatusCode: http.StatusForbidden, Body: io.NopCloser(strings.NewReader("denied")), Header: make(http.Header)}, nil
				})
				resp, err := sess.SimpleGet(ctx, "https://example.com/report?"+query)
				sess.DiscardHTTPResponse(resp)
				if err == nil {
					t.Fatal("expected request error")
				}
				if transportFailure && !errors.Is(err, failure) {
					t.Fatalf("lost transport error: %v", err)
				}
				want := "unexpected status code 403"
				if transportFailure {
					want = failure.Error()
				}
				if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "example.com/report") {
					t.Fatalf("lost failure context: %v", err)
				}
				if strings.Contains(err.Error()+logs.String(), "secret") {
					t.Fatalf("API key leaked: %v %s", err, logs.String())
				}
			})
		}
	}
}

func TestMalformedRequestErrorRedactsAPIKey(t *testing.T) {
	sess, ctx := newTestSession(t)
	_, err := sess.SimpleGet(ctx, "https://example.com:invalid/report?apikey=secret")
	if err == nil || !strings.Contains(err.Error(), "invalid port") {
		t.Fatalf("expected invalid port error, got %v", err)
	}
	if strings.Contains(err.Error(), "secret") {
		t.Fatalf("API key leaked: %v", err)
	}
}

type failingReadCloser struct {
	err    error
	closed bool
}

func (f *failingReadCloser) Read([]byte) (int, error) { return 0, f.err }
func (f *failingReadCloser) Close() error             { f.closed = true; return nil }

func TestDiscardHTTPResponseClosesBodyOnReadErrorAndNilBody(t *testing.T) {
	sess, _ := newTestSession(t)
	sess.DiscardHTTPResponse(nil)
	sess.DiscardHTTPResponse(&http.Response{})

	body := &failingReadCloser{err: errors.New("read failed")}
	sess.DiscardHTTPResponse(&http.Response{Body: body})
	if !body.closed {
		t.Fatal("response body was not closed after drain read error")
	}
}

// getTLS makes the same request through a session that trusts the fixture's
// certificate, so a TLS origin can be the start of the redirect chain.
func getTLS(t *testing.T, sess *Session, ctx context.Context, getURL string) {
	t.Helper()
	sess.Client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	resp, err := sess.Get(ctx, getURL, "", map[string]string{"X-Api-Key": "secret"})
	if err != nil {
		t.Fatalf("request failed: %v", err)
	}
	sess.DiscardHTTPResponse(resp)
}

// downgradeChain serves a TLS origin that redirects to a plain server on the
// same host, with plainHops servers in between, and records what the last one
// received.
func downgradeChain(t *testing.T, plainHops int) (string, func() (string, string)) {
	t.Helper()

	var key, agent string
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-Api-Key")
		agent = r.Header.Get("User-Agent")
	}))
	t.Cleanup(destination.Close)

	next := destination.URL
	for i := 0; i < plainHops; i++ {
		target := next
		middle := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target, http.StatusFound)
		}))
		t.Cleanup(middle.Close)
		next = middle.URL
	}

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, next, http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	return origin.URL, func() (string, string) { return key, agent }
}

// A hop that leaves TLS keeps the host and loses the protection, so the headers
// this session set do not follow it, while a header that carries no secret does.
func TestRedirectDropsKeyHeaderOnDowngrade(t *testing.T) {
	url, seen := downgradeChain(t, 0)
	sess, ctx := newTestSession(t)
	getTLS(t, sess, ctx, url)

	key, agent := seen()
	if key != "" {
		t.Fatalf("key header was sent in clear after the downgrade: %q", key)
	}
	if agent == "" {
		t.Fatal("session headers should still be sent after a downgrade")
	}
}

// The rule holds for the rest of the chain: a second hop that comes from a plain
// connection does not make the header safe to send again.
func TestRedirectDropsKeyHeaderForTheRestOfTheChain(t *testing.T) {
	url, seen := downgradeChain(t, 1)
	sess, ctx := newTestSession(t)
	getTLS(t, sess, ctx, url)

	if key, _ := seen(); key != "" {
		t.Fatalf("key header came back on the second plain hop: %q", key)
	}
}

// The control: a redirect that stays on TLS keeps the header, so the rule is
// about the downgrade and not about redirects in general.
func TestRedirectKeepsKeyHeaderOnTLS(t *testing.T) {
	var key string
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-Api-Key")
	}))
	defer destination.Close()
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer origin.Close()

	sess, ctx := newTestSession(t)
	getTLS(t, sess, ctx, origin.URL)

	if key != "secret" {
		t.Fatalf("key header on a TLS hop = %q, want it kept", key)
	}
}

// The rule holds for the rest of the chain: once a redirect has been through
// plain http, a later hop that is back on TLS does not make the header safe to
// attach again, because the plaintext response chose where the chain went.
func TestRedirectDropsKeyHeaderAfterTheChainReturnsToTLS(t *testing.T) {
	var key string
	destination := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key = r.Header.Get("X-Api-Key")
	}))
	defer destination.Close()

	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL, http.StatusFound)
	}))
	defer plain.Close()

	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, plain.URL, http.StatusFound)
	}))
	defer origin.Close()

	sess, ctx := newTestSession(t)
	getTLS(t, sess, ctx, origin.URL)

	if key != "" {
		t.Fatalf("key header came back on the TLS hop after a plaintext one: %q", key)
	}
}

// A Location can carry credentials as userinfo, and net/http turns them into an
// Authorization header of its own before the transport runs, so a hop that
// leaves the host or the scheme must clear them too. The TLS-to-TLS cross-host
// case is there so a rule that only fires on a downgrade cannot pass.
func TestRedirectDropsLocationUserinfo(t *testing.T) {
	cases := []struct {
		name           string
		tlsDestination bool
		location       func(destinationURL string) string
	}{
		{
			name:     "downgrade",
			location: func(u string) string { return u },
		},
		{
			name:     "other host over plain http",
			location: func(u string) string { return otherHostURL(u, "http") },
		},
		{
			name:           "other host over tls",
			tlsDestination: true,
			location:       func(u string) string { return otherHostURL(u, "https") },
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			var hit bool
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hit = true
				got = r.Header.Get("Authorization")
			})

			var destinationURL string
			if tc.tlsDestination {
				destination := httptest.NewTLSServer(handler)
				defer destination.Close()
				destinationURL = destination.URL
			} else {
				destination := httptest.NewServer(handler)
				defer destination.Close()
				destinationURL = destination.URL
			}

			u, err := url.Parse(tc.location(destinationURL))
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			u.User = url.UserPassword("locuser", "locpass")

			origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, u.String(), http.StatusFound)
			}))
			defer origin.Close()

			sess, ctx := newTestSession(t)
			getTLS(t, sess, ctx, origin.URL)

			if !hit {
				t.Fatal("the hop was never followed")
			}
			if got != "" {
				t.Fatalf("Location userinfo became an Authorization header in clear: %q", got)
			}
		})
	}
}

// otherHostURL is u on the same port under localhost, which is a different host
// from the 127.0.0.1 an httptest server listens on.
func otherHostURL(u, scheme string) string {
	rest := strings.TrimPrefix(strings.TrimPrefix(u, "https://"), "http://")
	host, port, err := net.SplitHostPort(rest)
	if err != nil || host == "" {
		return u
	}
	return scheme + "://" + net.JoinHostPort("localhost", port)
}

type cancelledLimiter struct{}

func (cancelledLimiter) Wait(context.Context, string) error { return context.Canceled }

type closeRecorder struct {
	io.Reader
	closed bool
}

func (c *closeRecorder) Close() error {
	c.closed = true
	return nil
}

func TestHTTPRequestClosesBodyWhenLimiterFails(t *testing.T) {
	ctx := context.WithValue(t.Context(), CtxSourceArg, "test")
	sess := &Session{Client: http.DefaultClient, RequestLimiter: cancelledLimiter{}}
	body := &closeRecorder{Reader: strings.NewReader("data")}
	resp, err := sess.SimplePost(ctx, "http://127.0.0.1", "text/plain", body)
	sess.DiscardHTTPResponse(resp)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("error = %v, want %v", err, context.Canceled)
	}
	if !body.closed {
		t.Error("the request body is still open")
	}
}
