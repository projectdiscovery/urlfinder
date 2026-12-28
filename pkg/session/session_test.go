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
