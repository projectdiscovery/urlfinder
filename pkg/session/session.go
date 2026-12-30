package session

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/corpix/uarand"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/extractor"

	"github.com/projectdiscovery/gologger"
)

// Session is the option passed to the source, an option is created
// uniquely for each source.
type Session struct {
	//UrlExtractor
	Extractor extractor.UrlExtractor
	// Client is the current http client
	Client           *http.Client
	MultiRateLimiter *ratelimit.MultiLimiter
	// RequestLimiter, when set, limits the requests instead of MultiRateLimiter.
	// Other sessions can share it, so Close leaves it alone.
	RequestLimiter RequestLimiter
	// DateRange is honored only by sources that implement source.DateRangeSource
	DateRange DateRange
	// PathPrefix, when set, limits results to the queried host under this path.
	// Sources with a native prefix match use it; the agent filters the rest.
	PathPrefix string
	// StatusCodes is honored only by sources that implement source.StatusCodeSource
	StatusCodes StatusCodes
}

// RequestLimiter waits until a source may send its next request
type RequestLimiter interface {
	Wait(ctx context.Context, sourceName string) error
}

// BasicAuth request's Authorization header
type BasicAuth struct {
	Username string
	Password string
}

type CtxArg string

const (
	CtxSourceArg CtxArg = "source"
)

// NewSession creates a new session object for a url
func NewSession(query string, proxy string, multiRateLimiter *ratelimit.MultiLimiter, timeout int) (*Session, error) {
	Transport := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		DialContext: (&net.Dialer{
			Timeout: time.Duration(timeout) * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: time.Duration(timeout) * time.Second,
	}

	// Add proxy
	if proxy != "" {
		proxyURL, _ := url.Parse(proxy)
		if proxyURL == nil {
			// Log warning but continue anyway
			gologger.Warning().Msg("Invalid proxy provided")
		} else {
			Transport.Proxy = http.ProxyURL(proxyURL)
		}
	}

	// timeout bounds connection setup only, not the whole exchange: sources like
	// waybackarchive stream large responses for minutes, and a client-wide timeout
	// aborts them mid-body. The request context (-max-time) bounds the request overall.
	client := &http.Client{
		Transport:     Transport,
		CheckRedirect: checkRedirect,
	}

	session := &Session{Client: client}

	// Initiate rate limit instance
	session.MultiRateLimiter = multiRateLimiter

	// Create a new extractor object for the current url
	extractor, err := extractor.NewRegexUrlExtractor(query)
	session.Extractor = extractor

	return session, err
}

// redirectSafeHeaders are the headers the session sets itself, none of them secret
var redirectSafeHeaders = []string{"User-Agent", "Accept", "Accept-Language", "Connection", "Content-Type"}

// checkRedirect drops caller headers on a hop to another host, and on a hop
// that leaves TLS. Go strips only Authorization and Cookie there, so custom key
// headers like urlscan's API-Key would otherwise reach whatever host the
// response redirects to, or the same host over a plain connection.
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) && !leftTLS(req, via) {
		return nil
	}
	kept := http.Header{}
	for _, key := range redirectSafeHeaders {
		if values := req.Header.Values(key); len(values) > 0 {
			kept[key] = values
		}
	}
	req.Header = kept
	// A Location can carry credentials as userinfo, and net/http turns them into
	// an Authorization header of its own before the transport runs, so keeping
	// only the safe headers is not enough on its own.
	req.URL.User = nil
	return nil
}

// leftTLS reports whether the chain has been through a plain http hop after an
// https one. The host can be unchanged by such a hop; what changes is that the
// request line and every header after it travelled in clear, so the headers this
// session set do not follow the chain again, not even on a later hop that is
// back on TLS: a plaintext response can point at another TLS endpoint on the
// same hostname. A chain that starts on plain http is untouched until it reaches
// TLS and leaves it.
func leftTLS(req *http.Request, via []*http.Request) bool {
	sawTLS := false
	for _, hop := range via {
		if hop == nil || hop.URL == nil {
			continue
		}
		if strings.EqualFold(hop.URL.Scheme, "https") {
			sawTLS = true
			continue
		}
		if sawTLS && strings.EqualFold(hop.URL.Scheme, "http") {
			// the chain has already been through a plaintext hop
			return true
		}
	}
	// the hop being prepared leaves TLS now
	return sawTLS && req.URL != nil && strings.EqualFold(req.URL.Scheme, "http")
}

// Get makes a GET request to a URL with extended parameters
func (s *Session) Get(ctx context.Context, getURL, cookies string, headers map[string]string) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodGet, getURL, cookies, headers, nil, BasicAuth{})
}

// SimpleGet makes a simple GET request to a URL
func (s *Session) SimpleGet(ctx context.Context, getURL string) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodGet, getURL, "", map[string]string{}, nil, BasicAuth{})
}

// Post makes a POST request to a URL with extended parameters
func (s *Session) Post(ctx context.Context, postURL, cookies string, headers map[string]string, body io.Reader) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodPost, postURL, cookies, headers, body, BasicAuth{})
}

// SimplePost makes a simple POST request to a URL
func (s *Session) SimplePost(ctx context.Context, postURL, contentType string, body io.Reader) (*http.Response, error) {
	return s.HTTPRequest(ctx, http.MethodPost, postURL, "", map[string]string{"Content-Type": contentType}, body, BasicAuth{})
}

// HTTPRequest makes any HTTP request to a URL with extended parameters
func (s *Session) HTTPRequest(ctx context.Context, method, requestURL, cookies string, headers map[string]string, body io.Reader, basicAuth BasicAuth) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, requestURL, body)
	if err != nil {
		return nil, redactURLError(err)
	}

	req.Header.Set("User-Agent", uarand.GetRandom())
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Connection", "close")

	if basicAuth.Username != "" || basicAuth.Password != "" {
		req.SetBasicAuth(basicAuth.Username, basicAuth.Password)
	}

	if cookies != "" {
		req.Header.Set("Cookie", cookies)
	}

	for key, value := range headers {
		req.Header.Set(key, value)
	}

	sourceName := ctx.Value(CtxSourceArg).(string)
	if err := s.waitForRateLimit(ctx, sourceName); err != nil {
		if req.Body != nil {
			_ = req.Body.Close() // the client does it for a request that is sent
		}
		return nil, err
	}

	return httpRequestWrapper(s.Client, req)
}

func (s *Session) waitForRateLimit(ctx context.Context, sourceName string) error {
	if s.RequestLimiter != nil {
		return s.RequestLimiter.Wait(ctx, sourceName)
	}
	return s.MultiRateLimiter.Take(sourceName)
}

// DiscardHTTPResponse discards the response content by demand
func (s *Session) DiscardHTTPResponse(response *http.Response) {
	if response == nil || response.Body == nil {
		return
	}
	defer func() {
		_ = response.Body.Close()
	}()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		gologger.Warning().Msgf("Could not discard response body: %s\n", err)
	}
}

// Close the session
func (s *Session) Close() {
	s.MultiRateLimiter.Stop()
	s.Client.CloseIdleConnections()
}

func httpRequestWrapper(client *http.Client, request *http.Request) (*http.Response, error) {
	response, err := client.Do(request)
	if err != nil {
		return nil, redactURLError(err)
	}

	if response.StatusCode != http.StatusOK {
		requestURL := redactURL(request.URL.String())

		gologger.Debug().MsgFunc(func() string {
			buffer := new(bytes.Buffer)
			_, _ = buffer.ReadFrom(response.Body)
			return fmt.Sprintf("Response for failed request against %s:\n%s", requestURL, buffer.String())
		})
		return response, fmt.Errorf("unexpected status code %d received from %s", response.StatusCode, requestURL)
	}
	return response, nil
}

func redactURL(rawURL string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "[redacted URL]"
	}
	query, err := url.ParseQuery(parsed.RawQuery)
	if err != nil {
		parsed.RawQuery = "REDACTED"
	} else if query.Has("apikey") {
		query.Set("apikey", "REDACTED")
		parsed.RawQuery = query.Encode()
	}
	return parsed.Redacted()
}

func redactURLError(err error) error {
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		redacted := *urlErr
		redacted.URL = redactURL(urlErr.URL)
		return &redacted
	}
	return err
}
