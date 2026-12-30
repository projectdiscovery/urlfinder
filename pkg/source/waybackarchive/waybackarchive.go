package waybackarchive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

const (
	defaultBaseURL = "https://web.archive.org"

	// A single unpaged CDX stream takes minutes for large domains and the server
	// cuts it short without an error, so fetch bounded pages chained by resume key.
	pageSize          = 50000
	maxAttempts       = 3
	defaultRetryDelay = 5 * time.Second

	// A client that goes on sending requests after a 429 can get its address blocked,
	// so send nothing for a minute after each. When the server keeps refusing, it is
	// skipped, for ten times as long, instead of holding up every input.
	defaultRefusalDelay = time.Minute
	maxRefusals         = 5
)

var errTooManyRequests = errors.New("wayback got too many requests (status code 429)")

type Source struct {
	baseURL      string
	retryDelay   time.Duration
	refusalDelay time.Duration
	timeTaken    time.Duration
	errors       int
	results      int

	// shared by all inputs
	mu          sync.Mutex
	refusals    int // in a row
	pausedUntil time.Time
}

func (s *Source) Run(ctx context.Context, rootUrl string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	s.errors = 0
	s.results = 0

	go func() {
		defer func(startTime time.Time) {
			s.timeTaken = time.Since(startTime)
			close(results)
		}(time.Now())

		hosts := []string{rootUrl}
		if sess.PathPrefix != "" {
			hosts = source.PathPrefixHosts(rootUrl)
		}
		for i, host := range hosts {
			if i > 0 && ctx.Err() != nil {
				return
			}
			var resumeKey string
			for {
				pageURL := s.pageURL(host, sess.PathPrefix, resumeKey, sess.DateRange, sess.StatusCodes)
				lines, nextKey, err := s.fetchPageWithRetry(ctx, sess, pageURL)
				if err != nil {
					results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
					s.errors++
					break
				}
				if nextKey != "" && nextKey == resumeKey {
					results <- source.Result{Source: s.Name(), Type: source.Error, Error: fmt.Errorf("wayback returned the same resume key %q", nextKey)}
					s.errors++
					break
				}

				// emit only after the whole page is read, so a retried page never duplicates output
				for _, line := range lines {
					for _, extractedURL := range sess.Extractor.Extract(line) {
						results <- source.Result{Source: s.Name(), Value: extractedURL, Reference: pageURL}
						s.results++
					}
				}

				if nextKey == "" {
					break
				}
				resumeKey = nextKey
			}
		}
	}()

	return results
}

func (s *Source) pageURL(rootUrl, pathPrefix, resumeKey string, dateRange session.DateRange, statusCodes session.StatusCodes) string {
	baseURL := defaultBaseURL
	if s.baseURL != "" {
		baseURL = s.baseURL
	}
	query := url.Values{}
	if pathPrefix == "" {
		query.Set("url", "*."+rootUrl+"/*")
	} else {
		query.Set("url", rootUrl+pathPrefix)
		query.Set("matchType", "prefix")
	}
	query.Set("output", "json")
	query.Set("fl", "original")
	query.Set("collapse", "urlkey")
	query.Set("limit", strconv.Itoa(pageSize))
	query.Set("showResumeKey", "true")
	if resumeKey != "" {
		query.Set("resumeKey", resumeKey)
	}
	for _, filter := range statusCodes.CDXFilters("statuscode", "") {
		query.Add("filter", filter)
	}
	if dateRange.From != "" {
		query.Set("from", dateRange.From)
	}
	if dateRange.To != "" {
		query.Set("to", dateRange.To)
	}
	return baseURL + "/cdx/search/cdx?" + query.Encode()
}

func (s *Source) fetchPageWithRetry(ctx context.Context, sess *session.Session, pageURL string) ([]string, string, error) {
	retryDelay := defaultRetryDelay
	if s.retryDelay > 0 {
		retryDelay = s.retryDelay
	}

	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var lines []string
		var nextKey string
		if lines, nextKey, err = s.fetchPageWhenAllowed(ctx, sess, pageURL); err == nil {
			return lines, nextKey, nil
		}
		if errors.Is(err, errTooManyRequests) {
			return nil, "", err
		}
		if attempt == maxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(retryDelay * time.Duration(attempt)):
		}
	}
	return nil, "", fmt.Errorf("wayback page failed after %d attempts: %w", maxAttempts, err)
}

// fetchPageWhenAllowed sends no request while the server refuses them. It returns
// errTooManyRequests when the server is skipped.
func (s *Source) fetchPageWhenAllowed(ctx context.Context, sess *session.Session, pageURL string) ([]string, string, error) {
	for {
		pause, skipped := s.pauseLeft()
		if skipped {
			return nil, "", fmt.Errorf("%w, skipping it for %s", errTooManyRequests, pause.Round(time.Second))
		}
		select {
		case <-ctx.Done():
			return nil, "", ctx.Err()
		case <-time.After(pause):
		}

		lines, nextKey, err := fetchPage(ctx, sess, pageURL)
		if err == nil {
			s.answered()
		}
		if !errors.Is(err, errTooManyRequests) {
			return lines, nextKey, err
		}
		s.refused()
	}
}

func (s *Source) pauseLeft() (pause time.Duration, skipped bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	pause = time.Until(s.pausedUntil)
	return pause, pause > 0 && s.refusals >= maxRefusals
}

func (s *Source) answered() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !time.Now().Before(s.pausedUntil) { // else sent before the pause
		s.refusals = 0
	}
}

func (s *Source) refused() {
	if delay := s.addRefusal(); delay > 0 {
		gologger.Warning().Msgf("%s, waiting for %s\n", errTooManyRequests, delay)
	}
}

// addRefusal starts a pause. It returns how long to wait, or 0 when the server is
// skipped or the pause is already running.
func (s *Source) addRefusal() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Now().Before(s.pausedUntil) {
		return 0 // sent before the pause, by another enumeration
	}
	delay := defaultRefusalDelay
	if s.refusalDelay > 0 {
		delay = s.refusalDelay
	}
	s.refusals++
	if s.refusals >= maxRefusals {
		s.pausedUntil = time.Now().Add(10 * delay)
		return 0
	}
	s.pausedUntil = time.Now().Add(delay)
	return delay
}

// fetchPage returns the URLs of one CDX page and the resume key for the next one,
// which the server sends after an empty row and omits on the last page.
func fetchPage(ctx context.Context, sess *session.Session, pageURL string) ([]string, string, error) {
	resp, err := sess.SimpleGet(ctx, pageURL)
	if err != nil {
		sess.DiscardHTTPResponse(resp)
		if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
			return nil, "", errTooManyRequests
		}
		return nil, "", err
	}
	defer func() {
		_ = resp.Body.Close()
	}()

	// JSON rather than text output, because text has no end marker and a page cut
	// between rows reads as a complete last page; a cut JSON array fails to decode
	var rows [][]string
	if err := json.NewDecoder(resp.Body).Decode(&rows); err != nil {
		return nil, "", fmt.Errorf("could not decode wayback page: %w", err)
	}
	if len(rows) == 0 {
		return nil, "", nil
	}

	// rows[0] is the field header; a non-final page ends with an empty row and the key
	rows = rows[1:]
	var nextKey string
	if n := len(rows); n >= 2 && len(rows[n-2]) == 0 {
		if len(rows[n-1]) != 1 {
			return nil, "", errors.New("wayback page has a malformed resume key")
		}
		nextKey = rows[n-1][0]
		rows = rows[:n-2]
	}

	lines := make([]string, 0, len(rows))
	for _, row := range rows {
		if len(row) == 0 {
			continue
		}
		lines = append(lines, row[0])
	}
	return lines, nextKey, nil
}

func (s *Source) Name() string {
	return "waybackarchive"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) KeyRequirement() source.KeyRequirement {
	return source.NoKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == source.RequiredKey
}

func (s *Source) SupportsDateRange() {}

func (s *Source) SupportsStatusCodes() {}

func (s *Source) AddApiKeys(_ []string) {
	// no key needed
}

func (s *Source) Statistics() source.Statistics {
	return source.Statistics{
		Errors:    s.errors,
		Results:   s.results,
		TimeTaken: s.timeTaken,
	}
}
