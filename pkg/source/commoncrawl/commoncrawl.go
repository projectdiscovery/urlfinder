package commoncrawl

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	jsoniter "github.com/json-iterator/go"

	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

const (
	maxYearsBack = 5

	collectionTimeLayout = "2006-01-02T15:04:05"

	// cdx lines can exceed bufio.Scanner's 64KB default, which silently truncates results
	initialScanBuffer = 64 * 1024
	maxScanBuffer     = 4 * 1024 * 1024

	// the index frontend returns intermittent 502/504s, so retry a failed request
	// before giving up on the page (or on the whole index for the page count)
	maxAttempts       = 3
	defaultRetryDelay = 5 * time.Second
)

var (
	// indexURL and year are variables so tests can point Run at a local server
	// and fix the current year.
	indexURL = "https://index.commoncrawl.org/collinfo.json"
	year     = time.Now().Year()
)

var headers = map[string]string{"Host": "index.commoncrawl.org"}

type indexResponse struct {
	ID     string `json:"id"`
	APIURL string `json:"cdx-api"`
	From   string `json:"from"`
	To     string `json:"to"`
}

// overlaps reports whether the collection was crawled within the date range
func (index indexResponse) overlaps(dateRange session.DateRange) bool {
	if !dateRange.IsSet() {
		return true
	}
	from, fromErr := time.Parse(collectionTimeLayout, index.From)
	to, toErr := time.Parse(collectionTimeLayout, index.To)
	return fromErr == nil && toErr == nil && dateRange.Overlaps(from, to)
}

type Source struct {
	retryDelay time.Duration
	timeTaken  time.Duration
	errors     int
	results    int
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

		resp, err := sess.SimpleGet(ctx, indexURL)
		if err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
			sess.DiscardHTTPResponse(resp)
			return
		}

		var indexes []indexResponse
		err = jsoniter.NewDecoder(resp.Body).Decode(&indexes)
		if err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
			_ = resp.Body.Close()
			return
		}
		_ = resp.Body.Close()

		// keep going when an index errors out: the commoncrawl index frontend returns
		// intermittent 502/504s, and one bad index shouldn't discard the others.
		for _, year := range searchYears(sess.DateRange, indexes) {
			if ctx.Err() != nil {
				break
			}
			if apiURL, ok := newestCollection(indexes, year, sess.DateRange); ok {
				s.getURLs(ctx, apiURL, rootUrl, sess, results)
			}
		}
	}()

	return results
}

// newestCollection returns the API URL of the newest collection of the year that
// was crawled within the date range. The indexes are sorted, newest first.
func newestCollection(indexes []indexResponse, year string, dateRange session.DateRange) (string, bool) {
	for _, index := range indexes {
		if strings.Contains(index.ID, year) && index.overlaps(dateRange) {
			return index.APIURL, true
		}
	}
	return "", false
}

// searchYears lists the years to search, newest first: the last maxYearsBack
// years up to the end of the date range, or every year back to its start when
// -from is set.
func searchYears(dateRange session.DateRange, indexes []indexResponse) []string {
	endYear := year
	if dateRange.To != "" {
		endYear = min(endYear, yearOf(dateRange.To))
	}
	// the first crawl of a year is published weeks after the year has started, and
	// until then the year before is the last one to search
	if _, ok := newestCollection(indexes, strconv.Itoa(endYear), dateRange); !ok {
		endYear--
	}
	startYear := endYear - maxYearsBack + 1
	if dateRange.From != "" {
		startYear = yearOf(dateRange.From)
	}
	years := make([]string, 0, max(endYear-startYear+1, 0))
	for y := endYear; y >= startYear; y-- {
		years = append(years, strconv.Itoa(y))
	}
	return years
}

// yearOf returns the year of a validated YYYY[MM[DD]] prefix
func yearOf(datePrefix string) int {
	y, _ := strconv.Atoi(datePrefix[:4])
	return y
}

func (s *Source) Name() string {
	return "commoncrawl"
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

func (s *Source) getURLs(ctx context.Context, searchURL, rootURL string, sess *session.Session, results chan source.Result) {
	u, err := url.Parse(searchURL)
	if err != nil {
		results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		s.errors++
		return
	}
	hosts := []string{rootURL}
	if sess.PathPrefix != "" {
		hosts = source.PathPrefixHosts(rootURL)
	}
	baseQuery := u.RawQuery
	for i, host := range hosts {
		if i > 0 && ctx.Err() != nil {
			return
		}
		u.RawQuery = baseQuery
		q := u.Query()
		if sess.PathPrefix == "" {
			q.Set("url", "*."+host)
		} else {
			q.Set("url", host+sess.PathPrefix)
			q.Set("matchType", "prefix")
		}
		// a collection can straddle a bound of the range, so trim its captures too
		if from := sess.DateRange.From; from != "" {
			q.Set("from", from)
		}
		if to := sess.DateRange.To; to != "" {
			q.Set("to", to)
		}
		for _, filter := range sess.StatusCodes.CDXFilters("status", "~") {
			q.Add("filter", filter)
		}

		// the index server returns only the first page unless one is requested
		pages, err := s.numPages(ctx, u, q, sess)
		if err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
			continue
		}
		q.Set("output", "text")
		q.Set("fl", "url")
		for page := 0; page < pages && ctx.Err() == nil; page++ {
			q.Set("page", strconv.Itoa(page))
			u.RawQuery = q.Encode()
			s.getPage(ctx, u.String(), sess, results)
		}
	}
}

func (s *Source) numPages(ctx context.Context, u *url.URL, q url.Values, sess *session.Session) (int, error) {
	q.Set("showNumPages", "true")
	defer q.Del("showNumPages")
	pageURL := *u
	pageURL.RawQuery = q.Encode()
	resp, err := s.getWithRetry(ctx, pageURL.String(), sess)
	if err != nil {
		return 0, err
	}
	defer func() {
		_ = resp.Body.Close()
	}()
	var info struct {
		Pages int `json:"pages"`
	}
	if err := jsoniter.NewDecoder(resp.Body).Decode(&info); err != nil {
		return 0, err
	}
	return info.Pages, nil
}

func (s *Source) getPage(ctx context.Context, currentSearchURL string, sess *session.Session, results chan source.Result) {
	resp, err := s.getWithRetry(ctx, currentSearchURL, sess)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		// the page count ignores the filters: nothing on this page matches them
		return
	}
	if err != nil {
		results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		s.errors++
		return
	}

	defer func() {
		_ = resp.Body.Close()
	}()

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, initialScanBuffer), maxScanBuffer)

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		for _, extractedURL := range sess.Extractor.Extract(line) {
			if extractedURL != "" {
				results <- source.Result{Source: s.Name(), Value: extractedURL, Reference: currentSearchURL}
				s.results++
			}
		}
	}
	if err := scanner.Err(); err != nil {
		results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
		s.errors++
	}
}

// getWithRetry retries a request that fails before any of its body is read, so a
// retried page never duplicates output. A 404 is not retried; its response is
// returned with the error.
func (s *Source) getWithRetry(ctx context.Context, requestURL string, sess *session.Session) (*http.Response, error) {
	retryDelay := defaultRetryDelay
	if s.retryDelay > 0 {
		retryDelay = s.retryDelay
	}

	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		var resp *http.Response
		if resp, err = sess.Get(ctx, requestURL, "", headers); err == nil {
			return resp, nil
		}
		sess.DiscardHTTPResponse(resp)
		if resp != nil && resp.StatusCode == http.StatusNotFound {
			return resp, err
		}
		if attempt == maxAttempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retryDelay * time.Duration(attempt)):
		}
	}
	return nil, fmt.Errorf("commoncrawl request failed after %d attempts: %w", maxAttempts, err)
}
