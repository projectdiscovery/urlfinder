// Package arquivo finds urls in Arquivo.pt, the Portuguese web archive.
package arquivo

import (
	"bufio"
	"context"
	"fmt"
	"net/url"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	urlutil "github.com/projectdiscovery/utils/url"
)

const (
	defaultBaseURL = "https://arquivo.pt"

	// the CDX API ignores paging parameters and stops every response here
	maxCaptures = 100000

	// cdx lines can exceed bufio.Scanner's 64KB default, which silently truncates results
	initialScanBuffer = 64 * 1024
	maxScanBuffer     = 4 * 1024 * 1024
)

type capture struct {
	URL string `json:"url"`
}

type Source struct {
	baseURL   string
	timeTaken time.Duration
	errors    int
	results   int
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

		if parsedRootUrl, err := urlutil.Parse(rootUrl); err == nil {
			rootUrl = parsedRootUrl.Hostname()
		}

		searchURL := s.searchURL(rootUrl)
		resp, err := sess.SimpleGet(ctx, searchURL)
		if err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
			sess.DiscardHTTPResponse(resp)
			return
		}
		defer func() {
			_ = resp.Body.Close()
		}()

		// the API has no collapse, so each url comes back once per capture
		seen := make(map[string]struct{})
		captures, malformed := 0, 0
		scanner := bufio.NewScanner(resp.Body)
		scanner.Buffer(make([]byte, 0, initialScanBuffer), maxScanBuffer)
		for scanner.Scan() {
			var c capture
			if err := jsoniter.Unmarshal(scanner.Bytes(), &c); err != nil || c.URL == "" {
				malformed++
				continue
			}
			captures++
			if _, ok := seen[c.URL]; ok {
				continue
			}
			seen[c.URL] = struct{}{}
			for _, extractedURL := range sess.Extractor.Extract(c.URL) {
				results <- source.Result{Source: s.Name(), Value: extractedURL, Reference: searchURL}
				s.results++
			}
		}
		if err := scanner.Err(); err != nil {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
			return
		}
		if malformed > 0 {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: fmt.Errorf("arquivo returned %d malformed records", malformed)}
			s.errors++
		}
		if captures >= maxCaptures {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: fmt.Errorf("arquivo stopped at its %d capture limit, results are incomplete", maxCaptures)}
			s.errors++
		}
	}()

	return results
}

func (s *Source) searchURL(rootUrl string) string {
	baseURL := defaultBaseURL
	if s.baseURL != "" {
		baseURL = s.baseURL
	}
	query := url.Values{}
	query.Set("url", "*."+rootUrl)
	query.Set("output", "json")
	query.Set("fl", "url")
	return baseURL + "/wayback/cdx?" + query.Encode()
}

func (s *Source) Name() string {
	return "arquivo"
}

// Arquivo.pt's terms bar commercial use of its content, so it runs only when
// asked for with -s or -all.
func (s *Source) IsDefault() bool {
	return false
}

func (s *Source) KeyRequirement() source.KeyRequirement {
	return source.NoKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == source.RequiredKey
}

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
