package urlscan

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/http"
	neturl "net/url"
	"strconv"
	"sync"
	"time"

	jsoniter "github.com/json-iterator/go"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	"github.com/projectdiscovery/urlfinder/pkg/utils"
	urlutil "github.com/projectdiscovery/utils/url"
)

// defaultSearchURL answers without a key too, but then it searches the last 30
// days only, returns at most 100 results per page and has lower rate limits.
const (
	defaultSearchURL = "https://urlscan.io/api/v1/search/"
	pageSize         = 10000
	// urlscan answers some browser User-Agents, which the session picks at
	// random, with 429
	userAgent = "urlfinder (https://github.com/projectdiscovery/urlfinder)"

	// The limit per minute is worth waiting for, the ones per hour and per day
	// are not.
	maxRateLimitWait = time.Minute
	maxAttempts      = 3
)

// rateLimit is a limit that was reached.
type rateLimit struct {
	window string
	reset  time.Time
}

func (l rateLimit) Error() string {
	return fmt.Sprintf("urlscan limit per %s reached, it resets in %s", l.window, max(time.Until(l.reset), 0).Round(time.Second))
}

type response struct {
	Results []Result `json:"results"`
	// Total is exact up to 10,000 results, and HasMore is set when there are more
	// than that. HasMore does not tell whether another page follows.
	Total   int  `json:"total"`
	HasMore bool `json:"has_more"`
}

type Result struct {
	Task Page          `json:"task"`
	Page Page          `json:"page"`
	Sort []interface{} `json:"sort"`
}

// urls returns the URL the scan ended up at after redirects and the one that was
// submitted.
func (r Result) urls() []string {
	if r.Task.Url == r.Page.Url {
		return []string{r.Page.Url}
	}
	return []string{r.Page.Url, r.Task.Url}
}

type Page struct {
	Url string `json:"url"`
}

type Source struct {
	searchURL string

	apiKeys []string
	// limits holds the rateLimit of each key, so that a list of domains does not
	// go on asking once the limit per hour or per day is reached. Without a key
	// the limit belongs to the IP address, which is taken to stay the same.
	limits    sync.Map
	timeTaken time.Duration
	errors    int
	results   int
}

func (s *Source) buildSearchURL(rootURL, searchAfter string) (string, error) {
	baseURL := defaultSearchURL
	if s.searchURL != "" {
		baseURL = s.searchURL
	}

	parsedURL, err := neturl.Parse(baseURL)
	if err != nil {
		return "", err
	}

	query := parsedURL.Query()
	// Both fields match subdomains as well. The shorter "domain:" also returns
	// every scan of another website that only loaded something from the domain.
	query.Set("q", fmt.Sprintf("page.domain:%s OR task.domain:%s", rootURL, rootURL))
	query.Set("size", strconv.Itoa(pageSize))

	if searchAfter != "" {
		query.Set("search_after", searchAfter)
	}

	parsedURL.RawQuery = query.Encode()
	return parsedURL.String(), nil
}

func buildSearchAfter(result Result) (string, error) {
	if len(result.Sort) < 2 {
		return "", fmt.Errorf("invalid urlscan sort: expected at least 2 values, got %d", len(result.Sort))
	}

	firstValue, ok := result.Sort[0].(float64)
	if !ok {
		return "", fmt.Errorf("invalid urlscan sort: first value must be a number")
	}

	if math.IsNaN(firstValue) || math.IsInf(firstValue, 0) || firstValue != math.Trunc(firstValue) {
		return "", fmt.Errorf("invalid urlscan sort: first value must be a finite integer")
	}

	secondValue, ok := result.Sort[1].(string)
	if !ok {
		return "", fmt.Errorf("invalid urlscan sort: second value must be a string")
	}

	if secondValue == "" {
		return "", fmt.Errorf("invalid urlscan sort: second value must not be empty")
	}

	formattedFirstValue := strconv.FormatFloat(firstValue, 'f', -1, 64)
	return fmt.Sprintf("%s,%s", formattedFirstValue, secondValue), nil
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

		fail := func(err error) {
			results <- source.Result{Source: s.Name(), Type: source.Error, Error: err}
			s.errors++
		}

		var apiKey string
		if len(s.apiKeys) > 0 {
			apiKey = utils.PickRandom(s.apiKeys, s.Name())
		}
		headers := map[string]string{"User-Agent": userAgent}
		if apiKey != "" {
			headers["API-Key"] = apiKey
		}

		if limit, ok := s.limits.Load(apiKey); ok && time.Until(limit.(rateLimit).reset) > maxRateLimitWait {
			fail(limit.(rateLimit))
			return
		}

		var searchAfter string
		var received int
		for {
			apiURL, err := s.buildSearchURL(rootUrl, searchAfter)
			if err != nil {
				fail(err)
				return
			}

			data, err := s.fetchPage(ctx, sess, apiURL, headers)
			if err != nil {
				var limit rateLimit
				if errors.As(err, &limit) {
					s.limits.Store(apiKey, limit)
				}
				fail(err)
				return
			}

			for _, result := range data.Results {
				for _, url := range result.urls() {
					for _, extractedURL := range sess.Extractor.Extract(url) {
						results <- source.Result{Source: s.Name(), Value: extractedURL, Reference: apiURL}
						s.results++
					}
				}
			}

			if len(data.Results) == 0 {
				if received == 0 && data.HasMore {
					fail(errors.New("urlscan returned has_more without results"))
				} else if received == 0 && data.Total > 0 {
					fail(fmt.Errorf("urlscan counted %d results but returned none", data.Total))
				}
				return
			}
			received += len(data.Results)

			next, err := buildSearchAfter(data.Results[len(data.Results)-1])
			if err == nil && next == searchAfter {
				fail(fmt.Errorf("urlscan returned the same page after %q", next))
				return
			}
			// a page can be shorter than requested, so its length does not tell
			// whether it is the last one
			if !data.HasMore && received >= data.Total {
				return
			}
			if err != nil {
				fail(err)
				return
			}
			searchAfter = next
		}
	}()

	return results
}

// fetchPage returns one page of results. When the limit per minute is reached,
// it waits until urlscan accepts requests again.
func (s *Source) fetchPage(ctx context.Context, sess *session.Session, apiURL string, headers map[string]string) (*response, error) {
	for attempt := 1; ; attempt++ {
		resp, err := sess.Get(ctx, apiURL, "", headers)
		if err == nil {
			var data response
			err = jsoniter.NewDecoder(resp.Body).Decode(&data)
			_ = resp.Body.Close()
			if err != nil {
				return nil, err
			}
			return &data, nil
		}
		sess.DiscardHTTPResponse(resp)
		if resp == nil || resp.StatusCode != http.StatusTooManyRequests {
			return nil, err
		}

		window := resp.Header.Get("X-Rate-Limit-Window")
		seconds, atoiErr := strconv.Atoi(resp.Header.Get("X-Rate-Limit-Reset-After"))
		if window == "" || atoiErr != nil || seconds < 0 {
			return nil, err
		}
		wait := time.Duration(seconds) * time.Second
		if wait > maxRateLimitWait || attempt == maxAttempts {
			return nil, rateLimit{window: window, reset: time.Now().Add(wait)}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait + time.Second): // the header has whole seconds
		}
	}
}

func (s *Source) Name() string {
	return "urlscan"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) KeyRequirement() source.KeyRequirement {
	return source.OptionalKey
}

func (s *Source) NeedsKey() bool {
	return s.KeyRequirement() == source.RequiredKey
}

func (s *Source) AddApiKeys(keys []string) {
	s.apiKeys = keys
}

func (s *Source) Statistics() source.Statistics {
	return source.Statistics{
		Errors:    s.errors,
		Results:   s.results,
		TimeTaken: s.timeTaken,
	}
}
