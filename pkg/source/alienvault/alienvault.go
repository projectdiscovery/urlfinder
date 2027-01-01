package alienvault

import (
	"context"
	"encoding/json"
	"fmt"
	neturl "net/url"
	"time"

	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	"github.com/projectdiscovery/urlfinder/pkg/utils"
	urlutil "github.com/projectdiscovery/utils/url"
)

const defaultBaseURL = "https://otx.alienvault.com"

// OTX defaults to 10 URLs per page; 500 is its maximum
const pageSize = 500

type alienvaultResponse struct {
	URLList []url `json:"url_list"`
	HasNext bool  `json:"has_next"`
}

type url struct {
	URL string `json:"url"`
}

type Source struct {
	baseURL   string
	apiKeys   []string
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

		if parsedRootUrl, err := urlutil.Parse(rootUrl); err == nil && parsedRootUrl.Hostname() != "" {
			rootUrl = parsedRootUrl.Hostname()
		}

		// OTX answers url_list with 403 "Authentication required" without a key
		randomAPIKey := utils.PickRandom(s.apiKeys, s.Name())
		if randomAPIKey == "" {
			return
		}

		headers := map[string]string{"X-OTX-API-KEY": randomAPIKey}

		baseURL := defaultBaseURL
		if s.baseURL != "" {
			baseURL = s.baseURL
		}
		page := 1
		for {
			apiURL := fmt.Sprintf("%s/api/v1/indicators/domain/%s/url_list?limit=%d&page=%d", baseURL, neturl.PathEscape(rootUrl), pageSize, page)
			resp, err := sess.Get(ctx, apiURL, "", headers)
			if err != nil {
				results <- source.Result{Source: s.Name(), Error: err, Type: source.Error}
				s.errors++
				sess.DiscardHTTPResponse(resp)
				return
			}

			var response alienvaultResponse
			// Get the response body and decode
			err = json.NewDecoder(resp.Body).Decode(&response)
			if err != nil {
				results <- source.Result{Source: s.Name(), Error: err, Type: source.Error}
				s.errors++
				_ = resp.Body.Close()
				return
			}
			_ = resp.Body.Close()

			for _, record := range response.URLList {
				for _, extractedURL := range sess.Extractor.Extract(record.URL) {
					results <- source.Result{Source: s.Name(), Value: extractedURL, Reference: apiURL}
					s.results++
				}
			}

			if !response.HasNext || len(response.URLList) == 0 {
				break
			}
			page++
		}
	}()

	return results
}

func (s *Source) Name() string {
	return "alienvault"
}

func (s *Source) IsDefault() bool {
	return true
}

func (s *Source) KeyRequirement() source.KeyRequirement {
	return source.RequiredKey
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
