package runner

import (
	"context"
	"errors"
	"io"
	"maps"
	urlpkg "net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/hako/durafmt"

	"github.com/projectdiscovery/gologger"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/resolve"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

const maxNumCount = 2

var replacer = strings.NewReplacer(
	"*.", "",
)

// EnumerateSingleQuery wraps EnumerateSingleQuerynWithCtx with an empty context
func (r *Runner) EnumerateSingleQuery(query string, writers []io.Writer) error {
	return r.EnumerateSingleQueryWithCtx(context.Background(), query, writers)
}

// EnumerateSingleQueryWithCtx performs url enumeration against a single query
func (r *Runner) EnumerateSingleQueryWithCtx(ctx context.Context, query string, writers []io.Writer) error {
	query, pathPrefix := splitQuery(query)
	gologger.Info().Msgf("Enumerating urls for %s%s\n", query, pathPrefix)

	// Run the url enumeration
	now := time.Now()
	results := r.agent.EnumerateUrlsWithCtx(ctx, query, r.options.Proxy, r.options.RateLimit, r.options.Timeout, time.Duration(r.options.MaxEnumerationTime)*time.Minute, agent.WithCustomRateLimit(r.rateLimit), agent.WithDateRange(r.options.dateRange()), agent.WithPathPrefix(pathPrefix), agent.WithStatusCodes(r.options.statusCodes()))

	wg := &sync.WaitGroup{}
	wg.Add(1)
	// Create a unique map for filtering duplicate urls out
	uniqueMap := make(map[string]resolve.HostEntry)
	// Create a map to track sources for each host
	sourceMap := make(map[string]map[string]struct{})
	// with -iqp, the parameter-name keys already in the output
	queryParamKeys := make(map[string]struct{})
	var cutOffSources []string
	// Process the results in a separate goroutine
	go func() {
		for result := range results {
			switch result.Type {
			case source.Error:
				if errors.Is(result.Error, agent.ErrMaxEnumTime) {
					cutOffSources = append(cutOffSources, result.Source)
					continue
				}
				gologger.Warning().Msgf("Could not run source %s: %s\n", result.Source, result.Error)
			case source.Url:
				if result.Value == "" {
					continue
				}

				url := stripHostWildcard(result.Value)

				inScope, scopeErr := r.ValidateScope(url, query)
				if scopeErr != nil {
					gologger.Debug().Msgf("Error validating scope for `%v`: %v. skipping", url, scopeErr)
					continue
				}
				if !inScope {
					gologger.Debug().Msgf("`%v` not in scope. skipping", url)
					continue
				}

				// The queue is keyed by the URL's identity, not its spelling:
				// sources hand back the same resource with different case, a
				// default port or a fragment, and each copy used to print.
				key := dedupeKey(url)

				if matchUrl := r.filterAndMatchUrl(url); matchUrl {
					if r.options.extensionValidator != nil && !r.options.extensionValidator.ValidatePath(url) {
						gologger.Debug().Msgf("`%v` filtered by extension. skipping", url)
						continue
					}
					if _, ok := uniqueMap[key]; !ok {
						if r.options.IgnoreQueryParams {
							queryKey := queryParamsKey(url)
							if _, seen := queryParamKeys[queryKey]; seen {
								gologger.Debug().Msgf("`%v` differs from a kept url only in parameter values. skipping", url)
								continue
							}
							queryParamKeys[queryKey] = struct{}{}
						}
						sourceMap[key] = make(map[string]struct{})
					}

					// Log the verbose message about the found url per source
					if _, ok := sourceMap[key][result.Source]; !ok {
						gologger.Verbose().Label(result.Source).Msg(url)
					}

					sourceMap[key][result.Source] = struct{}{}

					// Check if the url is a duplicate. If not,
					// send the url for resolution.
					if _, ok := uniqueMap[key]; ok {
						continue
					}

					hostEntry := resolve.HostEntry{Query: query, Host: url, Source: result.Source}
					uniqueMap[key] = hostEntry
				}
			}
		}
		wg.Done()
	}()
	wg.Wait()

	outputWriter := NewOutputWriter(r.options.JSON)
	// Now output all results in output writers
	var err error
	for _, writer := range writers {
		if r.options.CaptureSources {
			err = outputWriter.WriteSourceHost(query, sourceMap, uniqueMap, writer)
		} else {
			err = outputWriter.WriteHost(query, uniqueMap, writer)
		}

		if err != nil {
			gologger.Error().Msgf("Could not write results for %s: %s\n", query, err)
			return err
		}
	}

	// Show found url count in any case.
	duration := durafmt.Parse(time.Since(now)).LimitFirstN(maxNumCount).String()
	numberOfUrls := len(uniqueMap)

	if r.options.ResultCallback != nil {
		for _, v := range uniqueMap {
			r.options.ResultCallback(&v)
		}
	}
	gologger.Info().Msgf("Found %d urls for %s in %s\n", numberOfUrls, query, duration)
	if len(cutOffSources) > 0 {
		slices.Sort(cutOffSources)
		gologger.Warning().Msgf("Results may be incomplete: %s did not finish within -max-time (%dm)\n", strings.Join(cutOffSources, ", "), r.options.MaxEnumerationTime)
	}

	if r.options.Statistics {
		gologger.Info().Msgf("Printing source statistics for %s", query)
		printStatistics(os.Stderr, r.agent.GetStatistics())
	}

	return nil
}

// stripHostWildcard removes "*." from the host of a url, leaving the path,
// query and fragment as the source reported them
func stripHostWildcard(rawURL string) string {
	start := 0
	if i := strings.Index(rawURL, "://"); i >= 0 && !strings.ContainsAny(rawURL[:i], "/?#") {
		start = i + len("://")
	}
	end := len(rawURL)
	if i := strings.IndexAny(rawURL[start:], "/?#"); i >= 0 {
		end = start + i
	}
	return replacer.Replace(rawURL[:end]) + rawURL[end:]
}

func (r *Runner) filterAndMatchUrl(url string) bool {
	if r.options.filterRegexes != nil {
		for _, filter := range r.options.filterRegexes {
			if m := filter.MatchString(url); m {
				return false
			}
		}
	}
	if r.options.matchRegexes != nil {
		for _, match := range r.options.matchRegexes {
			if m := match.MatchString(url); m {
				return true
			}
		}
		return false
	}
	return true
}

// queryParamsKey identifies a url by its host, path and parameter names, so
// urls that differ only in parameter values share a key
func queryParamsKey(rawURL string) string {
	// Normalised first, so a default port or host case cannot put two spellings
	// of one resource into different parameter groups while the queue merges them.
	u, err := urlpkg.Parse(dedupeKey(rawURL))
	if err != nil {
		return rawURL
	}
	names := slices.Sorted(maps.Keys(u.Query()))
	// Userinfo is part of who the request is for, and normalisation drops the
	// default port, so it has to be carried into the key explicitly or two
	// users' URLs would share a group.
	userinfo := ""
	if u.User != nil {
		userinfo = u.User.String() + "@"
	}
	return u.Scheme + "://" + userinfo + u.Host + u.EscapedPath() + "?" + strings.Join(names, "&")
}
