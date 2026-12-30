package agent

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	mapsutil "github.com/projectdiscovery/utils/maps"
)

// ErrMaxEnumTime is reported for each source still running when the maximum
// enumeration time runs out, so its results may be incomplete.
var ErrMaxEnumTime = errors.New("stopped at the maximum enumeration time")

// Agent is a struct for running url enumeration
// against a given host. It wraps subscraping package and provides
// a layer to build upon.
type Agent struct {
	sources []source.Source
}

// New creates a new agent for url discovery
func New(sourceNames, excludedSourceNames []string, useAllSources bool) *Agent {
	sources := make(map[string]source.Source, len(AllSources))

	if useAllSources {
		maps.Copy(sources, AllSources)
	} else {
		if len(sourceNames) > 0 {
			for _, source := range sourceNames {
				if AllSources[source] == nil {
					gologger.Warning().Msgf("There is no source with the name: %s", source)
				} else {
					sources[source] = AllSources[source]
				}
			}
		} else {
			for _, currentSource := range AllSources {
				if currentSource.IsDefault() {
					sources[currentSource.Name()] = currentSource
				}
			}
		}
	}

	if len(excludedSourceNames) > 0 {
		for _, sourceName := range excludedSourceNames {
			if AllSources[sourceName] == nil {
				gologger.Warning().Msgf("There is no source with the name: %s", sourceName)
				continue
			}
			delete(sources, sourceName)
		}
	}

	if len(sources) == 0 {
		gologger.Fatal().Msg("No sources selected for this search")
	}

	gologger.Debug().Msg(fmt.Sprintf("Selected source(s) for this search: %s", strings.Join(slices.Sorted(maps.Keys(sources)), ", ")))

	for _, currentSource := range sources {
		if warning, ok := sourceWarnings.Get((currentSource.Name())); ok {
			gologger.Warning().Msg(warning)
		}
	}

	// Create the agent, insert the sources and remove the excluded sources
	agent := &Agent{sources: slices.Collect(maps.Values(sources))}

	return agent
}

// KeepDateRangeSources drops the sources that cannot limit results to a date
// range, so a ranged run never mixes in URLs from any time.
func (a *Agent) KeepDateRangeSources() {
	a.keepSources("-from/-to", func(src source.Source) bool {
		_, ok := src.(source.DateRangeSource)
		return ok
	})
}

// KeepStatusCodeSources drops the sources that cannot limit results to status
// codes, so a filtered run never mixes in URLs of unknown status.
func (a *Agent) KeepStatusCodeSources() {
	a.keepSources("-mc/-fc", func(src source.Source) bool {
		_, ok := src.(source.StatusCodeSource)
		return ok
	})
}

func (a *Agent) keepSources(flags string, supports func(source.Source) bool) {
	a.sources = slices.DeleteFunc(a.sources, func(src source.Source) bool {
		if supports(src) {
			return false
		}
		gologger.Warning().Msgf("Skipping %s: it cannot filter by %s", src.Name(), flags)
		return true
	})
	if len(a.sources) == 0 {
		gologger.Fatal().Msgf("No selected source can filter by %s", flags)
	}
}

// ContainsAny checks if any of the elements in s2 are in s1
func ContainsAny[T comparable](s1, s2 []T) bool {
	for _, a := range s2 {
		if slices.Contains(s1, a) {
			return true
		}
	}
	return false
}

type CustomRateLimit struct {
	Custom         mapsutil.SyncLockMap[string, uint]
	CustomDuration mapsutil.SyncLockMap[string, time.Duration]
}

type EnumerationOptions struct {
	customRateLimiter *CustomRateLimit
	rateLimiter       *RateLimiter
	dateRange         session.DateRange
	pathPrefix        string
	statusCodes       session.StatusCodes
}

type EnumerateOption func(opts *EnumerationOptions)

func WithCustomRateLimit(crl *CustomRateLimit) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.customRateLimiter = crl
	}
}

// WithRateLimiter shares the rate limits of limiter with the other enumerations that
// use it. It replaces the limits given to this enumeration, also by WithCustomRateLimit.
func WithRateLimiter(limiter *RateLimiter) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.rateLimiter = limiter
	}
}

func WithDateRange(dateRange session.DateRange) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.dateRange = dateRange
	}
}

func WithStatusCodes(statusCodes session.StatusCodes) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.statusCodes = statusCodes
	}
}

// WithPathPrefix limits results to URLs under pathPrefix on the queried host
func WithPathPrefix(pathPrefix string) EnumerateOption {
	return func(opts *EnumerationOptions) {
		opts.pathPrefix = pathPrefix
	}
}

// EnumerateQueries wraps EnumerateQueriesWithCtx with an empty context
func (a *Agent) EnumerateQueries(query string, proxy string, rateLimit int, timeout int, maxEnumTime time.Duration, options ...EnumerateOption) chan source.Result {
	return a.EnumerateUrlsWithCtx(context.Background(), query, proxy, rateLimit, timeout, maxEnumTime, options...)
}

// EnumerateUrlsWithCtx enumerates all the urls for a given query
func (a *Agent) EnumerateUrlsWithCtx(ctx context.Context, query string, proxy string, rateLimit int, timeout int, maxEnumTime time.Duration, options ...EnumerateOption) chan source.Result {
	results := make(chan source.Result)

	go func() {
		defer close(results)

		var enumerateOptions EnumerationOptions
		for _, enumerateOption := range options {
			enumerateOption(&enumerateOptions)
		}

		// sources slice the bounds, so an unvalidated range from a library caller would panic
		if err := enumerateOptions.dateRange.Validate(); err != nil {
			results <- source.Result{Type: source.Error, Error: err}
			return
		}

		// sources put the codes into a regex, so unvalidated input from a library caller could match anything
		if err := enumerateOptions.statusCodes.Validate(); err != nil {
			results <- source.Result{Type: source.Error, Error: err}
			return
		}

		// maxEnumTime <= 0 means no time limit for SDK callers; WithTimeoutCause
		// would expire the context immediately and cut off every source.
		// Branches are mutually exclusive so no CancelFunc is discarded.
		var cancel context.CancelFunc
		if maxEnumTime > 0 {
			ctx, cancel = context.WithTimeoutCause(ctx, maxEnumTime, ErrMaxEnumTime)
		} else {
			ctx, cancel = context.WithCancel(ctx)
		}
		defer cancel()

		// the limiter gets the same deadline, so that a source waiting for its next
		// request does not outlast it
		multiRateLimiter, err := a.buildMultiRateLimiter(ctx, rateLimit, enumerateOptions.customRateLimiter)
		if err != nil {
			results <- source.Result{
				Type: source.Error, Error: fmt.Errorf("could not init multi rate limiter for %s: %s", query, err),
			}
			return
		}
		sess, err := session.NewSession(query, proxy, multiRateLimiter, timeout)
		if err != nil {
			results <- source.Result{
				Type: source.Error, Error: fmt.Errorf("could not init passive session for %s: %s", query, err),
			}
			return
		}
		defer sess.Close()
		if enumerateOptions.rateLimiter != nil {
			sess.RequestLimiter = enumerateOptions.rateLimiter
		}
		sess.DateRange = enumerateOptions.dateRange
		sess.PathPrefix = enumerateOptions.pathPrefix
		sess.StatusCodes = enumerateOptions.statusCodes

		wg := &sync.WaitGroup{}
		// Run each source in parallel on the target url
		for _, runner := range a.sources {
			wg.Add(1)
			go func(src source.Source) {
				ctxWithValue := context.WithValue(ctx, session.CtxSourceArg, src.Name())
				for resp := range src.Run(ctxWithValue, query, sess) {
					// sources without a native prefix match return the whole domain
					if resp.Type == source.Url && sess.PathPrefix != "" && !underPathPrefix(resp.Value, query, sess.PathPrefix) {
						continue
					}
					results <- resp
				}
				if errors.Is(context.Cause(ctx), ErrMaxEnumTime) {
					results <- source.Result{Source: src.Name(), Type: source.Error, Error: ErrMaxEnumTime}
				}
				wg.Done()
			}(runner)
		}
		wg.Wait()
	}()
	return results
}

func (a *Agent) buildMultiRateLimiter(ctx context.Context, globalRateLimit int, rateLimit *CustomRateLimit) (*ratelimit.MultiLimiter, error) {
	var multiRateLimiter *ratelimit.MultiLimiter
	var err error
	for _, source := range a.sources {
		rl, duration := resolveSourceRateLimit(source.Name(), uint(globalRateLimit), rateLimit)

		if rl > 0 {
			multiRateLimiter, err = addRateLimiter(ctx, multiRateLimiter, source.Name(), rl, duration)
		} else {
			multiRateLimiter, err = addRateLimiter(ctx, multiRateLimiter, source.Name(), math.MaxUint32, time.Millisecond)
		}

		if err != nil {
			break
		}
	}
	return multiRateLimiter, err
}

func resolveSourceRateLimit(sourceName string, defaultRateLimit uint, rateLimit *CustomRateLimit) (uint, time.Duration) {
	rl := defaultRateLimit
	duration := time.Second
	if rateLimit != nil {
		if sourceRateLimit, ok := rateLimit.Custom.Get(sourceName); ok && sourceRateLimit > 0 {
			rl = sourceRateLimit
			if sourceDuration, ok := rateLimit.CustomDuration.Get(sourceName); ok && sourceDuration > 0 {
				duration = sourceDuration
			}
		}
	}
	return rl, duration
}

func addRateLimiter(ctx context.Context, multiRateLimiter *ratelimit.MultiLimiter, key string, maxCount uint, duration time.Duration) (*ratelimit.MultiLimiter, error) {
	if multiRateLimiter == nil {
		mrl, err := ratelimit.NewMultiLimiter(ctx, &ratelimit.Options{
			Key:         key,
			IsUnlimited: maxCount == math.MaxUint32,
			MaxCount:    maxCount,
			Duration:    duration,
		})
		return mrl, err
	}
	err := multiRateLimiter.Add(&ratelimit.Options{
		Key:         key,
		IsUnlimited: maxCount == math.MaxUint32,
		MaxCount:    maxCount,
		Duration:    duration,
	})
	return multiRateLimiter, err
}

func (a *Agent) GetStatistics() map[string]source.Statistics {
	stats := make(map[string]source.Statistics)
	sort.Slice(a.sources, func(i, j int) bool {
		return a.sources[i].Name() > a.sources[j].Name()
	})

	for _, source := range a.sources {
		stats[source.Name()] = source.Statistics()
	}
	return stats
}
