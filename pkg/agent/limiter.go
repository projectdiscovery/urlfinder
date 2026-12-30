package agent

import (
	"context"

	"github.com/projectdiscovery/ratelimit"
)

// RateLimiter holds the rate limits of the sources. Enumerations that share it stay
// within the limits together, so a list of inputs does not start them over for each one.
type RateLimiter struct {
	limiters map[string]*ratelimit.Limiter
}

// NewRateLimiter creates a rate limiter for the sources of the agent. The limit of a
// source in rateLimit overrides globalRateLimit, and 0 means no limit.
func (a *Agent) NewRateLimiter(globalRateLimit int, rateLimit *CustomRateLimit) *RateLimiter {
	limiters := make(map[string]*ratelimit.Limiter, len(a.sources))
	for _, source := range a.sources {
		rl, duration := resolveSourceRateLimit(source.Name(), uint(max(globalRateLimit, 0)), rateLimit)
		if rl > 0 {
			// it outlives a single enumeration, whose context ends the wait instead
			limiters[source.Name()] = ratelimit.New(context.Background(), rl, duration)
		}
	}
	return &RateLimiter{limiters: limiters}
}

// Wait returns when the source may send its next request, or with an error when ctx
// ends. A source that the agent of the limiter does not have is not limited.
func (l *RateLimiter) Wait(ctx context.Context, sourceName string) error {
	if limiter, ok := l.limiters[sourceName]; ok {
		return limiter.TakeContext(ctx)
	}
	return nil
}
