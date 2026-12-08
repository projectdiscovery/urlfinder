package agent

import (
	"context"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

func TestBuildMultiRateLimiter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		global int
		custom *CustomRateLimit
		want   uint
	}{
		{name: "global without custom options", global: 1, want: 1},
		{name: "global with empty overrides", global: 1, custom: &CustomRateLimit{}, want: 1},
		{name: "global with unrelated override", global: 1, custom: testRateLimit("urlscan", 5), want: 1},
		{name: "source override", global: 1, custom: testRateLimit("alienvault", 5), want: 5},
		{name: "zero override uses global", global: 1, custom: testRateLimit("alienvault", 0), want: 1},
		{name: "unlimited without custom options", want: math.MaxUint32},
		{name: "unlimited with empty overrides", custom: &CustomRateLimit{}, want: math.MaxUint32},
		{name: "override without global", custom: testRateLimit("alienvault", 5), want: 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("building rate limiter panicked: %v", r)
				}
			}()
			a := &Agent{sources: []source.Source{AllSources["alienvault"]}}
			limiter, err := a.buildMultiRateLimiter(context.Background(), tc.global, tc.custom)
			if err != nil {
				t.Fatal(err)
			}
			defer limiter.Stop()
			got, err := limiter.GetLimit("alienvault")
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("rate limit = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestEnumerateReportsSourcesCutOffByMaxEnumTime(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "slow", block: true}, &fakeSource{name: "fast"}}}

	var cutOff []string
	for result := range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, 100*time.Millisecond) {
		if result.Type == source.Error && errors.Is(result.Error, ErrMaxEnumTime) {
			cutOff = append(cutOff, result.Source)
		}
	}
	if !slices.Equal(cutOff, []string{"slow"}) {
		t.Errorf("cut off sources = %v, want [slow]", cutOff)
	}
}

func TestEnumerateDoesNotReportParentCancellation(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "slow", block: true}}}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	for result := range a.EnumerateUrlsWithCtx(ctx, "example.com", "", 0, 5, time.Minute) {
		if errors.Is(result.Error, ErrMaxEnumTime) {
			t.Errorf("got %v for a cancelled parent context", result.Error)
		}
	}
}

func TestKeepDateRangeSources(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "undated"}, &fakeDatedSource{fakeSource{name: "dated"}}}}
	a.KeepDateRangeSources()
	if len(a.sources) != 1 || a.sources[0].Name() != "dated" {
		t.Fatalf("sources = %v, want only dated", a.sources)
	}
}

func TestEnumerateSetsDateRange(t *testing.T) {
	src := &fakeSource{name: "dated"}
	a := &Agent{sources: []source.Source{src}}
	want := session.DateRange{From: "2023", To: "2024"}
	for range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, time.Minute, WithDateRange(want)) {
	}
	if src.dateRange != want {
		t.Fatalf("session date range = %+v, want %+v", src.dateRange, want)
	}
}

func TestEnumerateRejectsInvalidDateRange(t *testing.T) {
	src := &fakeSource{name: "dated"}
	a := &Agent{sources: []source.Source{src}}
	var errs int
	for result := range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, time.Minute, WithDateRange(session.DateRange{From: "2"})) {
		if result.Type == source.Error {
			errs++
		}
	}
	if errs != 1 || src.ran {
		t.Fatalf("errors = %d, source ran = %v, want 1 error and no source run", errs, src.ran)
	}
}

type fakeDatedSource struct{ fakeSource }

func (s *fakeDatedSource) SupportsDateRange() {}

type fakeSource struct {
	name      string
	block     bool
	dateRange session.DateRange
	ran       bool
}

func (s *fakeSource) Run(ctx context.Context, _ string, sess *session.Session) <-chan source.Result {
	s.dateRange = sess.DateRange
	s.ran = true
	results := make(chan source.Result)
	go func() {
		defer close(results)
		if s.block {
			<-ctx.Done()
		}
	}()
	return results
}

func (s *fakeSource) Name() string                          { return s.name }
func (s *fakeSource) IsDefault() bool                       { return true }
func (s *fakeSource) KeyRequirement() source.KeyRequirement { return source.NoKey }
func (s *fakeSource) NeedsKey() bool                        { return false }
func (s *fakeSource) AddApiKeys([]string)                   {}
func (s *fakeSource) Statistics() source.Statistics         { return source.Statistics{} }

func testRateLimit(name string, limit uint) *CustomRateLimit {
	custom := &CustomRateLimit{}
	custom.Custom.Map = map[string]uint{name: limit}
	return custom
}

func testRateLimitWithDuration(name string, limit uint, duration time.Duration) *CustomRateLimit {
	custom := testRateLimit(name, limit)
	custom.CustomDuration.Map = map[string]time.Duration{name: duration}
	return custom
}

func TestResolveSourceRateLimit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		global       uint
		custom       *CustomRateLimit
		wantLimit    uint
		wantDuration time.Duration
	}{
		{
			name:         "custom count and duration",
			global:       1,
			custom:       testRateLimitWithDuration("waybackarchive", 15, time.Minute),
			wantLimit:    15,
			wantDuration: time.Minute,
		},
		{
			name:         "custom count without duration defaults to second",
			global:       1,
			custom:       testRateLimit("waybackarchive", 5),
			wantLimit:    5,
			wantDuration: time.Second,
		},
		{
			name:         "zero custom count ignores custom duration and uses global",
			global:       2,
			custom:       testRateLimitWithDuration("waybackarchive", 0, time.Minute),
			wantLimit:    2,
			wantDuration: time.Second,
		},
		{
			name:         "nil custom uses global per second",
			global:       3,
			wantLimit:    3,
			wantDuration: time.Second,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gotLimit, gotDuration := resolveSourceRateLimit("waybackarchive", tc.global, tc.custom)
			if gotLimit != tc.wantLimit || gotDuration != tc.wantDuration {
				t.Errorf("resolveSourceRateLimit() = (%d, %v), want (%d, %v)", gotLimit, gotDuration, tc.wantLimit, tc.wantDuration)
			}
		})
	}
}

func TestBuildMultiRateLimiterCustomDuration(t *testing.T) {
	a := &Agent{sources: []source.Source{AllSources["waybackarchive"]}}
	window := 100 * time.Millisecond
	custom := testRateLimitWithDuration("waybackarchive", 1, window)

	start := time.Now()
	limiter, err := a.buildMultiRateLimiter(context.Background(), 0, custom)
	if err != nil {
		t.Fatal(err)
	}
	defer limiter.Stop()

	// the window holds one token, so the second Take blocks until the refill
	for range 2 {
		if err := limiter.Take("waybackarchive"); err != nil {
			t.Fatal(err)
		}
	}
	if elapsed := time.Since(start); elapsed < window || elapsed >= time.Second {
		t.Fatalf("second Take returned after %v, want a refill after %v", elapsed, window)
	}
}
