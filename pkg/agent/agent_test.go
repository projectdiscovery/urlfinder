package agent

import (
	"bytes"
	"context"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	"github.com/stretchr/testify/require"
)

func TestArquivoRunsOnlyWhenAsked(t *testing.T) {
	selected := func(a *Agent) bool {
		return slices.ContainsFunc(a.sources, func(src source.Source) bool { return src.Name() == "arquivo" })
	}
	if selected(New(nil, nil, false)) {
		t.Error("arquivo is in the default sources")
	}
	if !selected(New([]string{"arquivo"}, nil, false)) {
		t.Error("arquivo is not selected with -s arquivo")
	}
	if !selected(New(nil, nil, true)) {
		t.Error("arquivo is not selected with -all")
	}
}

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

func TestEnumerateStopsWaitingForRateLimitAtMaxEnumTime(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer server.Close()
	src := &fakeRequestSource{fakeSource: fakeSource{name: "limited"}, url: server.URL, requests: 2}
	a := &Agent{sources: []source.Source{src}}

	start := time.Now()
	var cutOff bool
	for result := range a.EnumerateUrlsWithCtx(t.Context(), "example.com", "", 0, 5, 100*time.Millisecond, WithCustomRateLimit(testRateLimitWithDuration("limited", 1, 5*time.Second))) {
		cutOff = cutOff || errors.Is(result.Error, ErrMaxEnumTime)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("enumeration took %s with a maximum of 100ms", took)
	}
	if !cutOff {
		t.Error("the source is not reported as cut off")
	}
	if src.sent != 1 {
		t.Errorf("sent %d requests, want 1", src.sent)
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

func TestKeepStatusCodeSources(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "plain"}, &fakeDatedSource{fakeSource{name: "dated"}}, &fakeStatusSource{fakeSource{name: "status"}}}}
	a.KeepStatusCodeSources()
	if len(a.sources) != 1 || a.sources[0].Name() != "status" {
		t.Fatalf("sources = %v, want only status", a.sources)
	}
}

func TestEnumerateSetsStatusCodes(t *testing.T) {
	src := &fakeSource{name: "status"}
	a := &Agent{sources: []source.Source{src}}
	want := session.StatusCodes{Match: []string{"200"}, Filter: []string{"404"}}
	for range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, time.Minute, WithStatusCodes(want)) {
	}
	if !reflect.DeepEqual(src.statusCodes, want) {
		t.Fatalf("session status codes = %+v, want %+v", src.statusCodes, want)
	}
}

func TestEnumerateRejectsInvalidStatusCodes(t *testing.T) {
	src := &fakeSource{name: "status"}
	a := &Agent{sources: []source.Source{src}}
	var errs int
	for result := range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, time.Minute, WithStatusCodes(session.StatusCodes{Match: []string{".*"}})) {
		if result.Type == source.Error {
			errs++
		}
	}
	if errs != 1 || src.ran {
		t.Fatalf("errors = %d, source ran = %v, want 1 error and no source run", errs, src.ran)
	}
}

type fakeDatedSource struct{ fakeSource }

type fakeStatusSource struct{ fakeSource }

func (s *fakeStatusSource) SupportsStatusCodes() {}

func (s *fakeDatedSource) SupportsDateRange() {}

// fakeRequestSource sends its requests one after another through the session
type fakeRequestSource struct {
	fakeSource
	url      string
	requests int
	sent     int
}

func (s *fakeRequestSource) Run(ctx context.Context, _ string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	go func() {
		defer close(results)
		for range s.requests {
			resp, err := sess.SimpleGet(ctx, s.url)
			sess.DiscardHTTPResponse(resp)
			if err == nil {
				s.sent++
			}
		}
	}()
	return results
}

type fakeSource struct {
	name        string
	block       bool
	emit        []string
	dateRange   session.DateRange
	statusCodes session.StatusCodes
	ran         bool
}

func (s *fakeSource) Run(ctx context.Context, _ string, sess *session.Session) <-chan source.Result {
	s.dateRange = sess.DateRange
	s.statusCodes = sess.StatusCodes
	s.ran = true
	results := make(chan source.Result)
	go func() {
		defer close(results)
		for _, value := range s.emit {
			results <- source.Result{Source: s.name, Value: value}
		}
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

type captureWriter struct {
	buf *bytes.Buffer
}

func (c captureWriter) Write(data []byte, _ levels.Level) {
	c.buf.Write(data)
}

// Excluding a source that does not exist is a silent no-op: the delete
// misses and the user believes a source was left out while it still runs.
// The -s path already warns for unknown names; -es must do the same.
func TestNewWarnsOnUnknownExcludedSource(t *testing.T) {
	var buf bytes.Buffer
	gologger.DefaultLogger.SetWriter(captureWriter{buf: &buf})
	// the runner sets LevelWarning in configureOutput; gologger's default
	// LevelInfo would hide warnings
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	t.Cleanup(func() {
		gologger.DefaultLogger.SetWriter(writer.NewCLI())
		gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
	})

	_ = New(nil, []string{"nosuchsource"}, false)
	require.Contains(t, buf.String(), "nosuchsource")
}

// A zero maxEnumTime means no time limit: results must flow and no source may
// be reported as cut off.
func TestEnumerateWithZeroMaxEnumTimeRunsUnlimited(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "fast", emit: []string{"http://example.com/a"}}}}

	var values []string
	for result := range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, 0) {
		if result.Type == source.Error {
			t.Errorf("unexpected error result: %v", result.Error)
			continue
		}
		values = append(values, result.Value)
	}
	if !slices.Equal(values, []string{"http://example.com/a"}) {
		t.Errorf("values = %v, want [http://example.com/a]", values)
	}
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

func TestEnumerateKeepsOnlyURLsUnderPathPrefix(t *testing.T) {
	src := &fakeSource{name: "list", emit: []string{
		"https://example.com/api/v1",
		"https://WWW.Example.com/API",
		"https://example.com./api/v2",
		"example.com/api/v3",
		"www.example.com/api?r=https://x.com/",
		"example.com/api/x?next=http://a/b",
		"https://example.com/login",
		"https://sub.example.com/api",
		"example.com/login?r=http://example.com/api",
		"sub.example.com/api",
	}}
	a := &Agent{sources: []source.Source{src}}
	var got []string
	for result := range a.EnumerateUrlsWithCtx(context.Background(), "example.com", "", 0, 5, time.Minute, WithPathPrefix("/api")) {
		if result.Type == source.Url {
			got = append(got, result.Value)
		}
	}
	if want := []string{"https://example.com/api/v1", "https://WWW.Example.com/API", "https://example.com./api/v2", "example.com/api/v3", "www.example.com/api?r=https://x.com/", "example.com/api/x?next=http://a/b"}; !slices.Equal(got, want) {
		t.Fatalf("urls = %v, want %v", got, want)
	}
}

func TestSharedRateLimiterEndsWaitAtMaxEnumTime(t *testing.T) {
	var requests int
	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests++ }))
	defer server.Close()
	a := &Agent{sources: []source.Source{&sharedLimitSource{fakeSource{name: "limited"}, server.URL}}}
	limiter := a.NewRateLimiter(0, testRateLimitWithDuration("limited", 1, time.Hour))

	for _, wantCutOff := range []bool{false, true} { // the first enumeration takes the only request
		maxEnumTime := time.Duration(0)
		if wantCutOff {
			maxEnumTime = 50 * time.Millisecond
		}
		var cutOff bool
		for result := range a.EnumerateUrlsWithCtx(t.Context(), "example.com", "", 0, 5, maxEnumTime, WithRateLimiter(limiter)) {
			cutOff = cutOff || errors.Is(result.Error, ErrMaxEnumTime)
		}
		if cutOff != wantCutOff {
			t.Errorf("cut off = %v, want %v", cutOff, wantCutOff)
		}
	}
	if requests != 1 {
		t.Errorf("sent %d requests, want 1", requests)
	}
}

func TestNewRateLimiter(t *testing.T) {
	a := &Agent{sources: []source.Source{&fakeSource{name: "global"}, &fakeSource{name: "own"}}}
	own := testRateLimitWithDuration("own", 5, time.Minute)
	for _, tc := range []struct {
		name   string
		global int
		custom *CustomRateLimit
		want   map[string]uint
	}{
		{"no limits", 0, nil, map[string]uint{}},
		{"negative limit", -1, nil, map[string]uint{}},
		{"only a source limit", 0, own, map[string]uint{"own": 5}},
		{"source limit overrides the global one", 2, own, map[string]uint{"global": 2, "own": 5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := make(map[string]uint)
			for name, limiter := range a.NewRateLimiter(tc.global, tc.custom).limiters {
				got[name] = limiter.GetLimit()
			}
			require.Equal(t, tc.want, got)
		})
	}
}

// sharedLimitSource sends one request for each enumeration
type sharedLimitSource struct {
	fakeSource
	url string
}

func (s *sharedLimitSource) Run(ctx context.Context, _ string, sess *session.Session) <-chan source.Result {
	results := make(chan source.Result)
	go func() {
		defer close(results)
		resp, _ := sess.SimpleGet(ctx, s.url)
		sess.DiscardHTTPResponse(resp)
	}()
	return results
}
