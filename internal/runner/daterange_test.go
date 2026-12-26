package runner

import (
	"context"
	"io"
	"sync"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
)

// rangeSource records the date range and status codes of the session it runs with.
type rangeSource struct {
	source.Source
	name string

	mu          sync.Mutex
	ran         bool
	dateRange   session.DateRange
	statusCodes session.StatusCodes
}

func (s *rangeSource) Name() string { return s.name }

func (s *rangeSource) Run(_ context.Context, _ string, sess *session.Session) <-chan source.Result {
	s.mu.Lock()
	s.ran = true
	s.dateRange = sess.DateRange
	s.statusCodes = sess.StatusCodes
	s.mu.Unlock()
	results := make(chan source.Result)
	close(results)
	return results
}

// datedRangeSource is a rangeSource that can limit results to a date range.
type datedRangeSource struct{ *rangeSource }

func (datedRangeSource) SupportsDateRange() {}

func registerRangeSources(t *testing.T) (undated *rangeSource, dated *rangeSource) {
	t.Helper()
	undated = &rangeSource{name: "rangeundated"}
	dated = &rangeSource{name: "rangedated"}
	agent.AllSources[undated.name] = undated
	agent.AllSources[dated.name] = datedRangeSource{dated}
	t.Cleanup(func() {
		delete(agent.AllSources, undated.name)
		delete(agent.AllSources, dated.name)
	})
	return undated, dated
}

func newRangeRunner(options *Options) *Runner {
	options.Timeout = 5
	options.MaxEnumerationTime = 1
	options.Sources = []string{"rangeundated", "rangedated"}
	runner := &Runner{options: options}
	runner.initializeAgent()
	return runner
}

func TestInitializeAgentKeepsOnlyDateRangeSourcesWhenRangeIsSet(t *testing.T) {
	tests := []struct {
		name        string
		options     Options
		wantUndated bool
		wantDated   bool
		wantRange   session.DateRange
	}{
		{name: "no range runs every source", wantUndated: true, wantDated: true},
		{name: "from", options: Options{From: "2023"}, wantDated: true, wantRange: session.DateRange{From: "2023"}},
		{name: "to", options: Options{To: "202406"}, wantDated: true, wantRange: session.DateRange{To: "202406"}},
		{name: "from and to", options: Options{From: "2023", To: "20240630"}, wantDated: true, wantRange: session.DateRange{From: "2023", To: "20240630"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			undated, dated := registerRangeSources(t)
			runner := newRangeRunner(&tt.options)

			if err := runner.EnumerateSingleQuery("example.com", []io.Writer{io.Discard}); err != nil {
				t.Fatal(err)
			}
			if undated.ran != tt.wantUndated {
				t.Errorf("source without date range support ran = %v, want %v", undated.ran, tt.wantUndated)
			}
			if dated.ran != tt.wantDated {
				t.Errorf("source with date range support ran = %v, want %v", dated.ran, tt.wantDated)
			}
			if dated.dateRange != tt.wantRange {
				t.Errorf("session date range = %+v, want %+v", dated.dateRange, tt.wantRange)
			}
		})
	}
}

func TestValidateOptionsChecksDateRange(t *testing.T) {
	tests := []struct {
		name    string
		from    string
		to      string
		wantErr bool
	}{
		{name: "no range"},
		{name: "from only", from: "2023"},
		{name: "to only", to: "202406"},
		{name: "year to day", from: "2023", to: "20240630"},
		{name: "same day", from: "20240630", to: "20240630"},
		{name: "from after to", from: "2024", to: "2023", wantErr: true},
		{name: "from after to by day", from: "20240701", to: "20240630", wantErr: true},
		{name: "from has a bad length", from: "202", wantErr: true},
		{name: "to has a bad length", to: "2024-06", wantErr: true},
		{name: "from is not a month", from: "202413", wantErr: true},
		{name: "to is not a day", to: "20240230", wantErr: true},
		{name: "from is not a number", from: "abcd", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{URLs: []string{"example.com"}, Timeout: 5, MaxEnumerationTime: 1, From: tt.from, To: tt.to}
			err := options.validateOptions()
			if (err != nil) != tt.wantErr {
				t.Fatalf("validateOptions() = %v, want error = %v", err, tt.wantErr)
			}
		})
	}
}

func TestDateRangeBuiltFromOptions(t *testing.T) {
	options := &Options{From: "2023", To: "20240630"}
	if got, want := options.dateRange(), (session.DateRange{From: "2023", To: "20240630"}); got != want {
		t.Fatalf("dateRange() = %+v, want %+v", got, want)
	}
	if (&Options{}).dateRange().IsSet() {
		t.Fatal("empty options produced a date range that is set")
	}
}
