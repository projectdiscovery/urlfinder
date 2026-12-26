package runner

import (
	"io"
	"reflect"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
)

// statusRangeSource is a rangeSource that can limit results to status codes.
type statusRangeSource struct{ *rangeSource }

func (statusRangeSource) SupportsStatusCodes() {}

func TestInitializeAgentKeepsOnlyStatusCodeSourcesWhenCodesAreSet(t *testing.T) {
	tests := []struct {
		name      string
		options   Options
		wantPlain bool
		wantCodes session.StatusCodes
	}{
		{name: "no codes runs every source", wantPlain: true},
		{name: "match", options: Options{MatchCodes: []string{"200"}}, wantCodes: session.StatusCodes{Match: []string{"200"}}},
		{name: "filter", options: Options{FilterCodes: []string{"404"}}, wantCodes: session.StatusCodes{Filter: []string{"404"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plain := &rangeSource{name: "codesplain"}
			coded := &rangeSource{name: "codessupported"}
			agent.AllSources[plain.name] = plain
			agent.AllSources[coded.name] = statusRangeSource{coded}
			t.Cleanup(func() {
				delete(agent.AllSources, plain.name)
				delete(agent.AllSources, coded.name)
			})
			tt.options.Timeout = 5
			tt.options.MaxEnumerationTime = 1
			tt.options.Sources = []string{plain.name, coded.name}
			runner := &Runner{options: &tt.options}
			runner.initializeAgent()

			if err := runner.EnumerateSingleQuery("example.com", []io.Writer{io.Discard}); err != nil {
				t.Fatal(err)
			}
			if plain.ran != tt.wantPlain {
				t.Errorf("source without status code support ran = %v, want %v", plain.ran, tt.wantPlain)
			}
			if !coded.ran {
				t.Error("source with status code support did not run")
			}
			if !reflect.DeepEqual(coded.statusCodes, tt.wantCodes) {
				t.Errorf("session status codes = %+v, want %+v", coded.statusCodes, tt.wantCodes)
			}
		})
	}
}

func TestValidateOptionsChecksStatusCodes(t *testing.T) {
	tests := []struct {
		name    string
		match   []string
		filter  []string
		wantErr bool
	}{
		{name: "no codes"},
		{name: "match and filter", match: []string{"200", "301"}, filter: []string{"404"}},
		{name: "match class", match: []string{"2xx"}, wantErr: true},
		{name: "filter out of range", filter: []string{"999"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			options := &Options{URLs: []string{"example.com"}, Timeout: 5, MaxEnumerationTime: 1, MatchCodes: tt.match, FilterCodes: tt.filter}
			if err := options.validateOptions(); (err != nil) != tt.wantErr {
				t.Fatalf("validateOptions() = %v, want error = %v", err, tt.wantErr)
			}
		})
	}
}
