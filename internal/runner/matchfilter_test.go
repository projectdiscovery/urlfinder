package runner

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/projectdiscovery/urlfinder/pkg/agent"
)

// -m/-f are documented as "url or list of url". A query string, a plus or
// brackets must match that text. A regex such as /\D+/edit must still match.
func TestMatchAndFilterLiteralURL(t *testing.T) {
	const (
		queryURL = "https://example.com/search?q=1"
		other    = "https://example.com/other"
		plusURL  = "https://example.com/c++"
		brackets = "https://example.com/file[]"
		regexURL = "https://example.com/user/edit"
	)
	src := &listSource{urls: []string{queryURL, other, plusURL, brackets, regexURL}}
	agent.AllSources[src.Name()] = src
	t.Cleanup(func() { delete(agent.AllSources, src.Name()) })

	run := func(t *testing.T, match, filter goflags.StringSlice) ([]string, error) {
		t.Helper()
		opts := &Options{
			URLs:               []string{"example.com"},
			Timeout:            30,
			MaxEnumerationTime: 10,
			Match:              match,
			Filter:             filter,
		}
		if err := opts.validateOptions(); err != nil {
			return nil, err
		}
		runner := &Runner{
			options: opts,
			agent:   agent.New([]string{src.Name()}, nil, false),
		}
		var output bytes.Buffer
		if err := runner.EnumerateSingleQuery("example.com", []io.Writer{&output}); err != nil {
			t.Fatalf("enumerate: %v", err)
		}
		got := strings.Fields(output.String())
		slices.Sort(got)
		return got, nil
	}

	got, err := run(t, goflags.StringSlice{queryURL}, nil)
	if err != nil {
		t.Errorf("match ?: %v", err)
	} else if !slices.Contains(got, queryURL) || slices.Contains(got, other) {
		t.Errorf("match ?: got %q", strings.Join(got, ","))
	}

	got, err = run(t, goflags.StringSlice{"https://example.com/search?q=*"}, nil)
	if err != nil {
		t.Errorf("match ? wildcard: %v", err)
	} else if !slices.Contains(got, queryURL) || slices.Contains(got, other) {
		t.Errorf("match ? wildcard: got %q", strings.Join(got, ","))
	}

	got, err = run(t, nil, goflags.StringSlice{queryURL})
	if err != nil {
		t.Errorf("filter ?: %v", err)
	} else if slices.Contains(got, queryURL) || !slices.Contains(got, other) {
		t.Errorf("filter ?: got %q", strings.Join(got, ","))
	}

	got, err = run(t, goflags.StringSlice{"c++"}, nil)
	if err != nil {
		t.Errorf("match c++: %v", err)
	} else if !slices.Contains(got, plusURL) || slices.Contains(got, other) {
		t.Errorf("match c++: got %q", strings.Join(got, ","))
	}

	got, err = run(t, nil, goflags.StringSlice{"file[]"})
	if err != nil {
		t.Errorf("filter []: %v", err)
	} else if slices.Contains(got, brackets) || !slices.Contains(got, other) {
		t.Errorf("filter []: got %q", strings.Join(got, ","))
	}

	got, err = run(t, nil, goflags.StringSlice{`/\D+/edit`})
	if err != nil {
		t.Errorf("filter regex: %v", err)
	} else if slices.Contains(got, regexURL) || !slices.Contains(got, other) {
		t.Errorf("filter regex: got %q", strings.Join(got, ","))
	}
}
