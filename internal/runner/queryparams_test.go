package runner

import (
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	"github.com/projectdiscovery/urlfinder/pkg/utils/scope"
)

type listSource struct {
	source.Source
	urls []string
}

func (s *listSource) Name() string { return "list" }

func (s *listSource) Run(_ context.Context, _ string, _ *session.Session) <-chan source.Result {
	results := make(chan source.Result, len(s.urls))
	for _, u := range s.urls {
		results <- source.Result{Source: s.Name(), Type: source.Url, Value: u}
	}
	close(results)
	return results
}

func TestEnumerateIgnoreQueryParams(t *testing.T) {
	src := &listSource{urls: []string{
		"https://example.com/item?id=1",
		"https://example.com/item?id=2",
		"https://example.com/item?id=3&ref=a",
		"https://example.com/item?ref=b&id=4",
		"https://example.com/item",
		"https://example.com/other?id=1",
		"https://EXAMPLE.com/item?id=5",
	}}
	agent.AllSources[src.Name()] = src
	t.Cleanup(func() { delete(agent.AllSources, src.Name()) })
	scopeManager, err := scope.NewManager(nil, nil, "rdn", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, tt := range []struct {
		ignore bool
		want   int
	}{{false, 7}, {true, 4}} {
		r := &Runner{
			options:      &Options{Timeout: 5, MaxEnumerationTime: 1, IgnoreQueryParams: tt.ignore},
			agent:        agent.New([]string{src.Name()}, nil, false),
			scopeManager: scopeManager,
		}
		var output bytes.Buffer
		if err := r.EnumerateSingleQuery("example.com", []io.Writer{&output}); err != nil {
			t.Fatal(err)
		}
		got := strings.Fields(output.String())
		if len(got) != tt.want {
			t.Errorf("-iqp=%v: got %d urls %v, want %d", tt.ignore, len(got), got, tt.want)
		}
		if tt.ignore && !slices.Contains(got, "https://example.com/item?id=1") {
			t.Errorf("-iqp: first url of a group was not kept: %v", got)
		}
	}
}

func TestQueryParamsKey(t *testing.T) {
	same := [][2]string{
		{"https://example.com/a?x=1&y=2", "https://example.com/a?y=3&x=4"},
		{"https://Example.com/a?x=1", "https://example.com/a?x="},
		{"https://example.com/a?x=1&x=2", "https://example.com/a?x=3"},
	}
	for _, p := range same {
		if queryParamsKey(p[0]) != queryParamsKey(p[1]) {
			t.Errorf("%s and %s should share a key", p[0], p[1])
		}
	}
	different := [][2]string{
		{"https://example.com/a?x=1", "https://example.com/a?y=1"},
		{"https://example.com/a?x=1", "https://example.com/b?x=1"},
		{"https://example.com/a?x=1", "http://example.com/a?x=1"},
		{"https://example.com/A?x=1", "https://example.com/a?x=1"},
	}
	for _, p := range different {
		if queryParamsKey(p[0]) == queryParamsKey(p[1]) {
			t.Errorf("%s and %s should not share a key", p[0], p[1])
		}
	}
}
