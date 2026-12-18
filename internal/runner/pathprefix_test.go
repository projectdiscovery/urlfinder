package runner

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/utils/scope"
)

func TestEnumerateSingleQueryScopesToPathPrefix(t *testing.T) {
	src := &listSource{urls: []string{
		"https://example.com/api",
		"https://www.example.com/API/v1?x=1",
		"http://example.com:8080/apiv2",
		"https://example.com/docs/api",
		"https://sub.example.com/api/v1",
	}}
	agent.AllSources[src.Name()] = src
	t.Cleanup(func() { delete(agent.AllSources, src.Name()) })
	scopeManager, err := scope.NewManager(nil, nil, "rdn", false)
	if err != nil {
		t.Fatal(err)
	}

	for input, want := range map[string]string{
		"example.com/api":       "https://example.com/api\nhttps://www.example.com/API/v1?x=1\nhttp://example.com:8080/apiv2\n",
		"https://example.com/":  "https://example.com/api\nhttps://www.example.com/API/v1?x=1\nhttp://example.com:8080/apiv2\nhttps://example.com/docs/api\nhttps://sub.example.com/api/v1\n",
		"sub.example.com/api/":  "https://sub.example.com/api/v1\n",
		"example.com/api?q=1#f": "https://example.com/api\nhttps://www.example.com/API/v1?x=1\nhttp://example.com:8080/apiv2\n",
	} {
		r := &Runner{
			options:      &Options{Timeout: 5, MaxEnumerationTime: 1},
			agent:        agent.New([]string{src.Name()}, nil, false),
			scopeManager: scopeManager,
		}
		var output bytes.Buffer
		if err := r.EnumerateSingleQuery(input, []io.Writer{&output}); err != nil {
			t.Fatal(err)
		}
		if got := sortedLines(output.String()); !slices.Equal(got, sortedLines(want)) {
			t.Errorf("input %q: output %q, want %q", input, got, sortedLines(want))
		}
	}
}

func TestEnumerateMultipleUrlsNamesPathInputFileAfterHost(t *testing.T) {
	src := &listSource{urls: []string{"https://example.com/api/v1", "https://example.com/docs"}}
	agent.AllSources[src.Name()] = src
	t.Cleanup(func() { delete(agent.AllSources, src.Name()) })

	dir := t.TempDir()
	r := &Runner{
		options: &Options{Timeout: 5, MaxEnumerationTime: 1, OutputDirectory: dir},
		agent:   agent.New([]string{src.Name()}, nil, false),
	}
	if err := r.EnumerateMultipleUrls(strings.NewReader("https://example.com/api\n"), nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "example.com.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "https://example.com/api/v1\n"; string(got) != want {
		t.Errorf("output %q, want %q", got, want)
	}
}

func TestSplitQueryPathPrefix(t *testing.T) {
	for input, want := range map[string]string{
		"example.com":                 "",
		"example.com/":                "",
		"https://example.com":         "",
		"example.com/api":             "/api",
		"https://Example.com:443/a/b": "/a/b",
		"example.com/api/?q=1":        "/api/",
		"2001:db8::1":                 "",
		"[2001:db8::1]:443/x":         "/x",
		"/api":                        "",
	} {
		if _, got := splitQuery(input); got != want {
			t.Errorf("splitQuery(%q) path = %q, want %q", input, got, want)
		}
	}
}

func sortedLines(s string) []string {
	return slices.Sorted(slices.Values(strings.Fields(s)))
}
