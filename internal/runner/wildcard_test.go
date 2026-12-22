package runner

import (
	"bytes"
	"context"
	"io"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/utils/scope"
)

func TestEnumerateStripsWildcardOnlyFromHost(t *testing.T) {
	for in, want := range map[string]string{
		"https://*.example.com/login":                 "https://example.com/login",
		"*.example.com":                               "example.com",
		"https://example.com/search?glob=*.pdf":       "https://example.com/search?glob=*.pdf",
		"https://example.com/assets/*.js":             "https://example.com/assets/*.js",
		"https://*.example.com/a#*.b":                 "https://example.com/a#*.b",
		"https://www.example.com?next=https://*.x.io": "https://www.example.com?next=https://*.x.io",
		"www.example.com/r?u=https://*.x.io":          "www.example.com/r?u=https://*.x.io",
	} {
		t.Run(in, func(t *testing.T) {
			src := &listSource{urls: []string{in}}
			agent.AllSources[src.Name()] = src
			t.Cleanup(func() { delete(agent.AllSources, src.Name()) })
			scopeManager, err := scope.NewManager(nil, nil, "rdn", true)
			if err != nil {
				t.Fatal(err)
			}
			r := &Runner{
				options:      &Options{Timeout: 5, MaxEnumerationTime: 1, NoScope: true},
				agent:        agent.New([]string{src.Name()}, nil, false),
				scopeManager: scopeManager,
			}
			var out bytes.Buffer
			if err := r.EnumerateSingleQueryWithCtx(context.Background(), "example.com", []io.Writer{&out}); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != want+"\n" {
				t.Errorf("output %q, want %q", got, want+"\n")
			}
		})
	}
}
