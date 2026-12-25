package runner

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	"github.com/projectdiscovery/urlfinder/pkg/source"
	"github.com/projectdiscovery/urlfinder/pkg/utils/scope"
)

type fakeSource struct {
	source.Source
	query        string
	runCount     int
	firstRunOnly bool
}

func (s *fakeSource) Name() string { return "fake" }

func (s *fakeSource) Run(_ context.Context, query string, _ *session.Session) <-chan source.Result {
	s.query = query
	results := make(chan source.Result, 1)
	s.runCount++
	if !s.firstRunOnly || s.runCount == 1 {
		results <- source.Result{Source: s.Name(), Type: source.Url, Value: "https://www.example.com/login"}
	}
	close(results)
	return results
}

func TestEnumerateMultipleUrlsNamesOutputFileAfterHost(t *testing.T) {
	fake := &fakeSource{}
	agent.AllSources[fake.Name()] = fake
	t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

	dir := t.TempDir()
	runner := &Runner{
		options: &Options{Timeout: 5, MaxEnumerationTime: 1, OutputDirectory: dir},
		agent:   agent.New([]string{fake.Name()}, nil, false),
	}
	if err := runner.EnumerateMultipleUrls(strings.NewReader("https://example.com/\n"), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com.txt")); err != nil {
		t.Error(err)
	}
}

func TestEnumerateMultipleUrlsSkipsInputWithoutHost(t *testing.T) {
	fake := &fakeSource{}
	agent.AllSources[fake.Name()] = fake
	t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

	dir := filepath.Join(t.TempDir(), "out")
	// the name an empty host would give the output file
	neighbour := dir + ".txt"
	if err := os.WriteFile(neighbour, []byte("keep\n"), 0600); err != nil {
		t.Fatal(err)
	}
	runner := &Runner{
		options: &Options{Timeout: 5, MaxEnumerationTime: 1, OutputDirectory: dir},
		agent:   agent.New([]string{fake.Name()}, nil, false),
	}
	if err := runner.EnumerateMultipleUrls(strings.NewReader("*.\n*..\n.\n..\n...\nexample.com\n"), nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(neighbour); err != nil || string(got) != "keep\n" {
		t.Errorf("file beside the output directory is %q, %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "example.com.txt")); err != nil {
		t.Error(err)
	}
}

func TestEnumerateMultipleUrlsPreservesOutputForRepeatedHost(t *testing.T) {
	for _, tt := range []struct {
		name         string
		firstRunOnly bool
		want         string
	}{
		{"both queries return results", false, "https://www.example.com/login\nhttps://www.example.com/login\n"},
		{"second query returns no results", true, "https://www.example.com/login\n"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeSource{firstRunOnly: tt.firstRunOnly}
			agent.AllSources[fake.Name()] = fake
			t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

			dir := t.TempDir()
			outputFile := filepath.Join(dir, "example.com.txt")
			if err := os.WriteFile(outputFile, []byte("stale results\n"), 0600); err != nil {
				t.Fatal(err)
			}
			runner := &Runner{
				options: &Options{Timeout: 5, MaxEnumerationTime: 1, OutputDirectory: dir},
				agent:   agent.New([]string{fake.Name()}, nil, false),
			}
			input := strings.NewReader("example.com\nhttps://example.com\n")
			if err := runner.EnumerateMultipleUrls(input, nil); err != nil {
				t.Fatal(err)
			}

			got, err := os.ReadFile(outputFile)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("output %q, want %q", got, tt.want)
			}
		})
	}
}

func TestEnumerateSingleQueryAcceptsURLInput(t *testing.T) {
	fake := &fakeSource{}
	agent.AllSources[fake.Name()] = fake
	t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

	scopeManager, err := scope.NewManager(nil, nil, "rdn", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"example.com", "https://example.com", "http://example.com:8080/?q=1"} {
		runner := &Runner{
			options:      &Options{Timeout: 5, MaxEnumerationTime: 1},
			agent:        agent.New([]string{fake.Name()}, nil, false),
			scopeManager: scopeManager,
		}
		var output bytes.Buffer
		if err := runner.EnumerateSingleQuery(input, []io.Writer{&output}); err != nil {
			t.Fatal(err)
		}
		if fake.query != "example.com" {
			t.Errorf("input %q: source got query %q", input, fake.query)
		}
		if got, want := output.String(), "https://www.example.com/login\n"; got != want {
			t.Errorf("input %q: output %q, want %q", input, got, want)
		}
	}
}

func TestEnumerateSingleQueryNormalizesHostForm(t *testing.T) {
	fake := &fakeSource{}
	agent.AllSources[fake.Name()] = fake
	t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

	scopeManager, err := scope.NewManager(nil, nil, "rdn", false)
	if err != nil {
		t.Fatal(err)
	}

	for _, input := range []string{"Example.COM", "example.com.", "example.com:8080", "HTTPS://Example.COM.:8443/", "*.example.com", "https://*.example.com/"} {
		runner := &Runner{
			options:      &Options{Timeout: 5, MaxEnumerationTime: 1},
			agent:        agent.New([]string{fake.Name()}, nil, false),
			scopeManager: scopeManager,
		}
		var output bytes.Buffer
		if err := runner.EnumerateSingleQuery(input, []io.Writer{&output}); err != nil {
			t.Fatal(err)
		}
		if fake.query != "example.com" {
			t.Errorf("input %q: source got query %q", input, fake.query)
		}
		if got, want := output.String(), "https://www.example.com/login\n"; got != want {
			t.Errorf("input %q: output %q, want %q", input, got, want)
		}
	}
}

func TestNormalizeQueryKeepsIPv6(t *testing.T) {
	for _, input := range []string{"2001:db8::1", "::1"} {
		if got := normalizeQuery(input); got != input {
			t.Errorf("normalizeQuery(%q) = %q", input, got)
		}
	}
}

func TestNormalizeQueryIPForms(t *testing.T) {
	for input, want := range map[string]string{
		"2001:db8::1":                 "2001:db8::1",
		"::1":                         "::1",
		"::ffff:1.2.3.4":              "::ffff:1.2.3.4",
		"fe80::1%eth0":                "fe80::1%eth0",
		"[2001:db8::1]":               "2001:db8::1",
		"[2001:db8::1]:443":           "2001:db8::1",
		"[::1]:80":                    "::1",
		"https://[2001:db8::1]:443/x": "2001:db8::1",
		"[fe80::1%25eth0]:80":         "fe80::1%eth0",
		"1.2.3.4":                     "1.2.3.4",
		"1.2.3.4:8080":                "1.2.3.4",
		"http://1.2.3.4:80/a":         "1.2.3.4",
	} {
		if got := normalizeQuery(input); got != want {
			t.Errorf("normalizeQuery(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestEnumerateDisplayOutScope(t *testing.T) {
	fake := &fakeSource{}
	agent.AllSources[fake.Name()] = fake
	t.Cleanup(func() { delete(agent.AllSources, fake.Name()) })

	const found = "https://www.example.com/login\n"
	for _, tt := range []struct {
		name       string
		query      string
		inScope    []string
		outOfScope []string
		display    bool
		want       string
	}{
		{name: "field scope applied", query: "projectdiscovery.io"},
		{name: "field scope lifted", query: "projectdiscovery.io", display: true, want: found},
		{name: "out of scope regex kept", query: "projectdiscovery.io", outOfScope: []string{"login"}, display: true},
		{name: "out of scope regex kept in field scope", query: "example.com", outOfScope: []string{"login"}, display: true},
		{name: "in scope regex kept", query: "projectdiscovery.io", inScope: []string{"admin"}, display: true},
		{name: "in scope regex matched", query: "projectdiscovery.io", inScope: []string{"login"}, display: true, want: found},
	} {
		t.Run(tt.name, func(t *testing.T) {
			manager, err := scope.NewManager(tt.inScope, tt.outOfScope, "rdn", false)
			if err != nil {
				t.Fatal(err)
			}
			runner := &Runner{
				options:      &Options{Timeout: 5, MaxEnumerationTime: 1, DisplayOutScope: tt.display},
				agent:        agent.New([]string{fake.Name()}, nil, false),
				scopeManager: manager,
			}
			output := &bytes.Buffer{}
			if err := runner.EnumerateSingleQuery(tt.query, []io.Writer{output}); err != nil {
				t.Fatal(err)
			}
			if got := output.String(); got != tt.want {
				t.Errorf("output %q, want %q", got, tt.want)
			}
		})
	}
}
