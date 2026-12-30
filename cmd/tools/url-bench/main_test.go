package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The test binary stands in for a tool: with URL_BENCH_OUTPUT set it writes a file
// and a log like one, then fails.
func TestMain(m *testing.M) {
	output := os.Getenv("URL_BENCH_OUTPUT")
	if output == "" {
		os.Exit(m.Run())
	}
	if err := os.WriteFile(output, []byte("http://example.com/a\nhttps://www.example.com/a/\nhttps://other.test/\n"), 0o644); err != nil {
		panic(err)
	}
	fmt.Fprintln(os.Stderr, "[WRN] Could not run source wayback: 503")
	os.Exit(3)
}

func TestRun(t *testing.T) {
	name := filepath.Join(t.TempDir(), "run")
	t.Setenv("URL_BENCH_OUTPUT", name+".txt")
	fake := tool{name: "fake", path: os.Args[0], args: func(string, string, string, time.Duration) []string { return nil }}

	r := fake.run("example.com", "wayback", name, time.Minute)
	require.Equal(t, urls("example.com/a"), r.urls)
	require.Equal(t, "exit status 3, [WRN] Could not run source wayback: 503", r.note)

	fake.path = "no-such-tool"
	require.Contains(t, fake.run("example.com", "wayback", filepath.Join(t.TempDir(), "run"), time.Minute).note, "no-such-tool")
}

func TestToolArgs(t *testing.T) {
	want := map[string]string{
		"urlfinder": "-d example.com -s waybackarchive -o out.txt -ndef -duc -nc -max-time 10",
		"gau":       "--subs --verbose --providers wayback --o out.txt example.com",
		"waymore":   "-i example.com -mode U -f --providers wayback -oU out.txt",
	}
	tools := newTools("a", "b", "c")
	require.Len(t, tools, len(want))
	for i, tool := range tools {
		require.Equal(t, string("abc"[i]), tool.path)
		require.Equal(t, want[tool.name], strings.Join(tool.args("example.com", "wayback", "out.txt", 10*time.Minute), " "))
	}
}

func TestValidTimeout(t *testing.T) {
	for timeout, want := range map[time.Duration]bool{
		time.Minute:      true,
		10 * time.Minute: true,
		90 * time.Second: false,
		30 * time.Second: false,
		0:                false,
		-time.Minute:     false,
	} {
		require.Equal(t, want, validTimeout(timeout), timeout)
	}
}

func TestNormalize(t *testing.T) {
	for line, want := range map[string]string{
		"http://example.com":                      "example.com",
		"https://www.Example.com:443/A/?b=1#c":    "example.com/A?b=1",
		"HTTP://api.example.com:80/v1//":          "api.example.com/v1",
		"http://example.com:8080/a":               "example.com:8080/a",
		"https://example.com:80/a":                "example.com:80/a",
		"http://example.com:443/a":                "example.com:443/a",
		"http://user:pw@example.com/a@b":          "example.com/a@b",
		"https://example.com?next=http://x.test/": "example.com?next=http://x.test/",
		"https://example.com/100%":                "example.com/100%",
		"https://example.com/a/?c=2&b=1&c=1":      "example.com/a?b=1&c=1&c=2",
		"https://example.com/a?":                  "example.com/a",
		"https://example.com/a?b=1&&":             "example.com/a?b=1",
		"https://notexample.com/":                 "",
		"https://example.com.other.test/":         "",
		"https://other.test/?u=example.com":       "",
		"ftp://example.com/a":                     "",
		"[INF] Found 3 urls for example.com":      "",
		"":                                        "",
	} {
		got, ok := normalize(line, "example.com")
		require.Equal(t, want, got, line)
		require.Equal(t, want != "", ok, line)
	}
}

func TestLastWarning(t *testing.T) {
	for output, want := range map[string]string{
		"[INF] Found 0 urls":      "",
		"[WRN] first\n[ERR] last": "[ERR] last",
		"Wayback - [ 503 ] The Wayback Machine is unavailable\nbye": "Wayback - [ 503 ] The Wayback Machine is unavailable",
		"[ WARN ] Some pages were not read\nbye":                    "[ WARN ] Some pages were not read",
		`level=warning msg="error reading config: not found"`:       "",
		`level=warning msg="a|b"`:                                   `level=warning msg="a/b"`,
		"[WRN] " + strings.Repeat("x", 200):                         "[WRN] " + strings.Repeat("x", 154) + "...",

		// waymore has no tag on these; the report has its own note for the timeout
		"YOUR MEMORY USAGE REACHED 96% SO THE PROGRAM WAS STOPPED. DATA IS LIKELY TO BE INCOMPLETE.\n\n": "YOUR MEMORY USAGE REACHED 96% SO THE PROGRAM WAS STOPPED. DATA IS LIKELY TO BE INCOMPLETE.",
		"[ WARN ] cause\nTHE PROGRAM WAS STOPPED. DATA IS LIKELY TO BE INCOMPLETE.\n\n":                  "[ WARN ] cause",
	} {
		require.Equal(t, want, lastWarning(output), output)
	}
}

func TestOrder(t *testing.T) {
	tools := []tool{{name: "a"}, {name: "b"}, {name: "c"}}
	for domain, want := range []string{"abc bca cab abc", "cba acb bac cba", "abc bca cab abc"} {
		var got []string
		for run := range 4 {
			var names string
			for _, t := range order(tools, run, domain) {
				names += t.name
			}
			got = append(got, names)
		}
		require.Equal(t, want, strings.Join(got, " "))
	}
}

func TestSplitList(t *testing.T) {
	require.Equal(t, []string{"a.com", "b.com"}, splitList("A.com, b.com,,a.com"))
}

func TestWriteReport(t *testing.T) {
	var report strings.Builder
	writeReport(&report, "example.com", []string{"wayback", "urlscan"}, []string{"urlfinder", "gau"}, results{
		"wayback": {
			"urlfinder": {{urls: urls("a", "b", "c"), took: 2 * time.Second}, {urls: urls("a", "b", "d"), took: 61 * time.Second}},
			"gau":       {{urls: urls("a", "e")}, {urls: urls(), note: "stopped at the timeout"}},
		},
		"urlscan": {
			"urlfinder": {{urls: urls("e")}, {urls: urls("e")}},
			"gau":       {{urls: urls()}, {urls: urls()}},
		},
	})
	require.Equal(t, `
### example.com

| Source | Tool | URLs per run | Only this tool | In every run | Time per run | Notes |
|---|---|---|---|---|---|---|
| wayback | urlfinder | 3, 3 | 3 | 50.0% | 2s, 1m1s |  |
| wayback | gau | 2, 0 | 1 | 0.0% | 0s, 0s | run 2: stopped at the timeout |
| urlscan | urlfinder | 1, 1 | 1 | 100.0% | 0s, 0s |  |
| urlscan | gau | 0, 0 | 0 | - | 0s, 0s |  |
| **all** | urlfinder | 5 in total | 3 | | | |
| **all** | gau | 2 in total | 0 | | | |
`, report.String())
}

func urls(list ...string) map[string]struct{} {
	set := make(map[string]struct{})
	for _, u := range list {
		set[u] = struct{}{}
	}
	return set
}
