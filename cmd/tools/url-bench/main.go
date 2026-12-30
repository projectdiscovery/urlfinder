// url-bench compares urlfinder with gau and waymore on the sources they share:
// how many URLs each finds, how many only it finds, how much two runs agree, and
// how long it takes.
//
// The archives limit each client, so a source gets one tool at a time, with a
// pause in between, and the order of the tools changes with every run and domain.
// The tools run without their own filters and otherwise with their defaults.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type tool struct {
	name string
	path string
	// args returns the arguments that write the URLs of one source to a file, with
	// subdomains and without the tool's own filters
	args func(domain, source, output string, timeout time.Duration) []string
}

// the sources go by the names that gau and waymore share
var urlfinderSources = map[string]string{
	"wayback":     "waybackarchive",
	"commoncrawl": "commoncrawl",
	"urlscan":     "urlscan",
}

func newTools(urlfinder, gau, waymore string) []tool {
	return []tool{
		{"urlfinder", urlfinder, func(domain, source, output string, timeout time.Duration) []string {
			return []string{"-d", domain, "-s", urlfinderSources[source], "-o", output, "-ndef", "-duc", "-nc", "-max-time", strconv.Itoa(int(timeout.Minutes()))}
		}},
		{"gau", gau, func(domain, source, output string, _ time.Duration) []string {
			return []string{"--subs", "--verbose", "--providers", source, "--o", output, domain}
		}},
		{"waymore", waymore, func(domain, source, output string, _ time.Duration) []string {
			return []string{"-i", domain, "-mode", "U", "-f", "--providers", source, "-oU", output}
		}},
	}
}

type result struct {
	urls map[string]struct{}
	took time.Duration
	note string
}

// results holds the runs of a domain by source and tool
type results map[string]map[string][]result

func main() {
	log.SetFlags(log.Ltime)
	domains := flag.String("domains", "hackerone.com,projectdiscovery.io", "domains to search")
	sources := flag.String("sources", "wayback", "sources to compare: wayback, commoncrawl (can stop accepting connections, for all tools), urlscan (urlfinder needs an API key)")
	runs := flag.Int("runs", 3, "runs of each tool; with a multiple of 3 every tool is first equally often")
	timeout := flag.Duration("timeout", 10*time.Minute, "longest time for one run, in whole minutes")
	pause := flag.Duration("pause", 30*time.Second, "pause between two tools on the same source")
	out := flag.String("out", "url-bench", "new directory for the report, the URLs and the logs")
	urlfinder := flag.String("urlfinder", "urlfinder", "path to urlfinder")
	gau := flag.String("gau", "gau", "path to gau")
	waymore := flag.String("waymore", "waymore", "path to waymore")
	flag.Parse()

	tools := newTools(*urlfinder, *gau, *waymore)
	sourceList, domainList := splitList(*sources), splitList(*domains)
	for _, source := range sourceList {
		if urlfinderSources[source] == "" {
			log.Fatalf("unknown source %q", source)
		}
	}
	if len(sourceList) == 0 || len(domainList) == 0 || *runs < 1 || !validTimeout(*timeout) {
		log.Fatal("needs a source, a domain, -runs of at least 1 and a -timeout of 1m or more whole minutes")
	}
	for _, t := range tools {
		if _, err := exec.LookPath(t.path); err != nil {
			log.Fatal(err)
		}
	}
	// the tools append to a file that exists, so the directory has to be a new one
	if err := os.Mkdir(*out, 0o755); err != nil {
		log.Fatal(err)
	}

	all := make(map[string]results)
	for _, domain := range domainList {
		all[domain] = make(results)
		for _, source := range sourceList {
			all[domain][source] = make(map[string][]result)
		}
	}
	var wg sync.WaitGroup
	for _, source := range sourceList {
		wg.Go(func() {
			for run := range *runs {
				for i, domain := range domainList {
					for _, t := range order(tools, run, i) {
						name := filepath.Join(*out, fmt.Sprintf("%s-%s-%s-%d", domain, source, t.name, run+1))
						r := t.run(domain, source, name, *timeout)
						log.Printf("%s %s %s: %d URLs in %s %s", domain, source, t.name, len(r.urls), r.took.Round(time.Second), r.note)
						all[domain][source][t.name] = append(all[domain][source][t.name], r)
						time.Sleep(*pause)
					}
				}
			}
		})
	}
	wg.Wait()

	report, err := os.Create(filepath.Join(*out, "report.md"))
	if err != nil {
		log.Fatal(err)
	}
	w := io.MultiWriter(os.Stdout, report)
	var names []string
	for _, t := range tools {
		names = append(names, t.name)
	}
	if slices.Contains(sourceList, "commoncrawl") {
		_, _ = fmt.Fprintln(w, "\ncommoncrawl: urlfinder searches the newest index of each of the last five years, gau and waymore only the newest one.")
	}
	for _, domain := range domainList {
		writeReport(w, domain, sourceList, names, all[domain])
	}
	if err := report.Close(); err != nil {
		log.Fatal(err)
	}
}

// order rotates the tools with every run and reverses them for every other domain,
// so that they also take turns at coming right after each other
func order(tools []tool, run, domain int) []tool {
	first := run % len(tools)
	ordered := slices.Concat(tools[first:], tools[:first])
	if domain%2 == 1 {
		slices.Reverse(ordered)
	}
	return ordered
}

// validTimeout reports whether every tool can get the same time: urlfinder
// takes it in whole minutes.
func validTimeout(timeout time.Duration) bool {
	return timeout >= time.Minute && timeout%time.Minute == 0
}

// splitList splits a comma separated flag into lower case values without repeats
func splitList(value string) []string {
	var list []string
	for _, item := range strings.Split(strings.ToLower(value), ",") {
		if item = strings.TrimSpace(item); item != "" && !slices.Contains(list, item) {
			list = append(list, item)
		}
	}
	return list
}

// warningPattern matches the levels of urlfinder and gau, and the tags of waymore,
// which can be a status code. waymore puts no tag on the line saying that it stopped
// early because the memory of the machine ran low.
var warningPattern = regexp.MustCompile(`(?i)\[ *(wrn|warn|err|ftl|\d{3}) *\]|level=(warning|error|fatal)|memory usage reached`)

// run writes the URLs to name.txt and the log of the tool to name.log
func (t tool) run(domain, source, name string, timeout time.Duration) result {
	r := result{urls: make(map[string]struct{})}
	logFile, err := os.Create(name + ".log")
	if err != nil {
		r.note = err.Error()
		return r
	}
	defer func() { _ = logFile.Close() }()

	// urlfinder stops by itself at the timeout and writes what it has. The others
	// are interrupted a little later, on which waymore does the same; gau writes
	// while it runs.
	ctx, cancel := context.WithTimeout(context.Background(), timeout+30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, t.path, t.args(domain, source, name+".txt", timeout)...)
	cmd.Stderr = logFile
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = time.Minute // then it is killed

	start := time.Now()
	err = cmd.Run()
	r.took = time.Since(start)
	var notes []string
	if ctx.Err() != nil {
		notes = append(notes, "stopped at the timeout")
	} else if err != nil {
		notes = append(notes, err.Error())
	}
	logged, err := os.ReadFile(name + ".log")
	if err != nil {
		notes = append(notes, err.Error())
	}
	if warning := lastWarning(string(logged)); warning != "" {
		notes = append(notes, warning)
	}
	found, err := os.ReadFile(name + ".txt")
	if err != nil && !errors.Is(err, os.ErrNotExist) { // a tool can find nothing
		notes = append(notes, err.Error())
	}
	for line := range strings.Lines(string(found)) {
		if u, ok := normalize(strings.TrimSpace(line), domain); ok {
			r.urls[u] = struct{}{}
		}
	}
	r.note = strings.Join(notes, ", ")
	return r
}

// lastWarning returns the start of the last warning that a tool logged
func lastWarning(output string) string {
	const maxLength = 160
	for _, line := range slices.Backward(strings.Split(output, "\n")) {
		// gau warns when it has no config file
		if !warningPattern.MatchString(line) || strings.Contains(line, "error reading config") {
			continue
		}
		line = strings.ReplaceAll(strings.TrimSpace(line), "|", "/") // it goes into a table
		if len(line) > maxLength {
			line = strings.ToValidUTF8(line[:maxLength], "") + "..."
		}
		return line
	}
	return ""
}

// normalize reduces a URL to what tells two pages apart, without the scheme, www,
// the default port, the fragment and trailing slashes, and with a sorted query,
// because the archives merge such URLs and not every tool does. It reports
// false for a line that is not a URL of the domain. Archived URLs are often malformed, so it does
// not parse them.
func normalize(line, domain string) (string, bool) {
	scheme, rest, ok := strings.Cut(line, "://")
	scheme = strings.ToLower(scheme)
	if !ok || (scheme != "http" && scheme != "https") {
		return "", false
	}
	rest, _, _ = strings.Cut(rest, "#")
	host, path := rest, ""
	if i := strings.IndexAny(rest, "/?"); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	host = strings.ToLower(host[strings.LastIndex(host, "@")+1:])
	if scheme == "http" {
		host = strings.TrimSuffix(host, ":80")
	} else {
		host = strings.TrimSuffix(host, ":443")
	}
	name, _, _ := strings.Cut(host, ":")
	if name != domain && !strings.HasSuffix(name, "."+domain) {
		return "", false
	}
	path, query, _ := strings.Cut(path, "?")
	path = strings.TrimPrefix(host, "www.") + strings.TrimRight(path, "/")
	params := strings.FieldsFunc(query, func(c rune) bool { return c == '&' })
	if len(params) > 0 {
		slices.Sort(params)
		path += "?" + strings.Join(params, "&")
	}
	return path, true
}

func writeReport(w io.Writer, domain string, sources, tools []string, res results) {
	_, _ = fmt.Fprintf(w, "\n### %s\n\n| Source | Tool | URLs per run | Only this tool | In every run | Time per run | Notes |\n|---|---|---|---|---|---|---|\n", domain)
	total := make(map[string][]result)
	for _, source := range sources {
		for _, tool := range tools {
			runs := res[source][tool]
			total[tool] = append(total[tool], runs...)
			var counts, times, notes []string
			for i, r := range runs {
				counts = append(counts, strconv.Itoa(len(r.urls)))
				times = append(times, r.took.Round(time.Second).String())
				if r.note != "" {
					notes = append(notes, fmt.Sprintf("run %d: %s", i+1, r.note))
				}
			}
			_, _ = fmt.Fprintf(w, "| %s | %s | %s | %d | %s | %s | %s |\n", source, tool, strings.Join(counts, ", "),
				onlyIn(tool, res[source]), stability(runs), strings.Join(times, ", "), strings.Join(notes, "; "))
		}
	}
	for _, tool := range tools {
		_, _ = fmt.Fprintf(w, "| **all** | %s | %d in total | %d | | | |\n", tool, len(union(total[tool])), onlyIn(tool, total))
	}
}

func union(runs []result) map[string]struct{} {
	urls := make(map[string]struct{})
	for _, r := range runs {
		for u := range r.urls {
			urls[u] = struct{}{}
		}
	}
	return urls
}

// onlyIn counts the URLs that a tool found in any run and no other tool in any run
func onlyIn(name string, runs map[string][]result) int {
	urls := union(runs[name])
	for other := range runs {
		if other == name {
			continue
		}
		for u := range union(runs[other]) {
			delete(urls, u)
		}
	}
	return len(urls)
}

// stability is the share of the URLs of all runs that every single run found
func stability(runs []result) string {
	urls := union(runs)
	if len(runs) < 2 || len(urls) == 0 {
		return "-"
	}
	inEvery := 0
	for u := range urls {
		if !slices.ContainsFunc(runs, func(r result) bool { _, ok := r.urls[u]; return !ok }) {
			inEvery++
		}
	}
	return fmt.Sprintf("%.1f%%", 100*float64(inEvery)/float64(len(urls)))
}
