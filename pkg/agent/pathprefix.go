package agent

import (
	"net/url"
	"strings"
)

// underPathPrefix reports whether rawURL is on host and under pathPrefix. Like
// the CDX prefix match, it treats www.host and host. as host and ignores case.
func underPathPrefix(rawURL, host, pathPrefix string) bool {
	// Sources may emit URLs without a scheme, which url.Parse would read as a path.
	// A "://" in the query or fragment (?next=https://...) is not a scheme.
	if i := strings.Index(rawURL, "://"); i < 0 || strings.ContainsAny(rawURL[:i], "/?#") {
		rawURL = "//" + rawURL
	}
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if canonicalHost(parsed.Hostname()) != canonicalHost(host) {
		return false
	}
	return strings.HasPrefix(strings.ToLower(parsed.Path), strings.ToLower(pathPrefix))
}

func canonicalHost(host string) string {
	return strings.TrimPrefix(strings.TrimSuffix(strings.ToLower(host), "."), "www.")
}
