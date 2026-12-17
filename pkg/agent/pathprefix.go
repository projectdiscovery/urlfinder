package agent

import (
	"net/url"
	"strings"
)

// underPathPrefix reports whether rawURL is on host and under pathPrefix. Like
// the CDX prefix match, it treats www.host as host and ignores case.
func underPathPrefix(rawURL, host, pathPrefix string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if trimWWW(strings.ToLower(parsed.Hostname())) != trimWWW(strings.ToLower(host)) {
		return false
	}
	return strings.HasPrefix(strings.ToLower(parsed.Path), strings.ToLower(pathPrefix))
}

func trimWWW(host string) string {
	return strings.TrimPrefix(host, "www.")
}
