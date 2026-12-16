package runner

import (
	"net"
	"net/url"
	"strings"

	"github.com/pkg/errors"
)

var (
	ErrEmptyInput = errors.New("empty data")
)

func sanitize(data string) (string, error) {
	data = strings.Trim(data, "\n\t\"'` ")
	if data == "" {
		return "", ErrEmptyInput
	}
	return data, nil
}

// normalizeQuery reduces input such as https://example.com/path or
// example.com:8080 to a lowercase hostname without a trailing dot, which is
// what sources and scope validation expect.
func normalizeQuery(query string) string {
	// A bare IPv6 address would otherwise have its last group parsed as a port.
	if net.ParseIP(query) != nil {
		return query
	}
	raw := query
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return query
	}
	return strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
}

// queryPathPrefix returns the path of input such as example.com/api, or ""
// when the input names a whole host
func queryPathPrefix(query string) string {
	if net.ParseIP(query) != nil {
		return ""
	}
	raw := query
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Path == "/" {
		return ""
	}
	return parsed.Path
}

// underPathPrefix reports whether rawURL is on host and under pathPrefix. Like
// the CDX prefix match, it treats www.host as host and ignores case.
func underPathPrefix(rawURL, host, pathPrefix string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	if trimWWW(strings.ToLower(parsed.Hostname())) != trimWWW(host) {
		return false
	}
	return strings.HasPrefix(strings.ToLower(parsed.Path), strings.ToLower(pathPrefix))
}

func trimWWW(host string) string {
	return strings.TrimPrefix(host, "www.")
}
