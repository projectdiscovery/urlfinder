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

// splitQuery reduces input such as https://example.com/path,
// example.com:8080 or *.example.com to a lowercase hostname without a trailing
// dot, which is what sources and scope validation expect, and returns the path
// separately ("" when the input names a whole host).
func splitQuery(query string) (host, pathPrefix string) {
	// A bare IPv6 address would otherwise have its last group parsed as a port.
	if net.ParseIP(query) != nil {
		return query, ""
	}
	raw := query
	if !strings.Contains(raw, "://") {
		raw = "//" + raw
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return query, ""
	}
	// Sources already search subdomains, and match nothing for a literal "*."
	host = strings.TrimPrefix(parsed.Hostname(), "*.")
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if parsed.Path != "/" {
		pathPrefix = parsed.Path
	}
	return host, pathPrefix
}
