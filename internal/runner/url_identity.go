package runner

import (
	urlpkg "net/url"
	"strings"
)

// dedupeKey returns the key two discovered URLs are compared by.
//
// Sources hand back the same resource written in different ways, and the queue
// used the raw string as its key, so the output could carry one URL twice when
// the copies differed only in ways a server does not distinguish:
//
//   - scheme or host case: HTTP://Example.COM/a is http://example.com/a
//   - a default port: https://example.com:443/a is https://example.com/a
//   - a fragment: /a#top is /a, the fragment never reaches the server
//
// Everything else stays distinct on purpose. Path case, a trailing slash and
// the order of query parameters can each name a different resource on a real
// server, so merging them would drop findings instead of duplicates. A URL that
// cannot be parsed keeps its raw form as the key: it is still de-duplicated
// against an identical copy of itself.
func dedupeKey(rawURL string) string {
	parsed, err := urlpkg.Parse(rawURL)
	if err != nil || parsed.Host == "" {
		return rawURL
	}

	parsed.Scheme = strings.ToLower(parsed.Scheme)
	// A zone identifier selects an interface, so its case is part of the
	// address's meaning; only the address itself is folded.
	host := parsed.Hostname()
	if zone := strings.IndexByte(host, '%'); zone >= 0 {
		host = strings.ToLower(host[:zone]) + host[zone:]
	} else {
		host = strings.ToLower(host)
	}
	if port := parsed.Port(); port != "" && !isDefaultPort(parsed.Scheme, port) {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		host += ":" + port
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	parsed.Host = host
	parsed.Fragment = ""
	parsed.RawFragment = ""

	return parsed.String()
}

func isDefaultPort(scheme, port string) bool {
	switch scheme {
	case "http":
		return port == "80"
	case "https":
		return port == "443"
	default:
		return false
	}
}
