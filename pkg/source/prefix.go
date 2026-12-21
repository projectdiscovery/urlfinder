package source

import "strings"

// PathPrefixHosts returns the bare host and its www form so a prefix query
// covers both hosts that the CDX prefix match keeps apart.
func PathPrefixHosts(host string) []string {
	host = strings.ToLower(host)
	bare := strings.TrimPrefix(host, "www.")
	if bare == host {
		return []string{host, "www." + host}
	}
	return []string{bare, host}
}
