package source

import (
	"net"
	"strings"
)

// PathPrefixHosts returns the host forms a prefix query must cover: the host
// itself and its www or bare counterpart, which CDX prefix matching keeps apart.
func PathPrefixHosts(host string) []string {
	if net.ParseIP(host) != nil {
		return []string{host}
	}
	if len(host) > len("www.") && strings.HasPrefix(strings.ToLower(host), "www.") {
		return []string{host, host[len("www."):]}
	}
	return []string{host, "www." + host}
}
