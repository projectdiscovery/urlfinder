package resolve

import "testing"

// A wildcard domain answers for a label that does not exist, so its addresses
// say nothing about a host that also has one of its own. A host is only
// indistinguishable from the wildcard when every address it resolved to is a
// wildcard address; one real address among them makes it a real host.
func TestWildcardOnlyNeedsEveryAddressToBeAWildcard(t *testing.T) {
	wildcard := map[string]struct{}{"203.0.113.7": {}, "2001:db8::7": {}}

	cases := []struct {
		name  string
		hosts []string
		want  bool
	}{
		{"every address is a wildcard address", []string{"203.0.113.7", "2001:db8::7"}, true},
		{"a real address among wildcard ones", []string{"203.0.113.7", "198.51.100.9"}, false},
		{"no wildcard address at all", []string{"198.51.100.9"}, false},
		{"no address resolved", nil, false},
	}
	for _, c := range cases {
		if got := wildcardOnly(c.hosts, wildcard); got != c.want {
			t.Errorf("%s: wildcardOnly(%v) = %v, want %v", c.name, c.hosts, got, c.want)
		}
	}
}
