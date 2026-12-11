package scope

import (
	"net/url"
	"testing"
)

// When the target is itself a public suffix (e.g. co.uk), the domain-name
// part of the scope is empty. An empty dn must not turn the dn scope check
// into a match for every host on the internet (strings.Contains(x, "")).
func TestValidateDNScopeWithPublicSuffixTarget(t *testing.T) {
	m, err := NewManager(nil, nil, "dn", false)
	if err != nil {
		t.Fatalf("could not create scope manager: %v", err)
	}

	unrelated, _ := url.Parse("http://evil.io/x")
	if inScope, err := m.Validate(unrelated, "co.uk"); err != nil {
		t.Fatalf("validate: %v", err)
	} else if inScope {
		t.Error("dn scope with a public-suffix target matched an unrelated host")
	}

	under, _ := url.Parse("http://app.co.uk/x")
	if inScope, err := m.Validate(under, "co.uk"); err != nil {
		t.Fatalf("validate: %v", err)
	} else if !inScope {
		t.Error("dn scope with a public-suffix target did not match a host under the suffix")
	}
}
