package scope

import (
	"testing"

	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func TestManagerValidate(t *testing.T) {
	t.Run("url", func(t *testing.T) {
		manager, err := NewManager([]string{`example`}, []string{`logout\.php`}, "dn", false)
		require.NoError(t, err, "could not create scope manager")

		parsed, _ := urlutil.Parse("https://test.com/index.php/example")
		validated, err := manager.Validate(parsed.URL, "test.com")
		require.NoError(t, err, "could not validate url")
		require.True(t, validated, "could not get correct in-scope validation")

		parsed, _ = urlutil.Parse("https://test.com/logout.php")
		validated, err = manager.Validate(parsed.URL, "another.com")
		require.NoError(t, err, "could not validate url")
		require.False(t, validated, "could not get correct out-scope validation")
	})

	t.Run("host", func(t *testing.T) {
		t.Run("dn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "dn", false)
			require.NoError(t, err, "could not create scope manager")

			// the domain name is compared, so a name that merely contains
			// the target's is a different name and out of scope
			for host, want := range map[string]bool{
				"https://test.com/":          true,
				"https://a.test.com/":        true,
				"https://test.net/":          true,
				"https://test.co.uk/":        true,
				"https://testanother.com/":   false,
				"https://notexample.com/":    false,
				"https://test.com.evil.net/": false,
			} {
				parsed, _ := urlutil.Parse(host)
				validated, err := manager.Validate(parsed.URL, "test.com")
				require.NoError(t, err, "could not validate host")
				require.Equal(t, want, validated, host)
			}
		})

		t.Run("rdn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("https://subdomain.example.com/logout.php")
			validated, err := manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")
		})

		t.Run("rdn-label-boundary", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			testCases := []struct {
				host string
				root string
				want bool
			}{
				// Valid domains and subdomains
				{"https://example.com/", "example.com", true},
				{"https://www.example.com/", "example.com", true},
				{"https://deep.sub.example.com/", "example.com", true},

				// Case-insensitive matching
				{"https://EXAMPLE.COM/", "example.com", true},
				{"https://api.EXAMPLE.COM/", "example.com", true},

				// Trailing dot on hostname only
				{"https://example.com./", "example.com", true},
				{"https://api.example.com./", "example.com", true},

				// Trailing dot on target only
				{"https://api.example.com/", "example.com.", true},

				// Trailing dots on both hostname and target
				{"https://api.example.com./", "example.com.", true},

				// Lookalike domains must be rejected
				{"https://badexample.com/", "example.com", false},
				{"https://totallyfakeexample.com/", "example.com", false},
				{"https://example.com.evil.net/", "example.com", false},
				{"https://evil-example.com/", "example.com", false},
			}

			for _, tc := range testCases {
				parsed, err := urlutil.Parse(tc.host)
				require.NoError(t, err, "could not parse host: %s", tc.host)

				validated, err := manager.Validate(parsed.URL, tc.root)
				require.NoError(t, err, "could not validate host: %s", tc.host)

				require.Equal(t, tc.want, validated, "host=%s root=%s", tc.host, tc.root)
			}
		})

		t.Run("case-insensitive", func(t *testing.T) {
			for _, field := range []string{"dn", "rdn"} {
				manager, err := NewManager(nil, nil, field, false)
				require.NoError(t, err, "could not create scope manager")

				for _, tc := range []struct {
					host, root string
					want       bool
				}{
					{"https://WWW.EXAMPLE.COM/Path", "example.com", true},
					{"https://www.Example.com/", "example.com", true},
					{"https://www.example.com/", "EXAMPLE.COM", true},
					{"https://www.other.com/", "EXAMPLE.COM", false},
				} {
					parsed, _ := urlutil.Parse(tc.host)
					validated, err := manager.Validate(parsed.URL, tc.root)
					require.NoError(t, err, "could not validate host")
					require.Equal(t, tc.want, validated, "%s %s vs %s", field, tc.host, tc.root)
				}
			}
		})

		t.Run("localhost", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "rdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("http://localhost:8082/logout.php")
			validated, err := manager.Validate(parsed.URL, "localhost")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")
		})

		t.Run("fqdn", func(t *testing.T) {
			manager, err := NewManager(nil, nil, "fqdn", false)
			require.NoError(t, err, "could not create scope manager")

			parsed, _ := urlutil.Parse("https://test.com/index.php")
			validated, err := manager.Validate(parsed.URL, "test.com")
			require.NoError(t, err, "could not validate host")
			require.True(t, validated, "could not get correct in-scope validation")

			parsed, _ = urlutil.Parse("https://subdomain.example.com/logout.php")
			validated, err = manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err, "could not validate host")
			require.False(t, validated, "could not get correct out-scope validation")

			parsed, _ = urlutil.Parse("https://example.com/logout.php")
			validated, err = manager.Validate(parsed.URL, "another.com")
			require.NoError(t, err, "could not validate host")
			require.False(t, validated, "could not get correct out-scope validation")
		})
	})
}

func TestGetDomainRDNandDN(t *testing.T) {
	rdn, dn, err := getDomainRDNandRDN("test.projectdiscovery.io")
	require.Nil(t, err, "could not get domain rdn and dn")
	require.Equal(t, "projectdiscovery.io", rdn, "could not get correct rdn")
	require.Equal(t, "projectdiscovery", dn, "could not get correct dn")
}

func TestValidateDNSZonedIPv6AndCustomScope(t *testing.T) {
	t.Run("zoned IPv6 does not spoof rdn or dn scope", func(t *testing.T) {
		for _, field := range []string{"rdn", "dn"} {
			manager, err := NewManager(nil, nil, field, false)
			require.NoError(t, err)

			parsed, err := urlutil.Parse("http://[::1%25.example.com]/")
			require.NoError(t, err)

			validated, err := manager.Validate(parsed.URL, "example.com")
			require.NoError(t, err)
			require.False(t, validated, "field=%s allowed zoned IPv6 %q", field, parsed.Hostname())
		}
	})

	t.Run("custom regex strips IPv6 zone identifier", func(t *testing.T) {
		manager, err := NewManager(nil, nil, `\.example\.com$`, false)
		require.NoError(t, err)

		parsed, err := urlutil.Parse("http://[::1%25.example.com]/")
		require.NoError(t, err)

		validated, err := manager.Validate(parsed.URL, "example.com")
		require.NoError(t, err)
		require.False(t, validated, "custom regex matched zoned IPv6 %q", parsed.Hostname())
	})

	t.Run("custom regex does not fall through for IP matching rootHostname", func(t *testing.T) {
		manager, err := NewManager(nil, nil, `^api\.example\.com$`, false)
		require.NoError(t, err)

		parsed, err := urlutil.Parse("http://127.0.0.1/")
		require.NoError(t, err)

		validated, err := manager.Validate(parsed.URL, "127.0.0.1")
		require.NoError(t, err)
		require.False(t, validated, "custom regex fell through to IP equality")
	})
}

func TestValidateDNSIPEquality(t *testing.T) {
	manager, err := NewManager(nil, nil, "rdn", false)
	require.NoError(t, err)

	cases := []struct {
		host, root string
		want       bool
	}{
		{"127.0.0.1", "127.0.0.1", true},
		{"::ffff:127.0.0.1", "127.0.0.1", true},
		{"fe80::1%eth0", "fe80::1%eth0", true},
		{"fe80::1%eth0", "fe80::1%eth1", false},
		{"example.com", "127.0.0.1", false},
		{"127.0.0.1", "example.com", false},
	}

	for _, c := range cases {
		got, err := manager.validateDNS(c.host, c.root)
		require.NoError(t, err)
		require.Equal(t, c.want, got, "host=%s root=%s", c.host, c.root)
	}
}
