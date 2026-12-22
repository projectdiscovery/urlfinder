package runner

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const parseOptionsArgsEnv = "URLFINDER_TEST_PARSE_ARGS"

// ParseOptions terminates the process, so it is run in a child test process.
func TestParseOptionsExitCode(t *testing.T) {
	if args, ok := os.LookupEnv(parseOptionsArgsEnv); ok {
		os.Args = append([]string{"urlfinder"}, strings.Fields(args)...)
		ParseOptions()
		os.Exit(0)
	}

	tests := []struct {
		name string
		args string
		code int
	}{
		{name: "literal match bracket", args: "-d example.invalid -m=[", code: 0},
		{name: "literal filter bracket", args: "-d example.invalid -f=[", code: 0},
		{name: "zero timeout", args: "-d example.invalid -timeout=0", code: 1},
		{name: "negative timeout", args: "-d example.invalid -timeout=-1", code: 1},
		{name: "zero max-time", args: "-d example.invalid -max-time=0", code: 1},
		{name: "negative max-time", args: "-d example.invalid -max-time=-5", code: 1},
		{name: "negative rate limit", args: "-d example.invalid -rl=-1", code: 1},
		{name: "verbose and silent", args: "-d example.invalid -v -silent", code: 1},
		{name: "unknown rate limit source", args: "-d example.invalid -rls unknown=1/s", code: 1},
		{name: "version", args: "-version", code: 0},
		{name: "list sources", args: "-ls", code: 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			home := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^TestParseOptionsExitCode$")
			cmd.Env = append(os.Environ(),
				"HOME="+home,
				"XDG_CONFIG_HOME="+home,
				parseOptionsArgsEnv+"=-duc -nc "+tt.args,
			)
			output, err := cmd.CombinedOutput()

			code := 0
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else {
				require.NoError(t, err)
			}
			assert.Equal(t, tt.code, code, "output: %s", output)
		})
	}
}

func TestValidateOptionsNumericFlags(t *testing.T) {
	valid := func() *Options {
		return &Options{URLs: []string{"example.com"}, Timeout: 30, MaxEnumerationTime: 10}
	}
	require.NoError(t, valid().validateOptions())

	noLimit := valid()
	noLimit.RateLimit = 0 // 0 stays "no limit"
	require.NoError(t, noLimit.validateOptions())

	for name, mutate := range map[string]func(*Options){
		"zero max-time":      func(o *Options) { o.MaxEnumerationTime = 0 },
		"negative max-time":  func(o *Options) { o.MaxEnumerationTime = -5 },
		"negative timeout":   func(o *Options) { o.Timeout = -1 },
		"negative ratelimit": func(o *Options) { o.RateLimit = -1 },
	} {
		options := valid()
		mutate(options)
		require.Error(t, options.validateOptions(), name)
	}
}

func TestParseOptionsMatchFilterKeepCase(t *testing.T) {
	list := filepath.Join(t.TempDir(), "match.txt")
	require.NoError(t, os.WriteFile(list, []byte("/API/\n/Admin/\n"), 0o600))

	args := os.Args
	t.Cleanup(func() { os.Args = args })
	os.Args = []string{"urlfinder", "-d", "example.com", "-duc", "-m", list, "-f", `/\D+/edit,Logout`}

	options := ParseOptions()

	assert.Equal(t, goflags.StringSlice{"/API/", "/Admin/"}, options.Match)
	assert.Equal(t, goflags.StringSlice{`/\D+/edit`, "Logout"}, options.Filter)

	r := &Runner{options: options}
	assert.True(t, r.filterAndMatchUrl("https://example.com/API/users"))
	assert.False(t, r.filterAndMatchUrl("https://example.com/API/Logout"))
	assert.False(t, r.filterAndMatchUrl("https://example.com/API/user/edit"))
}

// An invalid proxy is only noticed deep inside session setup, where the
// warning is hidden in silent mode: the run prints nothing and exits 0, or
// worse, a nil proxy URL makes every request go out direct. Validate the
// flag up front like every other option.
func TestValidateProxyFlag(t *testing.T) {
	valid := func() *Options {
		return &Options{URLs: []string{"example.com"}, Timeout: 30, MaxEnumerationTime: 10}
	}

	for _, ok := range []string{"http://127.0.0.1:8080", "https://proxy.corp:3128", "socks5://127.0.0.1:1080", "socks5h://127.0.0.1:1080"} {
		o := valid()
		o.Proxy = ok
		require.NoError(t, o.validateOptions(), ok)
	}

	for name, proxy := range map[string]string{
		"broken url":     "://bad",
		"no scheme":      "127.0.0.1:8080",
		"missing host":   "http://",
		"unknown scheme": "ftp://127.0.0.1:21",
	} {
		o := valid()
		o.Proxy = proxy
		require.Error(t, o.validateOptions(), name)
	}

	o := valid()
	o.Proxy = "http://alice:s3cret@:bad"
	err := o.validateOptions()
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cret", "validation error must not echo proxy credentials")
}

// An unknown -es entry is always a typo: the delete in New misses and its
// warning is hidden in silent mode, so the source still runs. Reject it at
// startup like -rls already does.
func TestValidateRejectsUnknownExcludedSource(t *testing.T) {
	o := &Options{URLs: []string{"example.com"}, Timeout: 30, MaxEnumerationTime: 10}
	o.ExcludeSources = []string{"alienvault"}
	require.NoError(t, o.validateOptions())

	o.ExcludeSources = []string{"alienvaul"}
	require.Error(t, o.validateOptions())
}
