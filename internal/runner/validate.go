package runner

import (
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/formatter"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/urlfinder/pkg/agent"
	"github.com/projectdiscovery/urlfinder/pkg/session"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

// validateOptions validates the configuration options passed
func (options *Options) validateOptions() error {
	// Check if url, list of urls, or stdin info was provided.
	// If none was provided, then return.
	if len(options.URLs) == 0 && !options.Stdin {
		return errors.New("no input list provided")
	}

	// Both verbose and silent flags were used
	if options.Verbose && options.Silent {
		return errors.New("both verbose and silent mode specified")
	}

	if options.Timeout == 0 {
		return errors.New("timeout cannot be zero")
	}
	if options.Timeout < 0 {
		return errors.New("timeout cannot be negative")
	}

	// a zero or negative max-time expires the enumeration before any source
	// starts, so every run would return no urls
	if options.MaxEnumerationTime <= 0 {
		return errors.New("max-time must be at least 1 minute")
	}

	// 0 means no limit, a negative value would wrap to a huge unsigned rate
	if options.RateLimit < 0 {
		return errors.New("rate-limit cannot be negative")
	}

	if options.Match != nil {
		options.matchRegexes = make([]*regexp.Regexp, len(options.Match))
		var err error
		for i, re := range options.Match {
			if options.matchRegexes[i], err = compileMatchPattern(re); err != nil {
				return errors.New("invalid value for match regex option")
			}
		}
	}
	if options.Filter != nil {
		options.filterRegexes = make([]*regexp.Regexp, len(options.Filter))
		var err error
		for i, re := range options.Filter {
			if options.filterRegexes[i], err = compileMatchPattern(re); err != nil {
				return errors.New("invalid value for filter regex option")
			}
		}
	}

	if err := options.dateRange().Validate(); err != nil {
		return err
	}
	if err := options.statusCodes().Validate(); err != nil {
		return err
	}

	// an invalid proxy is otherwise only noticed inside session setup, where
	// silent mode hides the warning: the run exits 0 with no urls, or a nil
	// proxy URL makes requests go out direct
	if options.Proxy != "" {
		// do not echo options.Proxy in the error: it can carry credentials
		proxyURL, err := url.Parse(options.Proxy)
		if err != nil || proxyURL.Hostname() == "" {
			return fmt.Errorf("invalid proxy, use scheme://host:port (http, https, socks5 or socks5h)")
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("unsupported proxy scheme %q, use http, https, socks5 or socks5h", proxyURL.Scheme)
		}
	}

	sources := mapsutil.GetKeys(agent.AllSources)
	for source := range options.RateLimits.AsMap() {
		if !sliceutil.Contains(sources, source) {
			return fmt.Errorf("invalid source %s specified in -rls flag", source)
		}
	}

	// an unknown excluded source is always a typo: the delete in New misses
	// and its warning is hidden in silent mode, so the source the user meant
	// to leave out still runs
	for _, source := range options.ExcludeSources {
		if !sliceutil.Contains(sources, source) {
			return fmt.Errorf("invalid source %s specified in -es flag", source)
		}
	}
	return nil
}
func (options *Options) dateRange() session.DateRange {
	return session.DateRange{From: options.From, To: options.To}
}

func (options *Options) statusCodes() session.StatusCodes {
	return session.StatusCodes{Match: options.MatchCodes, Filter: options.FilterCodes}
}

func stripRegexString(val string) string {
	val = strings.ReplaceAll(val, ".", "\\.")
	val = strings.ReplaceAll(val, "*", ".*")
	return val
}

// compileMatchPattern compiles a -m or -f value. The flag text is "url or
// list of url" and * is the wildcard, so the value is quoted and * becomes
// .*. A value that is also a valid regex (for example /\D+/edit) is kept as
// an alternative. Text that is not a valid regex, such as c++ or [], matches
// literally instead of failing validation.
func compileMatchPattern(val string) (*regexp.Regexp, error) {
	glob := strings.ReplaceAll(regexp.QuoteMeta(val), `\*`, ".*")
	historical := stripRegexString(val)
	pattern := glob
	if historical != glob {
		if _, err := regexp.Compile(historical); err == nil {
			pattern = "(?:" + glob + ")|(?:" + historical + ")"
		}
	}
	return regexp.Compile(pattern)
}

// configureOutput configures the output on the screen
func (options *Options) configureOutput() {
	// gologger ranks warnings below its default info level, which would hide
	// source failures in a normal run
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	// If the user desires verbose output, show verbose output
	if options.Verbose {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelVerbose)
	}
	if options.NoColor {
		gologger.DefaultLogger.SetFormatter(formatter.NewCLI(true))
	}
	if options.Silent {
		gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
	}
}
