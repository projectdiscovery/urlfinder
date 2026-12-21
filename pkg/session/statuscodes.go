package session

import (
	"fmt"
	"strconv"
	"strings"
)

// StatusCodes keeps URLs captured with a Match code and drops URLs captured
// only with Filter codes. Codes are exact three-digit HTTP status codes.
type StatusCodes struct {
	Match  []string
	Filter []string
}

// IsSet reports whether any code is set
func (s StatusCodes) IsSet() bool {
	return len(s.Match) > 0 || len(s.Filter) > 0
}

// Validate checks every code is an HTTP status code
func (s StatusCodes) Validate() error {
	for _, set := range []struct {
		flag  string
		codes []string
	}{{"-mc", s.Match}, {"-fc", s.Filter}} {
		for _, code := range set.codes {
			n, err := strconv.Atoi(code)
			if err != nil || len(code) != 3 || n < 100 || n > 599 {
				return fmt.Errorf("invalid %s value %q: use HTTP status codes such as 200,301", set.flag, code)
			}
		}
	}
	return nil
}

// CDXFilters returns CDX filter parameters on field, the status column name
// of the index. regexModifier marks the expression as a regex, which differs
// by server: none on Wayback, "~" on pywb 2.x, which Common Crawl's index
// answers like even though its public repo pins pywb 0.x.
// CDX servers drop non-matching captures before collapsing, so a URL is kept
// when any of its captures passes.
func (s StatusCodes) CDXFilters(field, regexModifier string) []string {
	var filters []string
	if len(s.Match) > 0 {
		filters = append(filters, regexModifier+field+":^("+strings.Join(s.Match, "|")+")$")
	}
	if len(s.Filter) > 0 {
		filters = append(filters, "!"+regexModifier+field+":^("+strings.Join(s.Filter, "|")+")$")
	}
	return filters
}
