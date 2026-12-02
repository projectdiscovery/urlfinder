package extractor

import (
	"regexp"
)

// RegexUrlExtractor is a concrete implementation of the RegexUrlExtractor interface, using regex for extraction.
type RegexUrlExtractor struct {
	extractor *regexp.Regexp
}

// NewRegexUrlExtractor creates a new regular expression to extract urls
func NewRegexUrlExtractor(query string) (*RegexUrlExtractor, error) {
	query = regexp.QuoteMeta(query)
	// The text must be a url (or a bare host) whose host is the query or a
	// subdomain of it on a label boundary. Anything the url can carry after the
	// host is allowed: a port, a path, a query string or a fragment. Host names
	// and schemes are case-insensitive, and labels may contain underscores.
	extractor, err := regexp.Compile(`(?i)^(?:https?://)?(?:(?:[^/@?#\s:\\]+(?::[^/@?#\s\\]*)?|:[^/@?#\s\\]*)@)?(?:www\.)?(?:[a-z0-9_-]+\.)*` + query + `\.?(?::\d{1,5})?(?:[/?#].*)?$`)
	if err != nil {
		return nil, err
	}
	return &RegexUrlExtractor{extractor: extractor}, nil
}

// Extract implements the UrlExtractor interface, using the regex to find urls in the given text.
func (re *RegexUrlExtractor) Extract(text string) []string {
	matches := re.extractor.FindAllString(text, -1)
	return matches
}
