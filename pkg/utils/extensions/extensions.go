package extensions

import (
	"net/url"
	"path"
	"strings"

	"github.com/projectdiscovery/gologger"
	urlutil "github.com/projectdiscovery/utils/url"
)

// defaultExtFilter denies only media and fonts. Archives, documents, source maps
// and text files stay in the output: a passive finder never fetches them, and
// they are often the findings that matter.
var defaultExtFilter = []string{
	// images
	".bmp", ".gif", ".gifv", ".ico", ".jpeg", ".jpg", ".png", ".psd", ".svg", ".tif", ".tiff", ".webp", ".xcf",
	// audio and video
	".3g2", ".3gp", ".avi", ".flv", ".h264", ".m4a", ".m4v", ".mkv", ".mov", ".mp3", ".mp4", ".mpeg", ".mpg", ".ogg", ".ogm", ".ogv", ".rm", ".vob", ".wav", ".webm", ".wmv",
	// fonts
	".eot", ".otf", ".ttf", ".woff", ".woff2",
}

// Validator is a validator for file extension
type Validator struct {
	extensionsMatch  map[string]struct{}
	extensionsFilter map[string]struct{}
}

// NewValidator creates a new extension validator instance
func NewValidator(extensionsMatch, extensionsFilter []string, noDefaultExtFilter bool) *Validator {
	validator := &Validator{
		extensionsMatch:  make(map[string]struct{}),
		extensionsFilter: make(map[string]struct{}),
	}

	for _, extension := range extensionsMatch {
		validator.extensionsMatch[normalizeExtension(extension)] = struct{}{}
	}
	if !noDefaultExtFilter {
		for _, item := range defaultExtFilter {
			validator.extensionsFilter[normalizeExtension(item)] = struct{}{}
		}
	}
	for _, extension := range extensionsFilter {
		validator.extensionsFilter[normalizeExtension(extension)] = struct{}{}
	}
	return validator
}

// ValidatePath returns true if an extension is allowed by the validator
func (e *Validator) ValidatePath(item string) bool {
	u, err := urlutil.Parse(item)
	if err != nil {
		gologger.Warning().Msgf("validatepath: failed to parse url %v got %v", item, err)
		return false
	}
	// A trailing slash does not change the file the path names, so "/a.png/"
	// has the extension .png just like "/a.png".
	itemPath := u.Path
	if u.IsRelative {
		// A relative input keeps its escapes ("/a.jpg%20", "/a%2Ejpg"), while an
		// absolute URL arrives decoded. Decoding once here makes both spellings
		// read the same extension; an absolute path is never decoded twice.
		if decoded, decodeErr := url.PathUnescape(itemPath); decodeErr == nil {
			itemPath = decoded
		}
	}
	trimmed := strings.TrimRight(itemPath, "/")
	// Two readings of the same path. The stripped one sees through a path
	// parameter ("/a.jpg;v=1" is an image); the literal one keeps a semicolon
	// that is part of the file name ("/a;b.jpg" is an image too). A path is
	// filtered if either reading is filtered, and matched if either matches,
	// so neither reading can be used to slip past the other.
	stripped := fileExtension(trimmed)
	literal := strings.ToLower(path.Ext(trimmed))
	if stripped == "" && literal == "" && len(e.extensionsMatch) > 0 {
		return false
	}
	if len(e.extensionsMatch) > 0 {
		_, matchedStripped := e.extensionsMatch[stripped]
		_, matchedLiteral := e.extensionsMatch[literal]
		return matchedStripped || matchedLiteral
	}

	if _, filtered := e.extensionsFilter[stripped]; filtered {
		return false
	}
	if _, filtered := e.extensionsFilter[literal]; filtered {
		return false
	}
	return true
}

// fileExtension returns the extension of the last path segment, lowercased,
// after dropping what a server ignores: matrix/path parameters after a
// semicolon and trailing dots or spaces. "/a.jpg;v=1" and "/a.jpg." both name
// an image, and reading the extension straight off the path let the default
// filter pass both of them through.
func fileExtension(itemPath string) string {
	segment := path.Base(itemPath)
	if index := strings.IndexByte(segment, ';'); index >= 0 {
		segment = segment[:index]
	}
	segment = strings.TrimRight(segment, ". ")
	return strings.ToLower(path.Ext(segment))
}

func normalizeExtension(extension string) string {
	extension = strings.ToLower(extension)
	if strings.HasPrefix(extension, ".") {
		return extension
	}
	return "." + extension
}
