package extensions

import (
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
	extension := strings.ToLower(path.Ext(strings.TrimRight(u.Path, "/")))
	if extension == "" && len(e.extensionsMatch) > 0 {
		return false
	}
	if len(e.extensionsMatch) > 0 {
		if _, ok := e.extensionsMatch[extension]; ok {
			return true
		}
		return false
	}

	if _, ok := e.extensionsFilter[extension]; ok {
		return false
	}
	return true
}

func normalizeExtension(extension string) string {
	extension = strings.ToLower(extension)
	if strings.HasPrefix(extension, ".") {
		return extension
	}
	return "." + extension
}
