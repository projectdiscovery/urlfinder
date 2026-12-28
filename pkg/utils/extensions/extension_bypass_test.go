package extensions

import "testing"

// A path parameter or a trailing dot does not change the file a URL names, so
// the default filter has to see through both.
func TestValidatePathSeesThroughPathParametersAndTrailingDots(t *testing.T) {
	validator := NewValidator(nil, nil, false)
	filtered := []string{
		"https://example.com/a.jpg",
		"https://example.com/a.jpg;v=1",
		"https://example.com/a.jpg;v=1;w=2",
		"https://example.com/a.jpg.",
		"https://example.com/a.jpg;v=1/",
		"https://example.com/a.PNG.",
		"https://example.com/a.woff2;download",
	}
	for _, item := range filtered {
		if validator.ValidatePath(item) {
			t.Errorf("%q passed the default extension filter", item)
		}
	}

	allowed := []string{
		"https://example.com/a",
		"https://example.com/a.html",
		"https://example.com/report.pdf",
		"https://example.com/v1.2/report",
	}
	for _, item := range allowed {
		if !validator.ValidatePath(item) {
			t.Errorf("%q was filtered, but it is not a media or font file", item)
		}
	}
}

// Match mode reads the same extension, so a parameter must not hide a match.
func TestValidatePathMatchesThroughPathParameters(t *testing.T) {
	validator := NewValidator([]string{"php", "js"}, nil, true)
	if !validator.ValidatePath("https://example.com/index.php;session=1") {
		t.Error("a .php path with a parameter should still match")
	}
	if validator.ValidatePath("https://example.com/index.html;session=1") {
		t.Error("a .html path must not match a php/js list")
	}
}
