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

// A relative path keeps its escapes, so the extension has to be read after one
// decode; an absolute path arrives decoded and must not be decoded twice.
func TestValidatePathDecodesRelativeEscapesOnce(t *testing.T) {
	validator := NewValidator(nil, nil, false)
	for _, item := range []string{"/a.jpg%20", "/a%2Ejpg", "/a.jpg%3Bv=1"} {
		if validator.ValidatePath(item) {
			t.Errorf("%q passed the default filter; its escapes hide a media extension", item)
		}
	}
	// An absolute URL arrives decoded once by the parser; decoding again would
	// turn this name into a .jpg and wrongly filter it.
	if !validator.ValidatePath("https://example.com/a%252Ejpg") {
		t.Error("an absolute path must not be decoded a second time")
	}
}

// A semicolon can be part of a file name, so the literal reading is kept beside
// the parameter-stripped one instead of replacing it.
func TestValidatePathKeepsLiteralSemicolonExtensions(t *testing.T) {
	validator := NewValidator(nil, nil, false)
	for _, item := range []string{
		"/a;b.jpg", "/a%3Bb.jpg", "https://example.com/a;b.png",
		// A parameter after a media extension, with a text extension behind it
		// or a dot before the parameter: both readings have to be consulted.
		"/a.jpg;v=1.txt", "/a.jpg.;v=1",
	} {
		if validator.ValidatePath(item) {
			t.Errorf("%q passed the default filter; its literal extension is media", item)
		}
	}
	matcher := NewValidator([]string{"php"}, nil, true)
	if !matcher.ValidatePath("/a;b.php") {
		t.Error("a literal .php after a semicolon should match")
	}
	if matcher.ValidatePath("/a;b.html") {
		t.Error("a literal .html must not match a php list")
	}
}
