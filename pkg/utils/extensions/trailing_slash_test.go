package extensions

import "testing"

func TestValidatePathTrailingSlash(t *testing.T) {
	filter := NewValidator(nil, nil, false)
	for _, u := range []string{
		"http://example.com/a.png",
		"http://example.com/a.png/",
		"http://example.com/a.png//",
		"http://example.com/a.PNG/",
		"example.com/img/logo.svg/",
	} {
		if filter.ValidatePath(u) {
			t.Errorf("ValidatePath(%q) = true, want false (image filtered by default)", u)
		}
	}
	for _, u := range []string{"http://example.com/a.js/", "http://example.com/dir/", "http://example.com/"} {
		if !filter.ValidatePath(u) {
			t.Errorf("ValidatePath(%q) = false, want true", u)
		}
	}

	match := NewValidator([]string{".php"}, nil, true)
	if !match.ValidatePath("http://example.com/index.php/") {
		t.Errorf("match list: ValidatePath with trailing slash on .php = false, want true")
	}
	if match.ValidatePath("http://example.com/index.html/") {
		t.Errorf("match list: ValidatePath with trailing slash on .html = true, want false")
	}
}
