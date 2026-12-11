package agent

import "testing"

// ContainsAny must report true when ANY element of s2 is in s1, not only
// when the first element of s2 is.
func TestContainsAnyChecksEveryElement(t *testing.T) {
	if !ContainsAny([]string{"a", "b", "c"}, []string{"x", "b"}) {
		t.Error("ContainsAny([]string{\"a\",\"b\",\"c\"}, []string{\"x\",\"b\"}) = false, want true: the second element of s2 is in s1")
	}
	if ContainsAny([]string{"a", "b"}, []string{"x", "y"}) {
		t.Error("ContainsAny([]string{\"a\",\"b\"}, []string{\"x\",\"y\"}) = true, want false: no element of s2 is in s1")
	}
	if ContainsAny([]string{"a"}, []string{}) {
		t.Error("ContainsAny with an empty s2 = true, want false")
	}
}
