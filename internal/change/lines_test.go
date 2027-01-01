package change

import "testing"

func TestWithLine(t *testing.T) {
	for _, test := range []struct {
		text    string
		present bool
		want    string
	}{
		{"", true, "x\n"}, {"a", true, "a\nx\n"}, {"a\nx\nb\n", true, "a\nx\nb\n"},
		{"a\nx\nb\nx\n", false, "a\nb\n"}, {"x\n", false, ""}, {"a\n", false, "a\n"},
	} {
		if got := WithLine(test.text, "x", test.present); got != test.want {
			t.Errorf("%q %v: %q", test.text, test.present, got)
		}
	}
}
