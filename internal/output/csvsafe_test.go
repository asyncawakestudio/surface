package output

import "testing"

func TestCSVSafe(t *testing.T) {
	cases := map[string]string{
		"=cmd":   "'=cmd",
		"+1":     "'+1",
		"-1":     "'-1",
		"@x":     "'@x",
		"\tx":    "'\tx",
		"\rx":    "'\rx",
		"normal": "normal",
		"":       "",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q, want %q", in, got, want)
		}
	}
}
