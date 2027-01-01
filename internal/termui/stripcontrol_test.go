package termui

import "testing"

func TestStripControl(t *testing.T) {
	cases := map[string]string{
		"plain":          "plain",
		"tab\there":      "tab\there",
		"esc\x1b[2Jhere": "esc[2Jhere",
		"bell\x07":       "bell",
		"del\x7f":        "del",
		"c1\x9bhere":     "c1here",
	}
	for in, want := range cases {
		if got := stripControl(in); got != want {
			t.Errorf("stripControl(%q) = %q, want %q", in, got, want)
		}
	}
}
