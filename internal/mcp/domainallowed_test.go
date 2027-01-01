package mcp

import "testing"

func TestDomainAllowed(t *testing.T) {
	const allow = "example.com, foo.test"
	cases := map[string]bool{
		"example.com":     true,
		"www.example.com": true,
		"foo.test":        true,
		"a.b.foo.test":    true,
		"evil.com":        false,
		"notexample.com":  false,
		"":                false,
	}
	for d, want := range cases {
		if got := domainAllowed(d, allow); got != want {
			t.Errorf("domainAllowed(%q) = %v, want %v", d, got, want)
		}
	}
	if domainAllowed("example.com", "") {
		t.Error("empty allowlist should deny")
	}
}
