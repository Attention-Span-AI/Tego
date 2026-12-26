// SPDX-License-Identifier: AGPL-3.0-only

package nameentry

import "testing"

func TestClass(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]struct {
		lit    string
		prefix bool
		ok     bool
	}{
		".env":    {".env", false, true},
		".ENV":    {".env", false, true},
		"ab":      {"ab", false, true},
		"a":       {},
		"secret*": {"secret", true, true},
		"Sec*":    {"sec", true, true},
		"ab*":     {},
		"*.pem":   {},
		"se*ret":  {},
		"a?c":     {},
		"[ab]c":   {},
		"se\\c":   {},
		"*":       {},
	} {
		lit, prefix, ok := Class(in)
		if lit != want.lit || prefix != want.prefix || ok != want.ok {
			t.Errorf("Class(%q) = %q, %v, %v; want %q, %v, %v", in, lit, prefix, ok, want.lit, want.prefix, want.ok)
		}
	}
}

func TestMatches(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		lit    string
		prefix bool
		name   string
		want   bool
	}{
		{".env", false, ".env", true}, {".env", false, ".ENV", true}, {".env", false, ".env.bak", false}, {".env", false, "", false},
		{"secret", true, "secret", true}, {"secret", true, "SECRET.txt", true}, {"secret", true, "secre", false},
		{"secret", true, "my-secret", false}, {"secret", true, "secr\u00e9t", false},
	} {
		if got := Matches(c.lit, c.prefix, c.name); got != c.want {
			t.Errorf("Matches(%q, %v, %q) = %v, want %v", c.lit, c.prefix, c.name, got, c.want)
		}
	}
}

func TestKeyBounds(t *testing.T) {
	t.Parallel()
	long := make([]byte, LiteralMax+1)
	for i := range long {
		long[i] = 'a'
	}
	if _, ok := Key("", false); ok {
		t.Error("an empty literal has a key")
	}
	if _, ok := Key(string(long[:LiteralMax]), true); !ok {
		t.Error("the longest literal has no key")
	}
	if _, ok := Key(string(long), false); ok {
		t.Error("a literal over the cap has a key")
	}
	a, _ := Key("Secret", true)
	b, _ := Key("secret", true)
	c, _ := Key("secret", false)
	if a != b || a == c || a>>63 != 0 || a&(1<<62) == 0 || c&(1<<62) != 0 {
		t.Errorf("keys: folded prefix %x and %x, exact %x", a, b, c)
	}
}

func TestMinimalLeads(t *testing.T) {
	t.Parallel()
	got := MinimalLeads(map[string]bool{".env": true, ".env.": true, "secret": true})
	if len(got) != 2 || got[0] != ".env" || got[1] != "secret" {
		t.Errorf("MinimalLeads = %v", got)
	}
	if Lead("abcdefghij") != "abcdefgh" || Lead("abc") != "abc" {
		t.Error("Lead is the first eight bytes")
	}
}
