// SPDX-License-Identifier: AGPL-3.0-only

package rows

import (
	"slices"
	"strings"
	"testing"
)

// TestScriptWords: the word an interpreter takes for its script, after its own options, and none where it runs code, a
// module or stdin, or only checks the script. elsewhere tells the option-given code from a vector with nothing in it.
func TestScriptWords(t *testing.T) {
	for _, tc := range []struct {
		line      string
		at        []int
		elsewhere bool
	}{
		{"python3 server.py", []int{0}, false},
		{"python3 -u -X dev server.py --port 1", []int{3}, false},
		{"python3.12 -Wignore -- server.py", []int{2}, false},
		{"python3 lint.py server.py", []int{0}, false},
		{"python3 -m black server.py", nil, true},
		{"python3 -c print(1) server.py", nil, true},
		{"python3", nil, false},
		{"python3 -", []int{0}, false}, // "-" is stdin, a word that names no file
		{"node --enable-source-maps server.js", []int{1}, false},
		{"node -r ./hook.js server.js", []int{2}, false},
		{"node -e 1 server.js", nil, true},
		{"node --check server.js", nil, true},
		{"nodejs server.js", []int{0}, false},
		{"bash -x serve.sh", []int{1}, false},
		{"bash -n serve.sh", nil, true},
		{"sh -c ./serve.sh", nil, true},
		{"perl -w serve.pl", []int{1}, false},
		{"perl -c serve.pl", nil, true},
		{"ruby -I lib serve.rb", []int{2}, false},
		{"git status", nil, false},
	} {
		words := strings.Fields(tc.line)
		at, elsewhere := Builtin().Lookup(words[0]).ScriptWords(words[1:])
		if !slices.Equal(at, tc.at) || elsewhere != tc.elsewhere {
			t.Errorf("%s: words %v, elsewhere %v; want %v, %v", tc.line, at, elsewhere, tc.at, tc.elsewhere)
		}
	}
	if at, _ := Builtin().Lookup("python3").ScriptWords([]string{"--not-an-option", "a.py", "b.py"}); !slices.Equal(at, []int{1, 2}) {
		t.Errorf("after an option the row does not list: words %v, want both", at)
	}
}
