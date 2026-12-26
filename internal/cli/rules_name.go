// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"fmt"
	"regexp"

	"github.com/attention-span-ai/tego/internal/registry"
)

// rulesNameLine is a rules file's top-level name: line: up to its value, the value, and a comment or a line end of
// Windows after it.
var rulesNameLine = regexp.MustCompile(`(?m)^(\x{FEFF}?)name:[ \t]*("[^"\n]*"|'[^'\n]*'|[^#\r\n]*?)([ \t]+#.*|[ \t]*\r?)$`)

// withName is the text of a rules file with its own name: set to name, as a new first line when it has none. The
// parser has the last word: a name it does not read back is an error, never saved.
func withName(text []byte, name string) ([]byte, error) {
	var out []byte
	if l := rulesNameLine.FindSubmatchIndex(text); l != nil {
		out = fmt.Appendf(nil, "%sname: %s%s", text[:l[3]], name, text[l[6]:])
	} else {
		at := topOfRules(text)
		out = fmt.Appendf(nil, "%sname: %s\n%s", text[:at], name, text[at:])
	}
	if got, err := registry.NameIn(out); err != nil || got != name {
		return nil, fmt.Errorf("the rules cannot be given the name %s; write it in the file, on a line of its own: name: %s", name, name)
	}
	return out, nil
}

// topOfRules is where the first key of a rules file goes: after a byte order mark, and after the document marker when
// only comments, directives and empty lines come before it.
func topOfRules(text []byte) int {
	top := len(text) - len(bytes.TrimPrefix(text, []byte("\ufeff")))
	for at := top; at < len(text); {
		line, _, _ := bytes.Cut(text[at:], []byte("\n"))
		next := min(at+len(line)+1, len(text))
		switch line = bytes.TrimRight(line, " \t\r"); {
		case string(line) == "---":
			return next
		case len(line) > 0 && line[0] != '#' && line[0] != '%':
			return top
		}
		at = next
	}
	return top
}
