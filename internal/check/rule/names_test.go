// SPDX-License-Identifier: AGPL-3.0-only

package rule

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// entryRefused is the loader's refusal of one entry of a list, by its place.
var entryRefused = regexp.MustCompile(`: (fs|net|exec)\.[a-z_]+\.[0-9]+: `)

// The path a rule is made from is a record's, whatever characters it holds: the change is refused, or the file loads and
// one list has one entry more, that path. Nothing else of the file moves.
func TestARuleMadeFromAnyNameIsOneEntry(t *testing.T) {
	lists := func(text []byte) (map[string][]string, error) {
		c, _, err := agent.LoadBytes(cpath, text, nil)
		if err != nil {
			return nil, err
		}
		return map[string][]string{"write": c.FS.Write, "deny_read": c.FS.DenyRead, "deny_write": c.FS.DenyWrite, "ask": c.FS.Ask,
			"ask_read": c.FS.AskRead, "exec": c.Exec.Allow, "net": c.Net.Allow, "net ask": c.Net.Ask}, nil
	}
	before, err := lists([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	made := 0
	for _, name := range []string{"a # b", `a'b"c`, "a: b", "a\nb", "a\x1b[8mb", "a\rb", "a\u2028b", "a\u0085b", `a\nb`, "- a", "a b"} {
		for what, e := range map[string]*record.Event{
			"read": ev(t, record.KindFS, record.VerdictAllow, "unmatched", "", record.FSPayload{Op: "open", Path: "/p/proj/" + name}),
			"write": ev(t, record.KindRefused, "", "unmatched", record.ReasonWriteOutsideContract,
				record.RefusedPayload{Op: "open", Target: "/p/proj/" + name}),
			"exec": ev(t, record.KindRefused, "", "unmatched", record.ReasonExecNotAllowed, record.RefusedPayload{Op: "exec", Target: "/usr/bin/" + name}),
			"net":  ev(t, record.KindRefused, "", "unmatched", record.ReasonNetNotAllowed, record.RefusedPayload{Op: "connect", Target: name + ":443"}),
		} {
			for _, a := range []Action{Allow, Ask, Block} {
				res, err := apply(t, e, a, false)
				if errors.Is(err, ErrNothing) || errors.Is(err, ErrRefused) {
					continue
				}
				if err != nil {
					t.Fatalf("%s %q %s: %v", what, name, a, err)
				}
				after, err := lists(res.Text)
				if err != nil { // every caller compiles the text and refuses it: the one entry is what the schema does not take
					if n := strings.Count(err.Error(), agent.CodeSchema); n != 1 || !entryRefused.MatchString(err.Error()) {
						t.Errorf("%s %q %s: the text does not load: %v\n%s", what, name, a, err, res.Text)
					}
					continue
				}
				made++
				added := 0
				for k, was := range before {
					switch now := after[k]; {
					case slices.Equal(now, was):
					case len(now) == len(was)+1 && slices.Equal(now[:len(was)], was):
						added++
					default:
						t.Errorf("%s %q %s: %s was %q, is %q\n%s", what, name, a, k, was, now, res.Text)
					}
				}
				if added != 1 {
					t.Errorf("%s %q %s: %d lists have a new entry\n%s", what, name, a, added, res.Text)
				}
			}
		}
	}
	if made < 20 {
		t.Errorf("only %d of the names made a rule", made)
	}
}

// A run id with characters no run id has makes no rule.
func TestAnOddRunIDIsRefused(t *testing.T) {
	e := ev(t, record.KindFS, record.VerdictAllow, "unmatched", "", record.FSPayload{Op: "open", Path: "/p/proj/notes.txt"})
	for _, id := range []string{"r-1\nx", "r-1\u2028x", "r-1\x1b[8m"} {
		e.Run = id
		if _, err := apply(t, e, Block, false); !errors.Is(err, ErrRefused) {
			t.Errorf("run id %q: %v", id, err)
		}
	}
}
