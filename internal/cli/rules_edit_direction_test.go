// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRulesEditDirectionIsNotMovedByTheSessionFolders: the old text and the new one are compiled one after the other,
// and what a program of the person's makes or removes in a session folder in between (here a link that leads nowhere,
// in $SCREENDIR) changes neither the direction the edit is recorded with nor what it is said to allow.
func TestRulesEditDirectionIsNotMovedByTheSessionFolders(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\nfs:\n"
	one, two := []byte(head+"  write: [\"./a\"]\n"), []byte(head+"  write: [\"./a\", \"./b\"]\n")
	for _, tc := range []struct {
		name          string
		before, after []byte
		inOld         bool // the file is there for the old text's compile, not for the new one's
		want          rule.Direction
		allows        int
	}{
		{"narrowed while a file went", two, one, true, rule.Narrows, 0},
		{"narrowed while a file came", two, one, false, rule.Narrows, 0},
		{"widened while a file went", one, two, true, rule.Widens, 1},
		{"widened while a file came", one, two, false, rule.Widens, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistryWorld(t)
			for _, d := range []string{"a", "b"} {
				if err := os.Mkdir(filepath.Join(w.project, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			session := t.TempDir()
			t.Setenv("SCREENDIR", session)
			m, _, err := loadMachine(config.TrustAbort)
			if err != nil {
				t.Fatal(err)
			}
			compile := func(text []byte, there bool) *agent.RuleTable {
				link := filepath.Join(session, "gone")
				if there {
					if err := os.Symlink(filepath.Join(session, "nowhere"), link); err != nil {
						t.Fatal(err)
					}
				}
				compiled, _, err := compiledTable(t.Context(), m, filepath.Join(w.project, "agent.yaml"), text)
				if err != nil {
					t.Fatal(err)
				}
				rt := compiled.table
				if there {
					if err := os.Remove(link); err != nil {
						t.Fatal(err)
					}
				}
				row := slices.ContainsFunc(rt.FS, func(r agent.FSRule) bool { return r.Path == session && r.Kind == agent.FSDenyRead })
				if row != there {
					t.Fatalf("the table's row for the session folder: %v, want %v", row, there)
				}
				return rt
			}
			c := rule.CompareTables(compile(tc.before, tc.inOld), compile(tc.after, !tc.inOld))
			if c.Journal != tc.want || len(c.More) != tc.allows || len(c.Unordered) != 0 {
				t.Errorf("direction %s, allows %q, not compared %q: want %s and %d newly allowed", c.Journal, c.More, c.Unordered, tc.want, tc.allows)
			}
		})
	}
}

// editToText makes $VISUAL a script that replaces the file it is given with text.
func editToText(t *testing.T, text string) {
	t.Helper()
	next := filepath.Join(t.TempDir(), "next.yaml")
	if err := os.WriteFile(next, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(t.TempDir(), "ed.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncp "+next+" \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", script)
}

// TestRulesEditRecordsTheCompiledDirection: the journal line of a saved `tego rules edit` says which way the edit moves
// what the next run may do, from the compiled comparison of the old and the new text (as the dashboard's change does,
// ADR 0156): a narrowing is narrows, a widening widens, and what the comparison cannot call either is mixed: an
// entry swapped for another in the same family, one family widened beside another narrowed, an old file that did not
// compile. An undo reads its direction from the two texts, never from this word, so a narrowing recorded as such asks
// for no more than the edit did.
func TestRulesEditRecordsTheCompiledDirection(t *testing.T) {
	const head = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\n"
	for _, tc := range []struct{ name, before, after, want string }{
		{"a write entry removed",
			"fs:\n  write: [\"./a\", \"./b\"]\n", "fs:\n  write: [\"./a\"]\n", "narrows"},
		{"a write entry added",
			"fs:\n  write: [\"./a\"]\n", "fs:\n  write: [\"./a\", \"./b\"]\n", "widens"},
		{"a write entry swapped for another in the same family",
			"fs:\n  write: [\"./a\"]\n", "fs:\n  write: [\"./b\"]\n", "mixed"},
		{"one family widened and another narrowed",
			"fs:\n  write: [\"./a\"]\nexec:\n  allow: [\"/bin/sh\", \"/bin/true\"]\n",
			"fs:\n  write: [\"./a\", \"./b\"]\nexec:\n  allow: [\"/bin/sh\"]\n", "mixed"},
		{"a program that is not installed added",
			"exec:\n  allow: [\"/bin/sh\"]\n", "exec:\n  allow: [\"/bin/sh\", \"no-such-program-here\"]\n", "mixed"},
		{"the old file did not compile", "bogus: 1\n", "fs:\n  write: [\"./a\"]\n", "mixed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistryWorld(t)
			for _, d := range []string{"a", "b"} {
				if err := os.Mkdir(filepath.Join(w.project, d), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(w.project, "agent.yaml")
			if err := os.WriteFile(path, []byte(head+tc.before), 0o600); err != nil {
				t.Fatal(err)
			}
			editToText(t, head+tc.after)
			if code, out, errs := run(t, "rules", "edit", path); code != identity.ExitOK {
				t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
			}
			es, err := rulefile.History(w.runs, path)
			if err != nil || len(es) != 1 {
				t.Fatalf("journal %+v (%v): want one entry", es, err)
			}
			if es[0].Direction != tc.want {
				t.Errorf("the edit is recorded as %q, want %s", es[0].Direction, tc.want)
			}
		})
	}
}
