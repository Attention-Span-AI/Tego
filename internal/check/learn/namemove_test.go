// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// refusedRename adds the line of a rename the built-in .env rule of scope refused, with both ends as the run's record
// holds them.
func (r *run) refusedRename(scope, from, to string) {
	e := r.add(record.KindFS, record.VerdictRefused, record.FSPayload{Op: record.FSRename, Path: from, Path2: to})
	e.Reason, e.Rule = record.ReasonRenameOutsideContract, "fs.deny_read["+scope+"/**/.env]"
}

// Each arm of the refusal gets the words of its own: a folder renamed to a dependency-folder name is told the cure that
// fits it (make target first, again after cargo clean, in the folder cargo builds from), and the other two are not.
func TestRefusedRenameWordsFollowTheArm(t *testing.T) {
	const mkdir = "`mkdir -p target`"
	cases := []struct {
		name, from, to string
		want           []string
		notWant        []string
	}{
		{"takes the name", ws + "/target-x7", ws + "/target",
			[]string{"renamed to a dependency-folder name", mkdir, "after cargo clean", "workspace root"},
			[]string{"moved beneath a dependency folder", "moved out of the folders"}},
		{"passes beneath", ws + "/app", ws + "/vendor/app",
			[]string{"moved beneath a dependency folder", "does not help here", "C55"},
			[]string{mkdir, "renamed to a dependency-folder name", "moved out of the folders"}},
		{"leaves the scope", ws + "/sub", "/tmp/x",
			[]string{"moved out of the folders", "Move it within the project"},
			[]string{mkdir, "renamed to a dependency-folder name", "moved beneath"}},
		{"deeper beneath, and the name is one too", ws + "/app", ws + "/node_modules/target",
			[]string{"moved beneath a dependency folder"}, []string{mkdir}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRun(t, ws)
			r.refusedRename(ws, c.from, c.to)
			got := strings.Join(r.propose(Options{}).leftOut(), "\n")
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Errorf("the header lacks %q:\n%s", w, got)
				}
			}
			for _, w := range c.notWant {
				if strings.Contains(got, w) {
					t.Errorf("the header holds %q, which is not this arm's:\n%s", w, got)
				}
			}
			if strings.Contains(got, "CARGO_TARGET_DIR") || strings.Contains(got, "once") {
				t.Errorf("the header advises CARGO_TARGET_DIR (it can push the .env scan past its bound) or says once:\n%s", got)
			}
		})
	}
}
