// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"io"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// One rule wherever Tego would replace something that is already there (rules of the same name, a project folder
// already copied into the VM): say what exists, then ask "Overwrite it?" with No as the answer Enter gives. Without a
// terminal nothing is replaced unless the command was given --force.

// overwriteQuestion is the question asked before anything is replaced.
const overwriteQuestion = "Overwrite it?"

// overwrite says line (what already exists) and effect (what replacing it changes), and asks the guide's Overwrite
// question; true is Yes.
func (g *walk) overwrite(line string, effect ...string) (bool, error) {
	g.todo(line)
	for _, l := range effect {
		g.detail(l)
	}
	pick, err := g.chooseOne(overwriteQuestion, []choice{{name: "No", recommended: true}, {name: "Yes"}})
	return pick == 1, err
}

// askOverwrite is the same for a plain command: it says line and effect on out and asks on the terminal in, unless force
// (yes) or no terminal (no), which skip the question and never effect. It returns whether to replace.
func askOverwrite(in io.Reader, terminal bool, out io.Writer, line string, effect []string, force bool) (bool, error) {
	ask := terminal && !force
	if ask {
		fmt.Fprintf(out, "! %s\n", record.Printable(line))
	}
	for _, l := range effect {
		fmt.Fprintln(out, record.Printable(l))
	}
	if !ask {
		return force, nil
	}
	return askYesNo(newLineAnswers(in), out, overwriteQuestion, false)
}
