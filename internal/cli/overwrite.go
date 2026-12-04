// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bufio"
	"fmt"
	"io"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// One rule wherever Tego would replace something that is already there (rules of the same name, a project folder
// already copied into the VM): say what exists, then ask "Overwrite it?" with No as the answer Enter gives. Without a
// terminal nothing is replaced unless the command was given --force.

// overwriteQuestion is the question asked before anything is replaced.
const overwriteQuestion = "Overwrite it?"

// overwrite says line (what already exists) and asks the guide's Overwrite question; true is Yes.
func (g *walk) overwrite(line string) (bool, error) {
	g.todo(line)
	pick, err := g.chooseOne(overwriteQuestion, []choice{{name: "No", recommended: true}, {name: "Yes"}})
	return pick == 1, err
}

// askOverwrite is the same for a plain command: it says line on out and asks on the terminal in, unless force (yes) or
// no terminal (no). It returns whether to replace.
func askOverwrite(in io.Reader, terminal bool, out io.Writer, line string, force bool) (bool, error) {
	if force {
		return true, nil
	}
	if !terminal {
		return false, nil
	}
	fmt.Fprintf(out, "! %s\n", record.Printable(line))
	return askYesNo(bufio.NewReader(in), out, overwriteQuestion, false)
}
