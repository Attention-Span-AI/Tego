// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// otherCopyLines says which copy of an agent's rules tego run reads, for each file <name>.yaml or <name>.yml in
// folders that says something else than text, the rules saved at saved. The file rules were imported from stays in
// the project it was copied with, and an edit of the saved rules does not reach it. Only those two names are looked
// at in each folder (the agent's project, the folder the command was typed in), never the folder's listing. The saved
// file itself, skip (the file an import just read), and a name that is no readable rules file get no line.
func otherCopyLines(name, saved string, text []byte, skip, home string, folders ...string) []string {
	var lines, seen []string
	for _, dir := range folders {
		if dir == "" || slices.ContainsFunc(seen, func(d string) bool { return sameDir(d, dir) }) {
			continue
		}
		seen = append(seen, dir)
		for _, ext := range []string{".yaml", ".yml"} {
			p := filepath.Join(dir, name+ext)
			// readCopy: a regular file only, no link followed, at most a contract's size. The folder is one an agent
			// may write, and what it put at the name must neither make the command wait nor read elsewhere.
			other, err := readCopy(p)
			if err != nil || bytes.Equal(other, text) || sameFile(p, saved) || skip != "" && sameFile(p, skip) {
				continue
			}
			lines = append(lines, record.Printable(tildeHome(p, home))+" differs from the saved rules: tego run "+name+
				" reads "+record.Printable(tildeHome(saved, home))+", not that file")
		}
	}
	return lines
}

// workingFolder is the folder the command runs in now, "" when it cannot be read.
func workingFolder() string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return wd
}
