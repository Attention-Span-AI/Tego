// SPDX-License-Identifier: AGPL-3.0-only

package testutil

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// elfMagic starts every program file of Linux.
var elfMagic = []byte("\x7fELF")

// GitOnPathError is "" when no folder of the search path (a PATH value) holds a git that is not a program file, and
// otherwise one sentence naming the first such folder. The integration tests start git and read what it does (its
// exec path, its refusals, what it opens); a stand-in git that is a shell script, such as a wrapper a developer
// keeps in ~/.local/bin, answers differently and made five of them fail with exec errors far from the cause. Call it
// where such a test binary starts, with os.Getenv("PATH"), and end the run on a non-empty answer.
func GitOnPathError(path string) string {
	for _, dir := range filepath.SplitList(path) {
		if dir == "" {
			continue
		}
		name := filepath.Join(dir, "git")
		if info, err := os.Stat(name); err != nil || info.IsDir() {
			continue
		}
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		head := make([]byte, len(elfMagic))
		n, err := io.ReadFull(f, head)
		_ = f.Close() // read-only
		if err == nil && bytes.Equal(head[:n], elfMagic) {
			continue
		}
		return fmt.Sprintf("PATH holds %s, whose git is not a program file (a script or another stand-in); the integration "+
			"tests run the real git, so leave that folder out of PATH, as in PATH=/usr/local/bin:/usr/bin:/bin", dir)
	}
	return ""
}
