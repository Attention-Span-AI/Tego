// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// hostReadSysctl reads the sysctl fs.protected_hardlinks; a variable for tests.
var hostReadSysctl = func() ([]byte, error) { return os.ReadFile("/proc/sys/fs/protected_hardlinks") }

// coreToolsFacts is the fact of the host run_start records for a run whose rules recognised the Rust core tools, read once
// when the table is compiled and only for a run with command rules, in the words run_start records it in. The rule reads
// hardlinks (execmatch.Facts.HardlinksProtected) from these words, so the record says what the rule used.
type coreToolsFacts struct {
	// hardlinks is fs.protected_hardlinks as read: record.CoreToolsHardlinks0 or CoreToolsHardlinks1, and
	// record.CoreToolsUnreadable when the read failed or the text is anything but 0 or 1 after trimming.
	hardlinks string
}

// readCoreToolsFacts reads the fact once.
func readCoreToolsFacts() coreToolsFacts {
	f := coreToolsFacts{hardlinks: record.CoreToolsUnreadable}
	if b, err := hostReadSysctl(); err == nil {
		switch strings.TrimSpace(string(b)) {
		case "0":
			f.hardlinks = record.CoreToolsHardlinks0
		case "1":
			f.hardlinks = record.CoreToolsHardlinks1
		}
	}
	return f
}

// hardlinksProtected is whether fs.protected_hardlinks is on, which keeps an agent from linking a file it neither owns nor
// can write under a name of its own: the names a root-owned file has are then the names root gave it. Anything that is not
// exactly "1" is not protected.
func (f coreToolsFacts) hardlinksProtected() bool { return f.hardlinks == record.CoreToolsHardlinks1 }

// CoreToolsHardlinks is fs.protected_hardlinks as read for the rule for the Rust core tools when the run's table was
// compiled, in the words of run_start.core_tools_protected_hardlinks; read is false when the table has no command rules or
// no contract, and then nothing was read.
func (l *Loop) CoreToolsHardlinks() (protectedHardlinks string, read bool) {
	c := l.table.Load()
	if c == nil || !c.coreRead {
		return "", false
	}
	return c.core.hardlinks, true
}
