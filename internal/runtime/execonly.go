// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// explainPrepare adds to a failed Prepare what only this machine can say when the failure is a program the contract
// names that the user may start but not read. NixOS keeps its setuid programs in /run/wrappers/bin as -r-s--x--x
// root: the kernel lets anyone execute the file and nobody but root read it, and the no-root tier reads every program a
// contract names (its ELF loader or its #! line) to grant them. The error then read `ruleset build failed: reading
// "/run/wrappers/bin/sudo"`, which names no cause and no way out.
// canRead says whether the caller may read path; a variable so a test is the same for every uid (root reads a file with no
// read bit, and a test that needs one it cannot read would skip as root).
var canRead = func(path string) bool { return unix.Access(path, unix.R_OK) == nil }

func explainPrepare(err error) error {
	var pe *fs.PathError
	if err == nil || !errors.As(err, &pe) || !errors.Is(err, fs.ErrPermission) {
		return err
	}
	fi, serr := os.Stat(pe.Path)
	if serr != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || canRead(pe.Path) {
		return err
	}
	what := "a program you may start but not read"
	if fi.Mode()&fs.ModeSetuid != 0 {
		what = "a setuid program, which you may start but not read"
	}
	above := " and Plus and Max start it but refuse the program it then starts"
	if !backend.RootLevelsHere() {
		above = ""
	}
	return fmt.Errorf("%w\n  %s is %s: this level reads each program the contract names to grant it, and cannot read this one. "+
		"A program that changes user (sudo, su, doas, anything in /run/wrappers) cannot work inside a contract at this level: "+
		"a run never gains privileges%s. "+
		"Remove it from exec.allow and run it outside Tego, or give the run what it needs without it", err, pe.Path, what, above)
}
