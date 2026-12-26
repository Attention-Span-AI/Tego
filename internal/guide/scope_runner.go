// SPDX-License-Identifier: AGPL-3.0-only

package guide

import (
	"errors"
	"fmt"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/rootpath"
)

// SystemdRunPath is the executable used both to check whether a user scope can be opened and to open it. PATH cannot
// redirect the automatic handoff to another program (ADR 0142's automatic-scope amendment): the three places are
// fixed, the first usable one wins. The last is where NixOS keeps it, a root-owned chain of links into the store.
func SystemdRunPath() (string, error) {
	return systemdRunPath([]string{"/usr/bin/systemd-run", "/bin/systemd-run", "/run/current-system/sw/bin/systemd-run"}, realFS)
}

// missingRunner is the answer when none of the three places holds an executable file. Its words name the places
// because a person on a system with another layout needs to see that they were all looked at.
const missingRunner = "systemd-run is missing from /usr/bin, /bin and /run/current-system/sw/bin"

// pathFS is what the search reads of the file system, so a test can lay out a NixOS system without being root.
type pathFS struct {
	walk       rootpath.FS
	executable func(string) bool
}

var realFS = pathFS{
	walk:       rootpath.Real,
	executable: func(p string) bool { return unix.Access(p, unix.X_OK) == nil },
}

// systemdRunPath returns the first path that leads to a regular executable file by a way only root can change
// (rootpath.Walk: every directory and link on the way, not only the file it ends at). A path that fails is skipped,
// not trusted; when no later path is usable the error says which place was refused and why.
func systemdRunPath(paths []string, fsys pathFS) (string, error) {
	var refused error
	for _, path := range paths {
		_, err := rootpath.Walk(fsys.walk, path)
		if errors.Is(err, rootpath.ErrNoFile) {
			continue // absent, or not a file: not a candidate
		}
		if err != nil {
			if refused == nil {
				refused = fmt.Errorf("%s is not used to open a user scope: %w", path, err)
			}
			continue
		}
		if !fsys.executable(path) {
			continue
		}
		return path, nil
	}
	if refused != nil {
		return "", refused
	}
	return "", errors.New(missingRunner)
}

var scopeRunner = SystemdRunPath
