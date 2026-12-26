// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// writeContract publishes the starter under name at path, as writeContractBytes publishes any contract, beneath
// path's folder opened as init opens the project folder.
func writeContract(path, name string, force bool) error {
	root, err := beneath.Root(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return writeContractBytes(root, filepath.Dir(path), filepath.Base(path), []byte(strings.ReplaceAll(starter, "__NAME__", name)), force)
}

// inFolder runs fn with dir opened as init opens the project folder, for the tests of init's file steps.
func inFolder(dir string, fn func(root *sys.FD) error) error {
	root, err := beneath.Root(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	return fn(root)
}

// readInitPath is readInitFile of the file at path, its folder opened as init opens it.
func readInitPath(path string) (data []byte, exists bool, err error) {
	if oerr := inFolder(filepath.Dir(path), func(root *sys.FD) error {
		data, exists, err = readInitFile(root, filepath.Dir(path), filepath.Base(path), false)
		return nil
	}); oerr != nil {
		return nil, false, oerr
	}
	return data, exists, err
}

// ensureLinePath is ensureLine of the file at path.
func ensureLinePath(path, line string) (added bool, err error) {
	if oerr := inFolder(filepath.Dir(path), func(root *sys.FD) error {
		added, err = ensureLine(root, filepath.Dir(path), filepath.Base(path), line)
		return nil
	}); oerr != nil {
		return false, oerr
	}
	return added, err
}

// planContractIn is planContract in the project folder dir.
func planContractIn(dir string, force bool) (write bool, err error) {
	if oerr := inFolder(dir, func(root *sys.FD) error {
		write, err = planContract(root, dir, force)
		return nil
	}); oerr != nil {
		return false, oerr
	}
	return write, err
}

func (a privAction) String() string {
	switch a {
	case privNone:
		return "none"
	case privClear:
		return "clear"
	case privRefuse:
		return "refuse"
	}
	return "privAction(" + strconv.Itoa(int(a)) + ")"
}

// atomicRulesWriteAt is atomicRulesWrite of path, its folder opened as tego rules edit opens it before the editor.
func atomicRulesWriteAt(t *testing.T, path string, text []byte, mode os.FileMode, check func() error) error {
	t.Helper()
	f, err := openEditFolder(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.root.Close() }()
	return atomicRulesWrite(f, f.name, text, mode, check)
}
