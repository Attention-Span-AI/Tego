// SPDX-License-Identifier: AGPL-3.0-only

//go:build tegotesthooks && (amd64 || arm64)

package supervisor

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestTheProductRecognisesEachKindOfCoreFile: the recogniser a run holds its exec grants to (heldCoreFiles) is
// compile's own, so it knows GNU's file and the Rust one, each with its kind and identity, and takes no other program
// for one. The package's other tests stand in a recogniser that knows no file, so nothing else here would notice a
// product that recognised none. The files' root ownership is stood in, since a test cannot make root's files.
func TestTheProductRecognisesEachKindOfCoreFile(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(agent.SetWrapperSeamsForTest(filepath.Join(dir, "nix", "store"), func(p string, st *syscall.Stat_t) error {
		if err := syscall.Lstat(p, st); err != nil {
			return err
		}
		st.Uid = 0
		if st.Mode&syscall.S_IFMT != syscall.S_IFLNK {
			st.Mode &^= 0o022
		}
		return nil
	}))
	for name, tc := range map[string]struct {
		content, kind string
		core          bool
	}{
		"gnu":  {"\x7fELF\x00--coreutils-prog-shebang=\x00%s: unknown program %s\n\x00Execute the PROGRAM_NAME built-in program with the given PARAMETERS.\n\x00", "", true},
		"rust": {"\x7fELF\x00uucore\x00coreutils 0.13.0 (multi-call binary)\x00", agent.CoreKindRust, true},
		"none": {"\x7fELF\x00a program of its own\x00", "", false},
	} {
		file := filepath.Join(dir, name, "coreutils")
		if err := os.Mkdir(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(tc.content), 0o555); err != nil {
			t.Fatal(err)
		}
		var st syscall.Stat_t
		if err := syscall.Stat(file, &st); err != nil {
			t.Fatal(err)
		}
		want := execmatch.ID{}
		if tc.core {
			want = execmatch.ID{Dev: uint64(st.Dev), Ino: st.Ino} //nolint:unconvert // Dev's type differs by platform
		}
		if kind, id, core := productCoreFile(file); kind != tc.kind || id != want || core != tc.core {
			t.Errorf("%s: kind %q, file %+v, core %v; want %q, %+v, %v", name, kind, id, core, tc.kind, want, tc.core)
		}
	}
}
