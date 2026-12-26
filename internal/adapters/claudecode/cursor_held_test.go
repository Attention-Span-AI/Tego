// SPDX-License-Identifier: AGPL-3.0-only

package claudecode

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// swapStateDirForLink moves the folder d holds aside and puts a link to other at its name, as a process of the run can
// between the hook's open and its write. It returns the folder the held descriptor still names.
func swapStateDirForLink(t *testing.T, f *fixture, other string) string {
	t.Helper()
	at := filepath.Join(f.dir, StateDirName)
	held := filepath.Join(f.dir, "held-state")
	if err := os.Rename(at, held); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, at); err != nil {
		t.Fatal(err)
	}
	return held
}

// TestStateFileIsWrittenInTheFolderTheLockIsHeldOn: the state is written to, and read from, the folder the hook holds
// and has locked, whatever its name leads to by the time the file is made.
func TestStateFileIsWrittenInTheFolderTheLockIsHeldOn(t *testing.T) {
	f := newFixture(t)
	other := filepath.Join(f.xdg, "other-state")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	if err := d.lock(LockBudget); err != nil {
		t.Fatal(err)
	}
	held := swapStateDirForLink(t, f, other)

	if err := d.write(State{V: StateVersion, Run: testRun, Sessions: 3}); err != nil {
		t.Fatalf("write: %v", err)
	}
	if got, _ := os.ReadDir(other); len(got) != 0 {
		t.Errorf("the folder the name now leads to holds %d entries, want none", len(got))
	}
	if _, err := os.Stat(filepath.Join(held, StateFileName)); err != nil {
		t.Errorf("the held folder has no state file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(held, stateTmpName)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the temporary file stays in the held folder: %v", err)
	}
	s, err := d.read(testRun)
	if err != nil || s.Sessions != 3 {
		t.Errorf("read after the swap: %+v, %v; want the state just written", s, err)
	}
}

// TestStateFileReadComesFromTheHeldFolder: a state file the link's target holds is never read.
func TestStateFileReadComesFromTheHeldFolder(t *testing.T) {
	f := newFixture(t)
	other := filepath.Join(f.xdg, "other-state")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, StateFileName), []byte(`{"v":2,"run":"`+testRun+`","sessions":9}`), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	defer d.close()
	swapStateDirForLink(t, f, other)
	s, err := d.read(testRun)
	if err != nil || s.Sessions != 0 {
		t.Errorf("read: %+v, %v; want the held folder's empty state, not the link target's", s, err)
	}
}
