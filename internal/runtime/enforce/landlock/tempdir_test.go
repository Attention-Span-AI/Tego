// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// tempDirTable is a table with the one write entry state, missing or not, whose env.set.TMPDIR is tmp.
func tempDirTable(state, tmp string, missing bool) *agent.RuleTable {
	return &agent.RuleTable{
		Contract: contractWith(true, true),
		FS:       []agent.FSRule{{Path: state, Resolved: state, Kind: agent.FSWrite, Access: agent.AccessWriteSet, Missing: missing}},
		Set:      map[string]string{"TMPDIR": tmp},
	}
}

// prepareTempDir prepares a run of rt and fails the test when the launch is refused: no state of TMPDIR's folder
// stops a run.
func prepareTempDir(t *testing.T, rt *agent.RuleTable, run Run) {
	t.Helper()
	h, err := New(Options{syscalls: &fakeSyscalls{abi: 7}}).Prepare(context.Background(), rt, run)
	if err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	_ = h.Close()
}

// stateDir is a project folder with the write entry state in it, made or left missing.
func stateDir(t *testing.T, make bool) (project, state string) {
	t.Helper()
	project = projectDir(t)
	state = filepath.Join(project, "state")
	if make {
		if err := os.Mkdir(state, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return project, state
}

// TestTempDirInsideAWriteEntryIsMade: a contract that points env.set.TMPDIR into its write entry started with a
// TMPDIR that did not exist: the run made the entry and nothing in it. The run now makes that one folder too, mode
// 0700, when the entry is there and when the run makes the entry first, and for a relative TMPDIR, read from the
// folder the run starts in; a folder already at the name is used as it is.
func TestTempDirInsideAWriteEntryIsMade(t *testing.T) {
	for _, entryThere := range []bool{true, false} {
		_, state := stateDir(t, entryThere)
		tmp := filepath.Join(state, "tmp")
		prepareTempDir(t, tempDirTable(state, tmp, !entryThere), Run{})
		if m := mode(t, tmp); !m.IsDir() || m.Perm() != 0o700 {
			t.Errorf("entry there before the run %v: TMPDIR's folder is %v, want a folder of mode 0700", entryThere, m)
		}
	}
	project, state := stateDir(t, true)
	rt := tempDirTable(state, "./state/tmp", false)
	rt.Cwd = project
	prepareTempDir(t, rt, Run{})
	if m := mode(t, filepath.Join(state, "tmp")); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("a relative TMPDIR's folder is %v, want a folder of mode 0700", m)
	}
	_, state = stateDir(t, true)
	tmp := filepath.Join(state, "tmp")
	if err := os.Mkdir(tmp, 0o755); err != nil {
		t.Fatal(err)
	}
	prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
	if m := mode(t, tmp); m.Perm() != 0o755 {
		t.Errorf("a folder that was there is now mode %v, want it as it was (0755)", m.Perm())
	}
}

// TestTempDirIsMadeAsTheDroppedUser: at a root launch the folder is made with the credentials the child drops to, and
// so is the walk to the folder above it, on the one thread that holds them: the folder is made only where the agent
// could make it by its path, and is the agent's. A walk done as root and a mkdir done as the agent made a folder past a
// folder the agent may not pass through.
func TestTempDirIsMadeAsTheDroppedUser(t *testing.T) {
	type call struct{ uid, gid int }
	var calls []call
	inside, walkedInside := false, false
	orig := runAsAgent
	runAsAgent = func(uid, gid int, fn func()) error {
		calls = append(calls, call{uid, gid})
		inside = true
		defer func() { inside = false }()
		fn()
		return nil
	}
	afterTempDirWalked = func() { walkedInside = inside }
	t.Cleanup(func() { runAsAgent, afterTempDirWalked = orig, nil })
	_, state := stateDir(t, true)
	tmp := filepath.Join(state, "a", "tmp")
	if err := os.Mkdir(filepath.Join(state, "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	prepareTempDir(t, tempDirTable(state, tmp, false), Run{Drop: true, DropUID: 4242, DropGID: 4343})
	if want := (call{4242, 4343}); len(calls) != 1 || calls[0] != want {
		t.Fatalf("runAsAgent calls = %+v, want one %+v", calls, want)
	}
	if !walkedInside {
		t.Error("the walk to the folder above TMPDIR's ran outside the agent's credentials")
	}
	if m := mode(t, tmp); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("TMPDIR's folder is %v, want a folder of mode 0700", m)
	}
}

// TestTempDirFollowsTheEntryToTheFolderItsGrantIsOn: a write entry declared through a link is held on the folder the
// link leads to, and TMPDIR's folder is made in that folder, by the entry's resolved path; the link stays a link. A
// table whose resolved path is some other folder than the one the grant is on gets nothing made in either.
func TestTempDirFollowsTheEntryToTheFolderItsGrantIsOn(t *testing.T) {
	project := projectDir(t)
	target, other := filepath.Join(project, "target"), filepath.Join(project, "other")
	for _, d := range []string{target, other} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := filepath.Join(project, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	through := func(resolved string) *agent.RuleTable {
		rt := tempDirTable(link, filepath.Join(link, "tmp"), false)
		rt.FS[0].Resolved = resolved
		return rt
	}
	prepareTempDir(t, through(target), Run{})
	if m := mode(t, filepath.Join(target, "tmp")); !m.IsDir() || m.Perm() != 0o700 {
		t.Errorf("TMPDIR's folder in the folder the link leads to is %v, want a folder of mode 0700", m)
	}
	if m := mode(t, link); m&os.ModeSymlink == 0 {
		t.Errorf("the entry's link is now %v", m)
	}
	// The grant is on target, the table says other: the run would make the folder where no grant of the entry is.
	// Prepare refuses such a table later on (its held name check); the folder must not be made before that.
	if h, err := New(Options{syscalls: &fakeSyscalls{abi: 7}}).Prepare(context.Background(), through(other), Run{}); err == nil {
		_ = h.Close()
	}
	if _, err := os.Lstat(filepath.Join(other, "tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder was made in %s, which is not the folder the entry's grant is on: %v", other, err)
	}
}

// TestTempDirMakesNothingThroughWhatAnEarlierRunLeft: the write entry is a place an earlier run's agent could fill.
// A link at TMPDIR's name is not followed and not replaced, a link above it is not walked through, a file at the name
// stays, a name taken between the walk and the mkdir stays, and only TMPDIR's own folder is ever made: one whose
// parent is missing is left alone. None of these stops the launch.
func TestTempDirMakesNothingThroughWhatAnEarlierRunLeft(t *testing.T) {
	outside := func(t *testing.T, project string) string {
		t.Helper()
		out := filepath.Join(project, "outside")
		if err := os.Mkdir(out, 0o755); err != nil {
			t.Fatal(err)
		}
		return out
	}
	entries := func(t *testing.T, dir string) int {
		t.Helper()
		es, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		return len(es)
	}
	t.Run("a link at the name", func(t *testing.T) {
		project, state := stateDir(t, true)
		out := outside(t, project)
		tmp := filepath.Join(state, "tmp")
		if err := os.Symlink(filepath.Join(out, "made"), tmp); err != nil { // a link to a folder that is not there
			t.Fatal(err)
		}
		prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
		if m := mode(t, tmp); m&os.ModeSymlink == 0 || entries(t, out) != 0 {
			t.Errorf("the link at TMPDIR's name is now %v and its target's folder holds %d entries; want the link kept and nothing made", m, entries(t, out))
		}
	})
	t.Run("a link above it", func(t *testing.T) {
		project, state := stateDir(t, true)
		out := outside(t, project)
		if err := os.Symlink(out, filepath.Join(state, "sub")); err != nil {
			t.Fatal(err)
		}
		prepareTempDir(t, tempDirTable(state, filepath.Join(state, "sub", "tmp"), false), Run{})
		if entries(t, out) != 0 {
			t.Error("a folder was made through a link inside the write entry")
		}
	})
	t.Run("a file at the name", func(t *testing.T) {
		_, state := stateDir(t, true)
		tmp := filepath.Join(state, "tmp")
		if err := os.WriteFile(tmp, []byte("kept"), 0o600); err != nil {
			t.Fatal(err)
		}
		prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
		if b, err := os.ReadFile(tmp); err != nil || string(b) != "kept" {
			t.Errorf("the file at TMPDIR's name: %q %v", b, err)
		}
	})
	t.Run("a name taken after the walk", func(t *testing.T) {
		project, state := stateDir(t, true)
		out := outside(t, project)
		tmp := filepath.Join(state, "tmp")
		afterTempDirWalked = func() {
			if err := os.Symlink(out, tmp); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { afterTempDirWalked = nil })
		prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
		if m := mode(t, tmp); m&os.ModeSymlink == 0 || entries(t, out) != 0 {
			t.Errorf("the name taken before the mkdir is %v and the folder it leads to holds %d entries", m, entries(t, out))
		}
	})
	t.Run("a missing folder above it", func(t *testing.T) {
		_, state := stateDir(t, true)
		prepareTempDir(t, tempDirTable(state, filepath.Join(state, "a", "tmp"), false), Run{})
		if entries(t, state) != 0 {
			t.Error("a folder above TMPDIR's was made: the run makes TMPDIR's own folder only")
		}
	})
	t.Run("a mkdir the file system refuses", func(t *testing.T) {
		_, state := stateDir(t, true)
		tmp := filepath.Join(state, strings.Repeat("t", 256)) // a name longer than any file system takes, for root too
		prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
		if entries(t, state) != 0 {
			t.Error("TMPDIR's folder was made, or something else was, after a refused mkdir")
		}
	})
	t.Run("the thread switch fails", func(t *testing.T) {
		orig := runAsAgent
		runAsAgent = func(int, int, func()) error { return syscall.EPERM }
		t.Cleanup(func() { runAsAgent = orig })
		_, state := stateDir(t, true)
		tmp := filepath.Join(state, "tmp")
		prepareTempDir(t, tempDirTable(state, tmp, false), Run{Drop: true, DropUID: 4242, DropGID: 4343})
		if _, err := os.Lstat(tmp); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("TMPDIR's folder after a failed switch to the agent's credentials: %v", err)
		}
	})
}

// TestRootTempDirIsMadeOnlyWhereTheAgentCouldMakeIt is the drop with the real credential switch: root prepares a run
// that drops to nobody. TMPDIR's folder is nobody's, mode 0700, where nobody may pass through every folder above it;
// beneath a folder of root's that nobody may not pass through, nothing is made, though the folder above TMPDIR's is
// one nobody could write in.
func TestRootTempDirIsMadeOnlyWhereTheAgentCouldMakeIt(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to make a folder as another uid")
	}
	const uid, gid = 65534, 65534
	// Under /tmp, not t.TempDir: every folder above the entry must be searchable by nobody, and the test's temporary
	// tree is root's 0700.
	dir, err := os.MkdirTemp("/tmp", "tego-tempdirwalk-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(dir, "state")
	for _, d := range []struct {
		path string
		mode os.FileMode
		mine bool
	}{{state, 0o755, true}, {filepath.Join(state, "open"), 0o755, true}, {filepath.Join(state, "closed"), 0o700, false},
		{filepath.Join(state, "closed", "b"), 0o777, true}} {
		if err := os.Mkdir(d.path, d.mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(d.path, d.mode); err != nil { // the umask took bits off
			t.Fatal(err)
		}
		if d.mine {
			if err := os.Chown(d.path, uid, gid); err != nil {
				t.Fatal(err)
			}
		}
	}
	drop := Run{Drop: true, DropUID: uid, DropGID: gid}
	open := filepath.Join(state, "open", "tmp")
	prepareTempDir(t, tempDirTable(state, open, false), drop)
	fi, err := os.Lstat(open)
	if err != nil {
		t.Fatal(err)
	}
	if st := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || fi.Mode().Perm() != 0o700 || st.Uid != uid || st.Gid != gid {
		t.Errorf("TMPDIR's folder is %v %d:%d, want a folder of mode 0700 that is %d:%d", fi.Mode(), st.Uid, st.Gid, uid, gid)
	}
	closed := filepath.Join(state, "closed", "b", "tmp")
	prepareTempDir(t, tempDirTable(state, closed, false), drop)
	if _, err := os.Lstat(closed); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("TMPDIR's folder was made past a folder the agent may not pass through: %v", err)
	}
	if os.Geteuid() != 0 {
		t.Errorf("euid after Prepare = %d, want 0", os.Geteuid())
	}
}

// TestTempDirOutsideAWriteEntryIsLeftAlone: TMPDIR is made only strictly inside a write entry. One that is the entry
// itself, that lies beside it, or that is no absolute path is not the run's to make.
func TestTempDirOutsideAWriteEntryIsLeftAlone(t *testing.T) {
	project, state := stateDir(t, true)
	for name, tmp := range map[string]string{
		"beside the entry":                       filepath.Join(project, "other"),
		"a relative value":                       "state/tmp",
		"the entry itself":                       state,
		"a name that only starts like the entry": state + "-tmp",
	} {
		t.Run(name, func(t *testing.T) {
			before, err := os.ReadDir(project)
			if err != nil {
				t.Fatal(err)
			}
			prepareTempDir(t, tempDirTable(state, tmp, false), Run{})
			after, err := os.ReadDir(project)
			if err != nil {
				t.Fatal(err)
			}
			inState, err := os.ReadDir(state)
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(before) || len(inState) != 0 {
				t.Errorf("the run made a folder for TMPDIR %q: the project holds %d entries (was %d), the entry %d", tmp, len(after), len(before), len(inState))
			}
		})
	}
}
