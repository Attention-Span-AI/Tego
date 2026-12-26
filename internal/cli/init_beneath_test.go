// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// beneathFixture is a project folder and a folder outside it, each with its links resolved; outside holds keep, a
// file no init may change.
func beneathFixture(t *testing.T) (proj, outside string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	proj, outside = filepath.Join(base, "proj"), filepath.Join(base, "outside")
	for _, d := range []string{filepath.Join(proj, "src"), outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return proj, outside
}

// outsideHoldsKeepAlone fails the test when outside holds anything but keep, or keep changed.
func outsideHoldsKeepAlone(t *testing.T, outside string) {
	t.Helper()
	var names []string
	_ = filepath.WalkDir(outside, func(p string, _ os.DirEntry, _ error) error {
		if p != outside {
			names = append(names, strings.TrimPrefix(p, outside+"/"))
		}
		return nil
	})
	if !slices.Equal(names, []string{"keep"}) {
		t.Errorf("init wrote outside the project folder: %q", names)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep")); err != nil || string(b) != "outside\n" {
		t.Errorf("outside/keep changed: %q, %v", b, err)
	}
}

// swapProjectAfterCheck makes initChecked swap the project folder for a symbolic link to outside, as a process that
// can write the project's parent could between init's check and its first write.
func swapProjectAfterCheck(t *testing.T, proj, outside string) {
	t.Helper()
	initChecked = func() {
		if err := os.Rename(proj, proj+".moved"); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(outside, proj); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { initChecked = nil })
}

// TestInitWritesInTheFolderItChecked: the project folder swapped for a link after init checked it does not lead
// init's writes to where the link points: .tego/, agent.yaml and the .gitignore line land in the folder init opened,
// wherever it now is (moved aside here), and the folder the link leads to is untouched. By path, init wrote all three
// there.
func TestInitWritesInTheFolderItChecked(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, outside := beneathFixture(t)
	swapProjectAfterCheck(t, proj, outside)
	code, out, errs := run(t, "init", proj)
	if code != identity.ExitOK {
		t.Fatalf("init: exit %d\n%s\n%s", code, out, errs)
	}
	outsideHoldsKeepAlone(t, outside)
	for _, p := range []string{initDir, initContract, initGitignore} {
		if _, err := os.Lstat(filepath.Join(proj+".moved", p)); err != nil {
			t.Errorf("%s is not in the folder init checked: %v", p, err)
		}
	}
}

// TestInitPresetWritesInTheFolderItChecked: the same swap with --preset, whose folders setup makes beneath the folder
// init holds: nothing lands where the link leads, whether init then finishes or refuses.
func TestInitPresetWritesInTheFolderItChecked(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, outside := beneathFixture(t)
	swapProjectAfterCheck(t, proj, outside)
	code, out, errs := run(t, "init", "--preset", "repo-only-writes", "--write", "src", proj)
	outsideHoldsKeepAlone(t, outside)
	if code != identity.ExitOK {
		return // refused: outsideHoldsKeepAlone held what matters
	}
	for _, p := range []string{initContract, ".tego/tmp"} {
		if _, err := os.Lstat(filepath.Join(proj+".moved", p)); err != nil {
			t.Errorf("init succeeded but %s is not in the folder it checked: %v\n%s\n%s", p, err, out, errs)
		}
	}
}

// TestInitRefusesALinkedTegoFolder: a .tego that is a symbolic link (an agent that may write the project could leave
// one leading anywhere) is refused by name, before anything is written; by path, init took it for its own folder.
func TestInitRefusesALinkedTegoFolder(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, outside := beneathFixture(t)
	link := filepath.Join(proj, initDir)
	if err := os.Symlink(outside, link); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "init", proj)
	if code != identity.ExitError || !strings.Contains(errs, link+" is a symbolic link where a folder was expected") ||
		!strings.Contains(errs, "remove the link") || !strings.Contains(errs, "if you linked it on purpose") ||
		!strings.Contains(errs, "tego rules create never follows a link there") {
		t.Fatalf("init: exit %d\n%s\n%s", code, out, errs)
	}
	for _, p := range []string{initContract, initGitignore} {
		if _, err := os.Lstat(filepath.Join(proj, p)); err == nil {
			t.Errorf("%s was written after the refusal", p)
		}
	}
	outsideHoldsKeepAlone(t, outside)
}

// TestInitRefusesAHardLinkedGitignore: a .gitignore with another name (a hard link to a file outside the project)
// that init would add a line to is refused before anything is written, the refusal says why and how to give it a file
// of its own, and the file it shares is not appended to; by path, init appended .tego/runs/ to it.
func TestInitRefusesAHardLinkedGitignore(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, outside := beneathFixture(t)
	if err := os.Link(filepath.Join(outside, "keep"), filepath.Join(proj, initGitignore)); err != nil {
		t.Skip("no hard link between two temporary folders:", err)
	}
	code, out, errs := run(t, "init", proj)
	if code == identity.ExitOK || !strings.Contains(errs, "has another name") ||
		!strings.Contains(errs, "cp .gitignore .gitignore.own && mv .gitignore.own .gitignore") {
		t.Fatalf("init: exit %d\n%s\n%s", code, out, errs)
	}
	for _, p := range []string{initDir, initContract} {
		if _, err := os.Lstat(filepath.Join(proj, p)); err == nil {
			t.Errorf("%s was written before the refusal", p)
		}
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep")); err != nil || string(b) != "outside\n" {
		t.Errorf("the file the .gitignore shares changed: %q, %v", b, err)
	}
}

// TestInitLeavesAHardLinkedGitignoreThatHasItsLine: a .gitignore with another name that already lists every line init
// adds is not written, so it is no reason to refuse: init goes on and the file it shares is unchanged. Before, init
// refused it whatever it would write, with no way past the refusal.
func TestInitLeavesAHardLinkedGitignoreThatHasItsLine(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, outside := beneathFixture(t)
	shared := filepath.Join(outside, "shared")
	if err := os.WriteFile(shared, []byte("node_modules/\n"+initIgnored+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(shared, filepath.Join(proj, initGitignore)); err != nil {
		t.Skip("no hard link between two temporary folders:", err)
	}
	code, out, errs := run(t, "init", proj)
	if code != identity.ExitOK {
		t.Fatalf("init: exit %d\n%s\n%s", code, out, errs)
	}
	if b, err := os.ReadFile(shared); err != nil || string(b) != "node_modules/\n"+initIgnored+"\n" {
		t.Errorf("the shared file changed: %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(proj, initContract)); err != nil {
		t.Errorf("agent.yaml not written: %v", err)
	}
}

// TestInitAsRootRefusesAFolderThatIsNotRoots: run as root, init refuses a project folder another user owns, exit 125
// [privilege], before it writes anything: the files root made there would be root's in that user's project. A test
// binary that is not root describes root through the seam (the gate runs no test as root); one that is root (the
// guest's root suites) uses its own credentials, and there root's own folder is scaffolded as before.
func TestInitAsRootRefusesAFolderThatIsNotRoots(t *testing.T) {
	t.Setenv("TEGO_CONFIG", "")
	proj, _ := beneathFixture(t)
	if os.Geteuid() == 0 {
		if err := os.Chown(proj, 1000, 1000); err != nil {
			t.Fatal(err)
		}
	} else {
		prev := learnEUID
		learnEUID = func() int { return 0 }
		t.Cleanup(func() { learnEUID = prev })
	}
	code, _, errs := run(t, "init", proj)
	if code != identity.ExitLauncher || !strings.Contains(errs, "as root in a folder that belongs to uid") || !strings.Contains(errs, "[privilege]") {
		t.Errorf("init as root in another user's folder: exit %d, stderr %q; want 125 [privilege]", code, errs)
	}
	for _, p := range []string{initDir, initContract, initGitignore} {
		if _, err := os.Lstat(filepath.Join(proj, p)); err == nil {
			t.Errorf("%s was written before the refusal", p)
		}
	}
	if os.Geteuid() == 0 {
		own, _ := beneathFixture(t)
		if code, out, errs := run(t, "init", own); code != identity.ExitOK {
			t.Errorf("init as root in a folder root owns: exit %d\n%s\n%s", code, out, errs)
		}
		return
	}
	learnEUID = os.Geteuid
	if code, out, errs := run(t, "init", proj); code != identity.ExitOK {
		t.Errorf("init as the folder's owner: exit %d\n%s\n%s", code, out, errs)
	}
}
