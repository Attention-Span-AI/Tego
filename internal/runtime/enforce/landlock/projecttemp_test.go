// SPDX-License-Identifier: AGPL-3.0-only

package landlock

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// projectTempTable is a table whose one write entry is the temporary folder of the working directory wd.
func projectTempTable(wd string) *agent.RuleTable {
	return &agent.RuleTable{
		Contract: contractWith(true, true),
		FS: []agent.FSRule{{Path: filepath.Join(wd, ".tego", "tmp"), Kind: agent.FSWrite, Access: agent.AccessWriteSet,
			Missing: true, ProjectTemp: wd}},
	}
}

// projectDir is a working directory of the test: not writable by its group or by others, as a project folder is.
func projectDir(t *testing.T) string {
	t.Helper()
	dir := tempDir(t)
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// awayFromSharedTemp makes the project at wd one that is not in a shared temporary folder, wherever TMPDIR is: a test's own
// folders are under /tmp when TMPDIR is /tmp (a root suite's guest), and a project there is refused with no command to
// run (condition 3), which TestProjectTempAdviceGivesNoCommandInASharedTempFolder holds. The other roots stay as they are.
func awayFromSharedTemp(t *testing.T, wd string) {
	t.Helper()
	prev := sharedTempRoots
	sharedTempRoots = slices.DeleteFunc(slices.Clone(prev), func(root string) bool { return wd == root || strings.HasPrefix(wd, root+"/") })
	t.Cleanup(func() { sharedTempRoots = prev })
}

func prepareProjectTemp(t *testing.T, wd string, run Run) error {
	t.Helper()
	h, err := New(Options{syscalls: &fakeSyscalls{abi: 7}}).Prepare(context.Background(), projectTempTable(wd), run)
	if err == nil {
		_ = h.Close()
	}
	return err
}

func mode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode()
}

func wantProjectRefusal(t *testing.T, err error, words ...string) {
	t.Helper()
	if err == nil {
		t.Fatal("Prepare succeeded, want a refusal")
	}
	for _, w := range words {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("refusal %q lacks %q", err, w)
		}
	}
}

// Both folders are made through mkdirAs, with the dropped user's credentials and mode 0700: never as root and then a
// chown (condition 1).
func TestProjectTempIsMadeAsTheAgentBothFolders(t *testing.T) {
	type call struct {
		path     string
		mode     os.FileMode
		uid, gid int
	}
	var calls []call
	orig := mkdirAs
	mkdirAs = func(at *sys.FD, name string, mode os.FileMode, uid, gid int) error {
		calls = append(calls, call{name, mode, uid, gid})
		return mkdirat(at, name, mode)
	}
	origRun := runAsAgent
	var ignoreAs []call
	runAsAgent = func(uid, gid int, fn func()) error {
		ignoreAs = append(ignoreAs, call{"", 0, uid, gid})
		fn()
		return nil
	}
	t.Cleanup(func() { mkdirAs, runAsAgent = orig, origRun })
	wd := projectDir(t)
	uid, gid := os.Getuid(), os.Getgid()
	if err := prepareProjectTemp(t, wd, Run{Drop: true, DropUID: uid, DropGID: gid}); err != nil {
		t.Fatal(err)
	}
	want := []call{{".tego", 0o700, uid, gid}, {"tmp", 0o700, uid, gid}}
	if len(calls) != 2 || calls[0] != want[0] || calls[1] != want[1] {
		t.Fatalf("mkdirAs calls = %+v, want %+v", calls, want)
	}
	if m := mode(t, filepath.Join(wd, ".tego", "tmp")); m&0o077 != 0 {
		t.Errorf("tmp mode %v, want no group or other bit", m)
	}
	if len(ignoreAs) != 1 || ignoreAs[0].uid != uid || ignoreAs[0].gid != gid {
		t.Errorf(".gitignore written as %+v, want the agent %d:%d", ignoreAs, uid, gid)
	}
}

// A root launch makes both folders the dropped user's own, with the real credential switch.
func TestRootProjectTempIsTheDroppedUsers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to create a folder as another uid")
	}
	const uid, gid = 65534, 65534
	wd, err := os.MkdirTemp("/tmp", "tego-projtemp-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(wd) })
	if err := os.Chmod(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(wd, uid, gid); err != nil {
		t.Fatal(err)
	}
	if err := prepareProjectTemp(t, wd, Run{Drop: true, DropUID: uid, DropGID: gid}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{".tego", ".tego/tmp", ".tego/tmp/.gitignore"} {
		st := mustStat(t, filepath.Join(wd, p))
		if st.Uid != uid || st.Gid != gid {
			t.Errorf("%s is %d:%d, want %d:%d", p, st.Uid, st.Gid, uid, gid)
		}
	}
}

func mustStat(t *testing.T, p string) *syscall.Stat_t {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t)
}

// A folder made by the run is kept out of git by its own .gitignore of one line, and the person's folder is left
// alone (condition 4).
func TestProjectTempKeepsItselfOutOfGit(t *testing.T) {
	wd := projectDir(t)
	if err := prepareProjectTemp(t, wd, Run{}); err != nil {
		t.Fatal(err)
	}
	ignore := filepath.Join(wd, ".tego", "tmp", ".gitignore")
	if b, err := os.ReadFile(ignore); err != nil || string(b) != "*\n" {
		t.Fatalf(".gitignore = %q, %v; want the one line *", b, err)
	}
	if st := mustStat(t, ignore); int(st.Uid) != os.Getuid() {
		t.Errorf(".gitignore is uid %d, want the agent's %d", st.Uid, os.Getuid())
	}

	mine := projectDir(t)
	if err := os.MkdirAll(filepath.Join(mine, ".tego", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareProjectTemp(t, mine, Run{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(mine, ".tego", "tmp", ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder the run did not make got a .gitignore: %v", err)
	}
}

// .tego as a link to another folder is never followed, and nothing is made through it (condition 2).
func TestProjectTempRefusesDotTegoLink(t *testing.T) {
	wd, elsewhere := projectDir(t), projectDir(t)
	if err := os.Symlink(elsewhere, filepath.Join(wd, ".tego")); err != nil {
		t.Fatal(err)
	}
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "symbolic link")
	if _, err := os.Lstat(filepath.Join(elsewhere, "tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder was made through the link: %v", err)
	}
}

// tmp as a link to another folder is refused too.
func TestProjectTempRefusesTmpLink(t *testing.T) {
	wd, elsewhere := projectDir(t), projectDir(t)
	if err := os.Mkdir(filepath.Join(wd, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(wd, ".tego", "tmp")); err != nil {
		t.Fatal(err)
	}
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "symbolic link")
}

// A folder that belongs to another user is refused: here the agent is another uid than the one that owns it.
func TestProjectTempRefusesAnotherUsersFolders(t *testing.T) {
	other := Run{Drop: true, DropUID: os.Getuid() + 1, DropGID: os.Getgid()}
	for _, place := range []string{".tego", ".tego/tmp"} {
		t.Run(place, func(t *testing.T) {
			wd := projectDir(t)
			if err := os.MkdirAll(filepath.Join(wd, place), 0o700); err != nil {
				t.Fatal(err)
			}
			if place == ".tego/tmp" {
				if err := os.Chmod(filepath.Join(wd, ".tego"), 0o700); err != nil {
					t.Fatal(err)
				}
			}
			if os.Getuid() == 0 {
				// root's own folder is one a .tego may be, and the agent is uid 1: the folder is a third user's.
				if err := os.Chown(filepath.Join(wd, place), 4242, 4242); err != nil {
					t.Fatal(err)
				}
			}
			wantProjectRefusal(t, prepareProjectTemp(t, wd, other), "belongs to user")
		})
	}
}

// A folder its group or every user can write is refused, as is the .tego that holds the agent's folder.
func TestProjectTempRefusesWritableFolders(t *testing.T) {
	for _, place := range []string{".tego", ".tego/tmp"} {
		t.Run(place, func(t *testing.T) {
			wd := projectDir(t)
			if err := os.MkdirAll(filepath.Join(wd, ".tego", "tmp"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(filepath.Join(wd, place), 0o777); err != nil {
				t.Fatal(err)
			}
			wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "written by its group or by every user")
		})
	}
}

// The folder swapped for a link to another folder after the checks and before the grant is opened by path moves
// nothing: the grant is refused because its descriptor is not the folder that was checked (condition 2).
func TestProjectTempRefusesASwapBeforeTheGrant(t *testing.T) {
	wd, elsewhere := projectDir(t), projectDir(t)
	if err := os.Mkdir(filepath.Join(wd, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(wd, ".tego", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	afterProjectTempChecked = func() {
		moved := filepath.Join(wd, ".tego", "tmp-moved")
		if err := os.Rename(filepath.Join(wd, ".tego", "tmp"), moved); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(wd, ".tego", "tmp")); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterProjectTempChecked = nil })
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "no longer the folder the run checked")
}

// The same swap of .tego, which holds the contract's neighbours.
func TestProjectTempRefusesDotTegoSwappedBeforeTheGrant(t *testing.T) {
	wd, elsewhere := projectDir(t), projectDir(t)
	if err := os.MkdirAll(filepath.Join(wd, ".tego", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(elsewhere, "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	afterProjectTempChecked = func() {
		if err := os.Rename(filepath.Join(wd, ".tego"), filepath.Join(wd, ".tego-moved")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(wd, ".tego")); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterProjectTempChecked = nil })
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "no longer the folder the run checked")
}

// A link put at .tego between the look that found tmp missing and the mkdir: the folder is made beneath the descriptor that
// was checked, never at the path, so nothing is made where the link leads and the grant is refused.
func TestProjectTempMakesNothingWhereALinkWasPutAfterTheLook(t *testing.T) {
	wd, elsewhere := projectDir(t), projectDir(t)
	if err := os.Mkdir(filepath.Join(wd, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	afterProjectFolderMissing = func() {
		if err := os.Rename(filepath.Join(wd, ".tego"), filepath.Join(wd, ".tego-moved")); err != nil {
			t.Error(err)
		}
		if err := os.Symlink(elsewhere, filepath.Join(wd, ".tego")); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { afterProjectFolderMissing = nil })
	if err := prepareProjectTemp(t, wd, Run{}); err == nil {
		t.Fatal("Prepare succeeded through a link put at .tego")
	}
	if _, err := os.Lstat(filepath.Join(elsewhere, "tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a folder was made where the link leads: %v", err)
	}
}

// A working directory its group or every user can write: the run makes nothing in it, and says what to do (condition 3).
func TestProjectTempIsNotMadeInAWritableWorkingDirectory(t *testing.T) {
	wd := tempDir(t)
	awayFromSharedTemp(t, wd)
	if err := os.Chmod(wd, 0o777); err != nil {
		t.Fatal(err)
	}
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "install -d -m 700 "+filepath.Join(wd, ".tego")+" "+filepath.Join(wd, ".tego", "tmp"), "group or every user can write")
	if _, err := os.Lstat(filepath.Join(wd, ".tego")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf(".tego was made in a writable working directory: %v", err)
	}
	// A folder that is there and sound is used whoever can write the directory above it.
	if err := os.MkdirAll(filepath.Join(wd, ".tego", "tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := prepareProjectTemp(t, wd, Run{}); err != nil {
		t.Errorf("an existing sound folder in a writable working directory: %v", err)
	}
}

// The refusal's command, run under a umask that leaves a folder group-writable (002, the case the page names), gives both
// folders the next run accepts, and nobody but the user can read (the advice used to be mkdir -p, which made 0775).
func TestProjectTempAdviceMakesFoldersTheNextRunAccepts(t *testing.T) {
	wd := tempDir(t)
	awayFromSharedTemp(t, wd)
	if err := os.Chmod(wd, 0o775); err != nil {
		t.Fatal(err)
	}
	err := prepareProjectTemp(t, wd, Run{})
	wantProjectRefusal(t, err, strings.Join(madeByHandCommand(wd), " "))
	install, lerr := exec.LookPath("install")
	if lerr != nil {
		t.Fatal(lerr)
	}
	words := madeByHandCommand(wd)
	cmd := exec.Command("sh", append([]string{"-c", `umask 002 && exec "$@"`, "sh", install}, words[1:]...)...)
	if out, rerr := cmd.CombinedOutput(); rerr != nil {
		t.Fatalf("%v: %v\n%s", words, rerr, out)
	}
	for _, p := range []string{".tego", ".tego/tmp"} {
		if m := mode(t, filepath.Join(wd, p)).Perm(); m != 0o700 {
			t.Errorf("%s is mode %o, want 700", p, m)
		}
	}
	if err := prepareProjectTemp(t, wd, Run{}); err != nil {
		t.Errorf("the folders the advice makes are refused by the next run: %v", err)
	}
}

// A working directory in a folder every user can write (/tmp, /var/tmp, /dev/shm, or beneath one): the refusal gives no
// command that would make the folders there, and says to run from a folder of the person's own (condition 3).
func TestProjectTempAdviceGivesNoCommandInASharedTempFolder(t *testing.T) {
	for _, tc := range []struct {
		name string
		wd   func(shared string) string
	}{
		{"the folder itself", func(shared string) string { return shared }},
		{"beneath it", func(shared string) string { return filepath.Join(shared, "project") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			shared := tempDir(t)
			if err := os.Chmod(shared, 0o777); err != nil {
				t.Fatal(err)
			}
			wd := tc.wd(shared)
			if err := os.MkdirAll(wd, 0o777); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(wd, 0o777); err != nil {
				t.Fatal(err)
			}
			prev := sharedTempRoots
			sharedTempRoots = []string{shared}
			t.Cleanup(func() { sharedTempRoots = prev })
			err := prepareProjectTemp(t, wd, Run{})
			wantProjectRefusal(t, err, "every user can write", "run from a folder of your own")
			for _, banned := range []string{"mkdir", "install", "chmod", "`"} {
				if strings.Contains(err.Error(), banned) {
					t.Errorf("the refusal holds %q, a command that makes the folder: %v", banned, err)
				}
			}
			if _, lerr := os.Lstat(filepath.Join(wd, ".tego")); !errors.Is(lerr, os.ErrNotExist) {
				t.Errorf(".tego was made in a shared folder: %v", lerr)
			}
		})
	}
}

func TestUnderSharedTempRoot(t *testing.T) {
	for d, want := range map[string]bool{"/tmp": true, "/tmp/p": true, "/var/tmp/a/b": true, "/dev/shm": true, "/tmpfoo": false, "/home/u/tmp": false, "/": false} {
		if got := underSharedTempRoot(d); got != want {
			t.Errorf("underSharedTempRoot(%q) = %v, want %v", d, got, want)
		}
	}
}

// A file system with no owners has words for a folder that is missing as well as for one that is there, a FUSE mount
// (ntfs-3g, exfat-fuse) has them, and the mount advice names the umask values that pass: 022 and 077 (condition 6).
func TestProjectTempWordsForFileSystemsWithoutOwners(t *testing.T) {
	for magic, name := range map[int64]string{0x4d44: "vfat", 0x2011bab0: "exfat", 0x5346544e: "NTFS", 0x65735546: "FUSE"} {
		words := noOwnerWords(magic)
		if !strings.Contains(words, name+" file system") || !strings.Contains(words, "umask=022 passes") || !strings.Contains(words, "umask=077") {
			t.Errorf("%s: %q", name, words)
		}
		err := writableParentRefusal("/p/.tego", "/p", "/p", words)
		wantProjectRefusal(t, err, "is missing", "which its group or every user can write", name+" file system")
		for _, banned := range []string{"install", "mkdir"} {
			if strings.Contains(err.Error(), banned) {
				t.Errorf("%s: a command that cannot change a mount's mode: %v", name, err)
			}
		}
	}
	if words := noOwnerWords(unix.EXT4_SUPER_MAGIC); words != "" {
		t.Errorf("ext4: %q", words)
	}
	wantProjectRefusal(t, writableParentRefusal("/p/.tego", "/p", "/p", ""), "install -d -m 700 /p/.tego /p/.tego/tmp")
	st := &unix.Stat_t{Mode: unix.S_IFDIR | 0o777, Uid: 1000}
	if why := projectFolderWhy(st, 1000, false, 0x65735546); !strings.Contains(why, "FUSE file system") || !strings.Contains(why, "make it mode 0700") {
		t.Errorf("a writable folder on FUSE: %q", why)
	}
}

// A working directory that is a link now was not one at compile (Workdir is resolved): refused, never followed.
func TestProjectTempRefusesAWorkingDirectoryThatIsALink(t *testing.T) {
	real, base := projectDir(t), projectDir(t)
	wd := filepath.Join(base, "link")
	if err := os.Symlink(real, wd); err != nil {
		t.Fatal(err)
	}
	wantProjectRefusal(t, prepareProjectTemp(t, wd, Run{}), "symbolic link")
	if _, err := os.Lstat(filepath.Join(real, ".tego")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf(".tego was made through the link: %v", err)
	}
}

// A file system with no owners is named in the refusal (condition 6).
func TestProjectFolderWhyNamesFileSystemsWithoutOwners(t *testing.T) {
	st := &unix.Stat_t{Mode: unix.S_IFDIR | 0o777, Uid: 0}
	for magic, name := range map[int64]string{0x4d44: "vfat", 0x2011bab0: "exfat", 0x5346544e: "NTFS", 0x7366746e: "NTFS"} {
		if why := projectFolderWhy(st, 1000, false, magic); !strings.Contains(why, name+" file system, which has no owners") || !strings.Contains(why, "uid=") {
			t.Errorf("%s: %q", name, why)
		}
	}
	if why := projectFolderWhy(st, 1000, false, unix.EXT4_SUPER_MAGIC); strings.Contains(why, "no owners") || why == "" {
		t.Errorf("ext4: %q", why)
	}
	ok := &unix.Stat_t{Mode: unix.S_IFDIR | 0o700, Uid: 1000}
	if why := projectFolderWhy(ok, 1000, false, 0x4d44); why != "" {
		t.Errorf("a sound folder on vfat refused: %q", why)
	}
	rootOwned := &unix.Stat_t{Mode: unix.S_IFDIR | 0o755, Uid: 0}
	if projectFolderWhy(rootOwned, 1000, true, 0) != "" || projectFolderWhy(rootOwned, 1000, false, 0) == "" {
		t.Error("root's own folder is accepted for .tego only")
	}
}
