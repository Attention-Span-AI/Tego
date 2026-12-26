// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func TestCreatedListRoundTripsAndMergesWhatIsNamedTwice(t *testing.T) {
	home := t.TempDir()
	recordCreated(home, createdThing{Kind: createdSample, Path: home + "/tego-sample", MadeDir: true, Files: map[string]string{"a": "h1"}, Dirs: []string{"src"}})
	recordCreated(home, createdThing{Kind: createdSample, Path: home + "/tego-sample", Files: map[string]string{"a": "h2", "b": "h3"}, Dirs: []string{"src", "tests"}})
	c, err := loadCreated(home)
	if err != nil {
		t.Fatal(err)
	}
	got := c.of(createdSample)
	if len(got) != 1 || !got[0].MadeDir || got[0].Files["a"] != "h1" || got[0].Files["b"] != "h3" || len(got[0].Dirs) != 2 {
		t.Fatalf("a thing named twice must merge, keeping the first digest of a file: %+v", got)
	}
	st, err := os.Stat(filepath.Join(home, createdRel))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the list must be a file only the person reads: %v %v", st, err)
	}
	if c, err := loadCreated(t.TempDir()); err != nil || len(c.Things) != 0 {
		t.Errorf("a home with no list: %v %+v", err, c)
	}
	if err := os.WriteFile(filepath.Join(home, createdRel), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCreated(home); err == nil {
		t.Errorf("a list that cannot be read is an error, not an empty list")
	}
}

// TestTheListWaitsForItsLockOnlySoLong: an agent may read the list's folder and so hold its lock. A run goes on without its
// line, a login says why it was not made, and a removal says that the list stays as it is.
func TestTheListWaitsForItsLockOnlySoLong(t *testing.T) {
	r := newRig(t)
	rigList(r, createdThing{Kind: createdProject, Path: r.path("gone/.tego")})
	held, err := os.Open(filepath.Dir(r.path(createdRel)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Close() }()
	if err := unix.Flock(int(held.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	old := createdLockWait
	createdLockWait = 50 * time.Millisecond
	t.Cleanup(func() { createdLockWait = old })
	thing := createdThing{Kind: createdFolder, Path: r.path("made")}
	recordCreated(r.home, thing)
	if err := listCreated(r.home, thing); err == nil || !strings.Contains(err.Error(), "another program") {
		t.Errorf("a locked list: %v", err)
	}
	if code := r.everythingYes(); code != identity.ExitOK || !strings.Contains(r.out.String(), createdRel+": not changed: another program keeps it locked") {
		t.Errorf("a removal beside a locked list: exit %d\n%s", code, r.out)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if err := listCreated(r.home, thing); err != nil {
		t.Errorf("the lock is free: %v", err)
	}
}

func TestSampleProjectIsWrittenIntoTheListAtTheMomentItIsMade(t *testing.T) {
	home := t.TempDir()
	g := newWalk(strings.NewReader(""), io.Discard, false)
	dir, err := g.sampleProject(home)
	if err != nil {
		t.Fatal(err)
	}
	c, err := loadCreated(home)
	if err != nil {
		t.Fatal(err)
	}
	got := c.of(createdSample)
	if len(got) != 1 || got[0].Path != dir || !got[0].MadeDir || len(got[0].Files) == 0 {
		t.Fatalf("the sample project is not in the list: %+v", got)
	}
	for rel, want := range got[0].Files {
		if have := fileDigest(filepath.Join(dir, filepath.FromSlash(rel))); have != want {
			t.Errorf("%s: the list says %s, the file is %s", rel, want, have)
		}
	}
	s := inspectSample(got[0])
	if len(s.changed) != 0 || len(s.extra) != 0 || len(s.same) != len(got[0].Files) {
		t.Errorf("a fresh sample should read as unchanged: %+v", s)
	}
	// a file the person already had in a folder Tego fills in is theirs: not listed
	home2 := t.TempDir()
	mine := filepath.Join(home2, guideSample)
	if err := os.MkdirAll(mine, 0o755); err != nil {
		t.Fatal(err)
	}
	var first string
	for rel := range got[0].Files {
		first = rel
		break
	}
	if err := os.MkdirAll(filepath.Dir(filepath.Join(mine, first)), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(mine, first), []byte("mine"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := newWalk(strings.NewReader(""), io.Discard, false).sampleProject(home2); err != nil {
		t.Fatal(err)
	}
	c2, _ := loadCreated(home2)
	if th := c2.of(createdSample); len(th) != 1 || th[0].MadeDir {
		t.Fatalf("a folder that was there is not Tego's to remove: %+v", th)
	} else if _, ok := th[0].Files[first]; ok {
		t.Errorf("%s was the person's own file but is in the list", first)
	}
}

// the installer's note, as scripts/install.sh writes it
func installNote(home string, lines ...string) string {
	return strings.Join(lines, "\n") + "\n"
}

func TestInstallerNoteIsAdoptedIntoTheListAndRemoved(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	digest := sha256Hex([]byte("x"))
	note := installNote(home,
		"folder\t"+filepath.Join(home, ".local"),
		"folder\t"+bin,
		"backup\t"+filepath.Join(home, ".profile.tego-backup")+"\t"+digest,
		"linger\toff\ttego",
		"folder\t/etc",                         // outside the home: dropped
		"folder\t"+home+"/../etc",              // not clean: dropped
		"backup\t"+home+"/.x\tnot-a-digest",    // not a digest: dropped
		"linger\toff\tbad/name",                // not a user name: dropped
		"remove\t"+filepath.Join(home, ".ssh"), // not a thing the note may say: dropped
	)
	if err := os.WriteFile(filepath.Join(bin, installNoteName), []byte(note), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := adoptInstallNote(home, bin); n != 4 {
		t.Fatalf("adopted %d lines, want 4", n)
	}
	c, _ := loadCreated(home)
	if len(c.of(createdFolder)) != 2 || len(c.of(createdBackup)) != 1 || len(c.of(createdLingerAt)) != 1 || len(c.Things) != 4 {
		t.Fatalf("the list after adopting: %+v", c.Things)
	}
	if _, err := os.Stat(filepath.Join(bin, installNoteName)); !os.IsNotExist(err) {
		t.Errorf("the note stays after it was adopted")
	}
	if c.of(createdLingerAt)[0].Linger != "off" || c.of(createdLingerAt)[0].User != "tego" {
		t.Errorf("linger: %+v", c.of(createdLingerAt))
	}
}

func TestInstallerNoteOutsideTheDefaultFolderIsNotRead(t *testing.T) {
	home := t.TempDir()
	other := filepath.Join(home, "elsewhere")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, installNoteName), []byte("folder\t"+other+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := adoptInstallNote(home, other); n != 0 {
		t.Errorf("a note in a folder the installer does not use was adopted")
	}
	if _, err := loadCreated(home); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, createdRel)); !os.IsNotExist(err) {
		t.Errorf("a list was written from nothing")
	}
}

// TestTheListSurvivesAnUpdateAndTheSecondNoteAddsToIt: an update runs the installer again, which leaves a note of what
// it made THIS time (nothing, when the folders were there); the list from the first install is still whole after both.
func TestTheListSurvivesAnUpdateAndTheSecondNoteAddsToIt(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, ".local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(bin, installNoteName), installNote(home, "folder\t"+bin, "linger\toff\ttego"))
	adoptInstallNote(home, bin)
	recordCreated(home, createdThing{Kind: createdSample, Path: home + "/tego-sample", MadeDir: true})
	before, _ := os.ReadFile(filepath.Join(home, createdRel))
	// the update: the installer finds everything in place and leaves no note
	if n := adoptInstallNote(home, bin); n != 0 {
		t.Fatal("adopted from nothing")
	}
	after, _ := os.ReadFile(filepath.Join(home, createdRel))
	if !bytes.Equal(before, after) {
		t.Errorf("the list changed on an update that made nothing")
	}
	// an update that had to make one more folder, and found linger on this time
	write(t, filepath.Join(bin, installNoteName), installNote(home, "folder\t"+filepath.Join(home, ".cache"), "linger\ton\ttego"))
	adoptInstallNote(home, bin)
	c, _ := loadCreated(home)
	if len(c.of(createdSample)) != 1 || len(c.of(createdFolder)) != 2 {
		t.Errorf("the update lost or doubled something: %+v", c.Things)
	}
	if l := c.of(createdLingerAt); len(l) != 1 || l[0].Linger != "off" {
		t.Errorf("the first reading of linger is the one that counts, since it describes what the installer found first: %+v", l)
	}
}

func TestInitWritesTheFolderItMadeIntoTheList(t *testing.T) {
	dir := t.TempDir()
	proj := filepath.Join(dir, "proj")
	if err := os.Mkdir(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "init", proj); code != 0 {
		t.Fatalf("init: exit %d %q", code, errs)
	}
	c, err := loadCreated(testHome)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, th := range c.of(createdProject) {
		found = found || th.Path == filepath.Join(proj, ".tego")
	}
	if !found {
		t.Fatalf("the .tego folder init made is not in the list: %+v", c.Things)
	}
	// a second init makes nothing, and the folder that was already there is not claimed
	proj2 := filepath.Join(dir, "proj2")
	if err := os.MkdirAll(filepath.Join(proj2, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	run(t, "init", proj2)
	c, _ = loadCreated(testHome)
	for _, th := range c.of(createdProject) {
		if th.Path == filepath.Join(proj2, ".tego") {
			t.Errorf("a .tego folder that was already there is in the list as Tego's")
		}
	}
}
