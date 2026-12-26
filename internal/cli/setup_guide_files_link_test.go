// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A folder of the guide that belongs to someone else is "someone else's" when it is a real folder, and a link, with
// the two ways out, when the person's own link leads to it: the link is theirs, so "someone else's" blames the wrong thing.
func TestFolderOfSomeoneElseNamesALinkAsALink(t *testing.T) {
	home := t.TempDir()
	real := filepath.Join(t.TempDir(), "persist")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(home, ".config")
	if err := os.Symlink(real, linked); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(home, "plain"), 0o700); err != nil {
		t.Fatal(err)
	}

	got := foreignFolderError(home, filepath.Join(linked, "tego")).Error()
	for _, want := range []string{linked + " is a link", "real folder", "bind mount", "belongs to someone else"} {
		if !strings.Contains(got, want) {
			t.Errorf("through a link: %q lacks %q", got, want)
		}
	}
	plain := foreignFolderError(home, filepath.Join(home, "plain")).Error()
	if plain != "folder belongs to someone else: "+filepath.Join(home, "plain") {
		t.Errorf("a real folder: %q", plain)
	}
}

// The guide makes a file's missing folders where the person's own link leads. A link that takes a folder's place between the look
// at the path and the making, or one that leads nowhere, is refused, and nothing is made or opened behind it.
func TestGuideFoldersAreMadeWhereTheyWereRead(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	persist, elsewhere := t.TempDir(), t.TempDir()
	link := func(to, at string) {
		t.Helper()
		if err := os.Symlink(to, at); err != nil {
			t.Fatal(err)
		}
	}
	link(persist, filepath.Join(home, ".config"))
	if err := replaceGuideFile(home, ".config/tego/deep/x", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(persist, "tego/deep/x")); err != nil || string(b) != "x" {
		t.Errorf("the file behind the person's link: %q, %v", b, err)
	}

	there, missing, err := guideFolderThere(filepath.Join(home, "new/deep"))
	if err != nil || there != home || missing != "new/deep" {
		t.Fatalf("there %q, missing %q, %v; want %q and new/deep", there, missing, err, home)
	}
	link(elsewhere, filepath.Join(home, "new"))
	if fd, err := openGuideFolder(there, missing); !errors.Is(err, unix.ELOOP) {
		if err == nil {
			_ = fd.Close()
		}
		t.Errorf("a link put on the way afterwards: %v, want it refused as a link", err)
	}
	link(filepath.Join(elsewhere, "gone"), filepath.Join(home, "dangling"))
	if err := replaceGuideFile(home, "dangling/x", []byte("x"), 0o600); !errors.Is(err, unix.ELOOP) {
		t.Errorf("a link that leads nowhere: %v, want it refused as a link", err)
	}
	if made, err := os.ReadDir(elsewhere); err != nil || len(made) != 0 {
		t.Errorf("made behind a refused link: %v, %v", made, err)
	}
	if _, err := guideParent(home, "missing/x", false); !os.IsNotExist(err) {
		t.Errorf("a missing folder that is only read: %v, want not found", err)
	}
}
