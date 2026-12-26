// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestRulesEditSaveStaysInTheFolderItChecked: the fallback save of tego rules edit (a rules file the history's writer
// refuses) writes in the folder it opened, never by the path again. Between the check and the rename (the check is
// the seam) the folder is swapped for a link to another project's folder, and, in the second row, the temporary file
// is moved there too, as the review's attack does: the other project's agent.yaml keeps its bytes. The edit lands
// in the folder that was checked when its temporary file is still there, and is refused when it is not. By path, the
// rename replaced the other project's agent.yaml and the closing check passed.
func TestRulesEditSaveStaysInTheFolderItChecked(t *testing.T) {
	for _, moveTemp := range []bool{false, true} {
		t.Run(map[bool]string{false: "the folder", true: "the folder and the temporary file"}[moveTemp], func(t *testing.T) {
			base, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			proj, other := filepath.Join(base, "proj"), filepath.Join(base, "other")
			for _, d := range []string{proj, other} {
				if err := os.Mkdir(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := filepath.Join(proj, "agent.yaml")
			if err := os.WriteFile(path, []byte("mine\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(other, "agent.yaml"), []byte("theirs\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			err = atomicRulesWriteAt(t, path, []byte("edited\n"), 0o600, func() error {
				if err := os.Rename(proj, proj+".moved"); err != nil {
					return err
				}
				if moveTemp {
					names, err := filepath.Glob(filepath.Join(proj+".moved", ".tego-edit-*"))
					if err != nil || len(names) != 1 {
						t.Fatalf("temporary files: %v %v", names, err)
					}
					if err := os.Rename(names[0], filepath.Join(other, filepath.Base(names[0]))); err != nil {
						return err
					}
				}
				return os.Symlink(other, proj)
			})
			if b, rerr := os.ReadFile(filepath.Join(other, "agent.yaml")); rerr != nil || string(b) != "theirs\n" {
				t.Errorf("the edit landed in the other folder: %q, %v", b, rerr)
			}
			b, rerr := os.ReadFile(filepath.Join(proj+".moved", "agent.yaml"))
			switch {
			case moveTemp && err == nil:
				t.Error("the save went through with its temporary file moved out of the folder it checked")
			case !moveTemp && (err != nil || rerr != nil || string(b) != "edited\n"):
				t.Errorf("the folder that was checked does not hold the edit: %q, %v, %v", b, rerr, err)
			}
		})
	}
}

// TestRulesEditSaveReplacesTheFileAndRefusesALinkAtItsName: the fallback save replaces the rules file with the edit,
// keeping the mode asked for and leaving no temporary file; a symbolic link put at the file's name before the rename
// (the check is the seam) is refused, and the file it leads to keeps its bytes.
func TestRulesEditSaveReplacesTheFileAndRefusesALinkAtItsName(t *testing.T) {
	for _, link := range []bool{false, true} {
		t.Run(map[bool]string{false: "a normal save", true: "a link at the name"}[link], func(t *testing.T) {
			dir, err := filepath.EvalSymlinks(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			path, victim := filepath.Join(dir, "agent.yaml"), filepath.Join(t.TempDir(), "victim")
			for p, text := range map[string]string{path: "mine\n", victim: "victim\n"} {
				if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			err = atomicRulesWriteAt(t, path, []byte("edited\n"), 0o640, func() error {
				if !link {
					return nil
				}
				if err := os.Rename(path, path+".moved"); err != nil {
					return err
				}
				return os.Symlink(victim, path)
			})
			if b, rerr := os.ReadFile(victim); rerr != nil || string(b) != "victim\n" {
				t.Errorf("the link's target changed: %q, %v", b, rerr)
			}
			if names, _ := filepath.Glob(filepath.Join(dir, ".tego-edit-*")); len(names) != 0 {
				t.Errorf("temporary files left: %v", names)
			}
			if link {
				if err == nil || !strings.Contains(err.Error(), "not a link") {
					t.Errorf("save over a link = %v; want it refused", err)
				}
				return
			}
			fi, serr := os.Lstat(path)
			if err != nil || serr != nil || fi.Mode() != 0o640 || readFileText(t, path) != "edited\n" {
				t.Errorf("save = %v; file %v %v", err, fi, serr)
			}
		})
	}
}

// TestRulesEditMainSaveStaysInTheFolderItOpened: the save that keeps the change history (rulefile.Replace) goes through
// the folder tego rules edit opened before the editor, as the fallback save does. While the "editor" runs, the
// project folder is moved aside and its path pointed at another folder holding a byte-identical agent.yaml (a contract
// copied between projects): the edit lands in the folder that was opened, wherever it now is, the other folder's
// agent.yaml keeps its bytes, and the output says the folder moved. By path, Replace resolved the path again, found the
// same text there, and replaced the other project's rules.
func TestRulesEditMainSaveStaysInTheFolderItOpened(t *testing.T) {
	w := newRegistryWorld(t)
	const good = "version: 0\nname: helper\ncommand: [\"/bin/sh\"]\n"
	other := filepath.Join(filepath.Dir(w.project), "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(w.project, "agent.yaml")
	for _, p := range []string{path, filepath.Join(other, "agent.yaml")} {
		if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("TEGO_TEST_PROJ", w.project)
	t.Setenv("TEGO_TEST_OTHER", other)
	script := filepath.Join(t.TempDir(), "ed.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nmv \"$TEGO_TEST_PROJ\" \"$TEGO_TEST_PROJ.moved\" && "+
		"ln -s \"$TEGO_TEST_OTHER\" \"$TEGO_TEST_PROJ\" && printf '# edited\\n' >> \"$1\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", script)
	code, out, errs := run(t, "rules", "edit", path)
	if b, err := os.ReadFile(filepath.Join(other, "agent.yaml")); err != nil || string(b) != good {
		t.Errorf("the edit replaced the other folder's rules: %q, %v", b, err)
	}
	if code != identity.ExitOK || !strings.Contains(out, "Recorded in the change history") ||
		!strings.Contains(out, "the folder was moved while you edited; saved in the folder you opened") {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errs)
	}
	if b, err := os.ReadFile(filepath.Join(w.project+".moved", "agent.yaml")); err != nil || string(b) != good+"# edited\n" {
		t.Errorf("the folder that was opened does not hold the edit: %q, %v", b, err)
	}
}

// TestRulesEditReadsTheEditedCopyFromTheFolderItMade: the copy the editor was opened on is read back from the
// temporary folder tego made and held, never by its path again. While the "editor" runs, that folder is moved aside
// and its path pointed at another folder holding a file of the same name: the text returned is the one the editor
// saved in the folder tego made.
func TestRulesEditReadsTheEditedCopyFromTheFolderItMade(t *testing.T) {
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	other := filepath.Join(tmp, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "agent.yaml"), []byte("planted\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEGO_TEST_OTHER", other)
	script := filepath.Join(t.TempDir(), "ed.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf 'edited\\n' > \"$1\" && d=$(dirname \"$1\") && "+
		"mv \"$d\" \"$d.moved\" && ln -s \"$TEGO_TEST_OTHER\" \"$d\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VISUAL", script)
	var stderr bytes.Buffer
	got, code := editCopy("agent.yaml", []byte("original\n"), &stderr)
	if code != identity.ExitOK || string(got) != "edited\n" {
		t.Errorf("editCopy = %q, exit %d, stderr %s; want the text the editor saved in the folder tego made", got, code, &stderr)
	}
}
