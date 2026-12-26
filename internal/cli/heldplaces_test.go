// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// ownFolderRules are rules that put Pi's own folder in the project; deny is their fs.deny_write list.
func ownFolderRules(deny string) string {
	return "version: 0\nname: pi\ncommand: [\"/bin/true\"]\nfs:\n  write: [\"./.tego/pi/\"]\n" + deny +
		"net: {allow: []}\nenv:\n  set:\n    PI_CODING_AGENT_DIR: \"${TEGO_PROJECT_DIR}/.tego/pi\"\n"
}

// TestARunMakesTheHeldPlacesAgain: in a fresh clone, whose .tego folder git does not carry, the places the rules hold
// are made before the run compiles; a check says the rules are fine without them, and any other entry that is not there
// is held by its name and named as not there.
func TestARunMakesTheHeldPlacesAgain(t *testing.T) {
	dir, rules := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	file := filepath.Join(rules, "pi.yaml")
	text := ownFolderRules("  deny_write: [\"./.tego/pi/extensions/\", \"./.tego/pi/auth.json\"]\n")
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(".tego/pi", 0o755); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := run(t, "rules", "check", file); code != identity.ExitOK {
		t.Fatalf("rules check in a fresh clone: exit %d\n%s%s", code, out, errs)
	}
	c, ds, err := agent.LoadBytes(file, []byte(text), nil)
	if err != nil {
		t.Fatal(ds, err)
	}
	var said bytes.Buffer
	makeHeldPlaces(t.Context(), c, &said)
	if st, err := os.Stat(".tego/pi/extensions"); err != nil || !st.IsDir() {
		t.Errorf("extensions/ was not made: %v", err)
	}
	if b, err := os.ReadFile(".tego/pi/auth.json"); err != nil || string(b) != "{}\n" {
		t.Errorf("auth.json holds %q (%v)", b, err)
	}
	if said.Len() != 0 {
		t.Errorf("said %q", said.String())
	}
	other := strings.Replace(text, "./.tego/pi/auth.json", "./.tego/pi/notes", 1)
	if err := os.WriteFile(file, []byte(other), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "rules", "check", file); code != identity.ExitOK || !strings.Contains(errs, "not there yet") {
		t.Errorf("an entry Tego does not make: exit %d, %s", code, errs)
	}
}

// TestARunMakesTheTegoFolderAgain: rules that write a folder below .tego get it, kept out of git, in a project that has
// none, though they hold nothing there; those that write only the temporary folder, which a run makes, leave no file.
func TestARunMakesTheTegoFolderAgain(t *testing.T) {
	for write, want := range map[string]bool{"./.tego/cache/": true, "./.tego/tmp/": false} {
		t.Chdir(t.TempDir())
		c, ds, err := agent.LoadBytes("a.yaml", []byte("version: 0\nname: a\ncommand: [\"/bin/true\"]\nfs:\n  write: [\""+write+"\"]\nnet: {allow: []}\n"), nil)
		if err != nil {
			t.Fatal(ds, err)
		}
		var said bytes.Buffer
		makeHeldPlaces(t.Context(), c, &said)
		b, _ := os.ReadFile(".tego/.gitignore")
		if strings.Contains(string(b), "\n/cache/\n") != want || fileExistsLstat(".tego") != want || said.Len() != 0 {
			t.Errorf("%s: .gitignore holds %q, said %q", write, b, said.String())
		}
		at, err := filepath.Abs(".tego")
		if err != nil {
			t.Fatal(err)
		}
		if got := createdListed(ownLogHomeOf(0), createdProject, at); got != want {
			t.Errorf("%s: the folder is on the list of what tego made: %v", write, got)
		}
	}
}

// TestAFolderThatWasThereIsNotOnTheList: a .tego folder a run found is not one tego made, so removing Tego leaves it.
func TestAFolderThatWasThereIsNotOnTheList(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir(".tego", 0o755); err != nil {
		t.Fatal(err)
	}
	c, ds, err := agent.LoadBytes("a.yaml", []byte("version: 0\nname: a\ncommand: [\"/bin/true\"]\nfs:\n  write: [\"./.tego/cache/\"]\nnet: {allow: []}\n"), nil)
	if err != nil {
		t.Fatal(ds, err)
	}
	makeHeldPlaces(t.Context(), c, io.Discard)
	at, err := filepath.Abs(".tego")
	if err != nil {
		t.Fatal(err)
	}
	if createdListed(ownLogHomeOf(0), createdProject, at) {
		t.Error("a folder that was there is on the list of what tego made")
	}
}

// TestRulesCheckNamesTheOpenPlaces: rules written before Tego held them keep working, and the check names what a newer
// file would add; rules that hold every place, or put the folder elsewhere, are told nothing.
func TestRulesCheckNamesTheOpenPlaces(t *testing.T) {
	dir, rules := t.TempDir(), t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(".tego/pi", 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(rules, "pi.yaml")
	check := func(text string) string {
		t.Helper()
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(t, "rules", "check", file)
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s%s", code, out, errs)
		}
		return errs
	}
	old := check(ownFolderRules(""))
	for _, want := range []string{"[held-places]", "Pi loads 16 places", `"./.tego/pi/extensions/"`, `"./.tego/pi/auth.json"`} {
		if !strings.Contains(old, want) {
			t.Errorf("the check does not say %s:\n%s", want, old)
		}
	}
	one := check(ownFolderRules("  deny_write: [\"./.tego/pi/extensions/\"]\n"))
	if !strings.Contains(one, "Pi loads 15 places") || strings.Contains(one[strings.Index(one, "Pi loads"):], `pi/extensions/"`) {
		t.Errorf("a place the rules hold is named as open:\n%s", one)
	}
	if elsewhere := check(strings.Replace(ownFolderRules(""), "}/.tego/pi\"", "}/state\"", 1)); strings.Contains(elsewhere, "[held-places]") {
		t.Errorf("rules that put the folder elsewhere are told of this one:\n%s", elsewhere)
	}
}
