// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// `tego uninstall --everything`: what the list of created things (created.go) names is taken out, and only that.

// rigSampleFiles are what the sample project of these tests holds.
var rigSampleFiles = map[string]string{
	"package.json":      "{\"name\":\"sample\"}\n",
	"src/app.js":        "console.log('hi')\n",
	"tests/app.test.js": "test\n",
}

// rigSample writes a sample project as `tego start` does and returns the list entry that goes with it.
func rigSample(r *uninstallRig) createdThing {
	r.t.Helper()
	dir := r.path("tego-sample")
	th := createdThing{Kind: createdSample, Path: dir, MadeDir: true, Dirs: []string{"src", "tests"}, Files: map[string]string{}}
	for rel, data := range rigSampleFiles {
		write(r.t, filepath.Join(dir, rel), data)
		th.Files[rel] = sha256Hex([]byte(data))
	}
	return th
}

// rigList writes the list of created things the rig's home holds.
func rigList(r *uninstallRig, things ...createdThing) {
	r.t.Helper()
	if err := saveCreated(r.home, &createdList{Version: 1, Things: things}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *uninstallRig) list() *createdList {
	r.t.Helper()
	c, err := loadCreated(r.home)
	if err != nil {
		r.t.Fatal(err)
	}
	return c
}

// everything is `tego uninstall --everything --yes`, as a script runs it.
func (r *uninstallRig) everythingYes() int {
	r.env.everything, r.env.yes, r.env.interactive = true, true, false
	return r.run("")
}

func TestUninstallEverythingRemovesWhatTegoMadeAndTheListLast(t *testing.T) {
	r := newRig(t)
	r.units.present["tego-agent@retriever.service"] = true
	rigServices(r)
	rigList(r, rigSample(r), createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	// the folders that only held Tego's units and stamps go, and the systemd folders above them when that leaves them empty;
	// ~/.local/share and ~/.config themselves are the person's
	for _, gone := range []string{"tego-sample", ".local/bin", ".local/share/systemd/timers", ".local/share/systemd", ".config/systemd/user", ".config/systemd", ".config/tego", ".tego"} {
		if r.exists(gone) {
			t.Errorf("%s is still there:\n%s", gone, out)
		}
	}
	if !r.exists(".bashrc") {
		t.Errorf("the person's own .bashrc went")
	}
	if !strings.Contains(out, "Tego is removed. Nothing that Tego made remains on this machine.") {
		t.Errorf("the last screen does not say nothing remains:\n%s", out)
	}
	if strings.Contains(out, "Still here") || strings.Contains(out, "stays") {
		t.Errorf("the last screen names something that remains:\n%s", out)
	}
	if units := anyOfTegosUnitsLeft(r); len(units) != 0 {
		t.Errorf("units left: %v", units)
	}
	if !strings.Contains(out, "~/.bashrc is as it was before Tego added to it") {
		t.Errorf("the .bashrc line is not said:\n%s", out)
	}
}

func TestUninstallEverythingNeedsATerminalOrYes(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	r.env.everything, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitUsage || !r.exists("tego-sample/package.json") || !r.exists(".local/bin/tego") {
		t.Fatalf("--everything with no terminal and no --yes did something: exit %d\n%s", code, r.out)
	}
}

func TestUninstallEverythingKeepsAChangedSampleFileAndNamesIt(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	write(t, r.path("tego-sample/src/app.js"), "console.log('mine')\n")
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if !r.exists("tego-sample/src/app.js") || r.read("tego-sample/src/app.js") != "console.log('mine')\n" {
		t.Fatalf("the changed file did not survive:\n%s", out)
	}
	if r.exists("tego-sample/package.json") || r.exists("tego-sample/tests") {
		t.Errorf("the files Tego wrote, still as it wrote them, stayed:\n%s", out)
	}
	for _, want := range []string{"~/tego-sample: kept the 1 file you changed (src/app.js)", "What stays on this machine"} {
		if !strings.Contains(out, want) {
			t.Errorf("the last screen lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Nothing that Tego made remains") {
		t.Errorf("the last screen says nothing remains:\n%s", out)
	}
	// the list stays, and says so, because it still names the sample
	if !r.exists(".config/tego/created.json") || !strings.Contains(out, "created.json: stays") {
		t.Errorf("the list went while the sample it names is still here:\n%s", out)
	}
	if got := r.list().of(createdSample); len(got) != 1 {
		t.Errorf("the list lost the sample: %+v", r.list())
	}
}

func TestUninstallEverythingAsksAgainAboutAChangedSampleFileAndKeepsOnEnter(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r), createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	write(t, r.path("tego-sample/src/app.js"), "console.log('mine')\n")
	r.env.everything = true
	// the removal question, then the question about the changed file: Enter takes the default (keep)
	if code := r.run("y\n\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !strings.Contains(r.out.String(), "that you changed since Tego wrote it (src/app.js)? This cannot be undone. [y/N]") {
		t.Errorf("the question about the changed file is not asked:\n%s", r.out)
	}
	if !r.exists("tego-sample/src/app.js") {
		t.Errorf("Enter deleted the changed file")
	}
	// and a yes deletes it, and then the folder Tego made goes too
	r2 := newRig(t)
	rigList(r2, rigSample(r2), createdThing{Kind: createdFolder, Path: r2.path(".local/bin")})
	write(t, r2.path("tego-sample/src/app.js"), "console.log('mine')\n")
	r2.env.everything = true
	if code := r2.run("y\ny\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r2.out)
	}
	if r2.exists("tego-sample") {
		t.Errorf("a yes left the sample:\n%s", r2.out)
	}
	if !strings.Contains(r2.out.String(), "Nothing that Tego made remains") {
		t.Errorf("last screen:\n%s", r2.out)
	}
}

func TestUninstallEverythingNeverRemovesAFileOfTheirsInTheSampleFolder(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	write(t, r.path("tego-sample/NOTES.md"), "my notes\n")
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if r.read("tego-sample/NOTES.md") != "my notes\n" {
		t.Errorf("a file Tego did not write was touched")
	}
	if r.exists("tego-sample/package.json") {
		t.Errorf("what Tego wrote stayed")
	}
	if !strings.Contains(r.out.String(), "~/tego-sample still holds 1 file or folder Tego did not write (NOTES.md)") {
		t.Errorf("last screen:\n%s", r.out)
	}
}

func TestUninstallEverythingNeverFollowsALinkOutOfTheHome(t *testing.T) {
	r := newRig(t)
	outside := t.TempDir()
	write(t, filepath.Join(outside, "precious"), "keep\n")
	th := createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true, Files: map[string]string{"precious": sha256Hex([]byte("keep\n"))}}
	if err := os.Symlink(outside, r.path("tego-sample")); err != nil {
		t.Fatal(err)
	}
	rigList(r, th, createdThing{Kind: createdFolder, Path: r.path("trap")}, createdThing{Kind: createdProject, Path: r.path("proj/.tego")})
	if err := os.Symlink(outside, r.path("trap")); err != nil {
		t.Fatal(err)
	}
	write(t, r.path("proj/x"), "x")
	if err := os.Symlink(outside, r.path("proj/.tego")); err != nil {
		t.Fatal(err)
	}
	r.everythingYes()
	if r.read2(filepath.Join(outside, "precious")) != "keep\n" {
		t.Errorf("a file outside the home was removed through a link")
	}
	for _, rel := range []string{"tego-sample", "trap", "proj/.tego"} {
		if st, err := os.Lstat(r.path(rel)); err != nil || st.Mode()&os.ModeSymlink == 0 {
			t.Errorf("the link %s was removed or replaced", rel)
		}
	}
}

func (r *uninstallRig) read2(abs string) string {
	b, err := os.ReadFile(abs)
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func TestUninstallEverythingRemovesTheCopiesItMadeOnlyWhileTheyAreAsMade(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".profile.tego-backup"), "profile as it was\n")
	write(t, r.path(".bashrc.tego-backup"), "bashrc as it was\n")
	rigList(r,
		createdThing{Kind: createdBackup, Path: r.path(".profile.tego-backup"), Digest: sha256Hex([]byte("profile as it was\n"))},
		createdThing{Kind: createdBackup, Path: r.path(".bashrc.tego-backup"), Digest: sha256Hex([]byte("bashrc as it was\n"))})
	write(t, r.path(".bashrc.tego-backup"), "bashrc as it was\nand I edited this copy\n")
	r.everythingYes()
	out := r.out.String()
	if r.exists(".profile.tego-backup") {
		t.Errorf("the copy as it was made stayed:\n%s", out)
	}
	if !r.exists(".bashrc.tego-backup") || !strings.Contains(out, "~/.bashrc.tego-backup: kept, it changed since Tego made it") {
		t.Errorf("a copy that changed since was removed, or not named:\n%s", out)
	}
	if got := r.list().of(createdBackup); len(got) != 1 || got[0].Path != r.path(".bashrc.tego-backup") {
		t.Errorf("the list should name only the copy that stayed: %+v", got)
	}
}

func TestUninstallEverythingFoldersGoWhenEmptyAndStayNamedWhenNot(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".local/bin/mine"), "#!/bin/sh\n")
	write(t, r.path(".local/share/other"), "x")
	rigList(r, createdThing{Kind: createdFolder, Path: r.path(".local")}, createdThing{Kind: createdFolder, Path: r.path(".local/bin")},
		createdThing{Kind: createdFolder, Path: r.path("made-empty")})
	if err := os.Mkdir(r.path("made-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.everythingYes()
	out := r.out.String()
	if r.exists("made-empty") {
		t.Errorf("an empty folder Tego made stayed")
	}
	if !r.exists(".local/bin/mine") || !strings.Contains(out, "~/.local/bin: kept, it holds other files of yours") {
		t.Errorf("a folder with the person's file in it: kept=%v\n%s", r.exists(".local/bin/mine"), out)
	}
	if !strings.Contains(out, "~/.local: kept, it holds other files of yours") {
		t.Errorf("the parent folder, which still holds the other one, is not named:\n%s", out)
	}
}

func TestUninstallEverythingTurnsLingerBackOffOnlyWhenItWasFoundOff(t *testing.T) {
	for _, tc := range []struct {
		name        string
		found       string
		on, wantOff bool
	}{
		{"found off, on now: turned off", "off", true, true},
		{"found off, off now: nothing to do", "off", false, false},
		{"found on: Tego's to leave", "on", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			rigList(r, createdThing{Kind: createdLingerAt, Linger: tc.found, User: "tego"}, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
			offCalls := 0
			on := tc.on
			r.env.linger = func() (bool, string) { return on, "sudo loginctl disable-linger tego" }
			r.env.lingerOff = func(context.Context) error { offCalls++; on = false; return nil }
			r.everythingYes()
			out := r.out.String()
			if (offCalls == 1) != tc.wantOff {
				t.Errorf("linger turned off %d times, want it %v:\n%s", offCalls, tc.wantOff, out)
			}
			if tc.wantOff && (strings.Contains(out, "Linger is on") || !strings.Contains(out, "Nothing that Tego made remains")) {
				t.Errorf("last screen after turning linger off:\n%s", out)
			}
			if tc.found == "on" && !strings.Contains(out, "Linger is on for your account") {
				t.Errorf("linger the person had on is not mentioned:\n%s", out)
			}
			if r.exists(".config/tego/created.json") {
				t.Errorf("the list stays with nothing in it to remove: %+v", r.list())
			}
		})
	}
}

func TestUninstallEverythingNamesLingerItCouldNotTurnOff(t *testing.T) {
	r := newRig(t)
	rigList(r, createdThing{Kind: createdLingerAt, Linger: "off", User: "tego"}, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	r.env.linger = func() (bool, string) { return true, "sudo loginctl disable-linger tego" }
	r.env.lingerOff = func(context.Context) error { return errors.New("Interactive authentication required.") }
	r.everythingYes()
	out := r.out.String()
	for _, want := range []string{"linger is still on for your account", "Interactive authentication required.", "sudo loginctl disable-linger tego", "What stays on this machine"} {
		if !strings.Contains(out, want) {
			t.Errorf("last screen lacks %q:\n%s", want, out)
		}
	}
	if len(r.list().of(createdLingerAt)) != 1 {
		t.Errorf("the list forgot linger while it is still on")
	}
}

func TestUninstallEverythingRemovesAProjectsTegoFolderOnlyWhenItHoldsNothingOfTheirs(t *testing.T) {
	r := newRig(t)
	write(t, r.path("proj-a/.tego/cache/x"), "cache")
	if err := os.MkdirAll(r.path("proj-a/.tego/tmp"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, r.path("proj-b/.tego/agents/mine.yaml"), "name: mine\n")
	rigList(r, createdThing{Kind: createdProject, Path: r.path("proj-a/.tego")}, createdThing{Kind: createdProject, Path: r.path("proj-b/.tego")})
	r.everythingYes()
	out := r.out.String()
	if r.exists("proj-a/.tego") {
		t.Errorf("a project's .tego that held only run scratch stayed:\n%s", out)
	}
	if !r.exists("proj-b/.tego/agents/mine.yaml") || !strings.Contains(out, "proj-b/.tego: kept, it holds 1 file of yours (agents/mine.yaml)") {
		t.Errorf("a project's .tego with a contract in it:\n%s", out)
	}
}

func TestUninstallEverythingWithNoListRemovesOnlyWhatCanBeShownAndAsksAboutTheRest(t *testing.T) {
	r := newRig(t)
	rigServices(r)
	for rel, data := range rigSampleFiles {
		write(t, r.path("tego-sample/"+rel), data)
	}
	write(t, r.path(".profile.tego-backup"), "x\n")
	// no list at all
	if r.exists(".config/tego/created.json") {
		t.Fatal("the rig has a list")
	}
	r.env.everything, r.env.yes, r.env.interactive = true, true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	// shown to be Tego's: its own backup-copy names, the unit folders it emptied
	if r.exists(".profile.tego-backup") || r.exists(".config/systemd/user") || r.exists(".local/share/systemd/timers") {
		t.Errorf("what can be shown to be Tego's stayed:\n%s", out)
	}
	// the rest: kept with --yes, named
	if !r.exists("tego-sample/package.json") || !r.exists(".local/bin") {
		t.Errorf("--yes deleted what Tego could not show it made:\n%s", out)
	}
	for _, want := range []string{"~/tego-sample: kept (Tego has no record of making it", "~/.local/bin: kept (Tego has no record of making it)", "What stays on this machine"} {
		if !strings.Contains(out, want) {
			t.Errorf("last screen lacks %q:\n%s", want, out)
		}
	}
	// at a terminal the same questions are asked, default keep, and a yes removes
	r2 := newRig(t)
	for rel, data := range rigSampleFiles {
		write(t, r2.path("tego-sample/"+rel), data)
	}
	r2.env.everything = true
	if code := r2.run("y\n\n\n"); code != identity.ExitOK || !r2.exists("tego-sample/package.json") {
		t.Fatalf("Enter at the sample question: exit %d, sample kept=%v\n%s", code, r2.exists("tego-sample/package.json"), r2.out)
	}
	r3 := newRig(t)
	for rel, data := range rigSampleFiles {
		write(t, r3.path("tego-sample/"+rel), data)
	}
	r3.env.everything = true
	if code := r3.run("y\ny\ny\n"); code != identity.ExitOK || r3.exists("tego-sample") || r3.exists(".local/bin") {
		t.Fatalf("yes at both questions: exit %d, sample=%v bin=%v\n%s", code, r3.exists("tego-sample"), r3.exists(".local/bin"), r3.out)
	}
}

func TestUninstallAsksTheLastQuestionOnlyWhenTheListHoldsSomething(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	// yes to the removal, Enter at the last question: the default is no, and the sample stays
	if code := r.run("y\n\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if !strings.Contains(out, "Also remove everything else Tego made on this machine (listed above)?") || !strings.Contains(out, "[y/N]") {
		t.Errorf("no last question:\n%s", out)
	}
	if !r.exists("tego-sample/package.json") {
		t.Errorf("Enter removed the sample")
	}
	if !r.exists(".config/tego/created.json") || !strings.Contains(out, "The list of what Tego made stays in ~/.config/tego/created.json") {
		t.Errorf("the list is not kept and named after a default run:\n%s", out)
	}
	// a yes removes it, and the list goes with it
	r2 := newRig(t)
	rigList(r2, rigSample(r2))
	if code := r2.run("y\n\ny\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r2.out)
	}
	if r2.exists("tego-sample") || r2.exists(".config/tego/created.json") {
		t.Errorf("a yes to the last question left the sample or the list:\n%s", r2.out)
	}
	// a list with nothing in it asks nothing
	r3 := newRig(t)
	rigList(r3)
	r3.run("y\n\n")
	if strings.Contains(r3.out.String(), "everything else") {
		t.Errorf("the last question is asked with nothing to remove:\n%s", r3.out)
	}
}

func TestUninstallKeepsTheListWhileOtherThingsAreDeletedAndTheDefaultRunHasNoListQuestionWithYes(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	r.env.yes, r.env.interactive, r.env.deleteRecords = true, false, true
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !r.exists(".config/tego/created.json") || r.exists(".config/tego/agents") || !r.exists("tego-sample/package.json") {
		t.Errorf("records deleted, the sample and the list must stay: list=%v agents=%v sample=%v", r.exists(".config/tego/created.json"), r.exists(".config/tego/agents"), r.exists("tego-sample/package.json"))
	}
	if !strings.Contains(r.out.String(), "Add --everything to remove it") {
		t.Errorf("--yes does not say how to remove what Tego made:\n%s", r.out)
	}
}

func TestUninstallSavedSignInsStayWhileAServiceThatNeedsThemStaysAndSayWhy(t *testing.T) {
	r := newRig(t)
	r.units.present["tego-agent@retriever.service"] = true
	r.env.yes, r.env.interactive = true, false
	r.run("")
	if !r.exists(".config/tego/agent.env") || !strings.Contains(r.out.String(), "Kept: ~/.config/tego/agent.env (your saved agent sign-ins): the services above use it") {
		t.Fatalf("saved sign-ins:\n%s", r.out)
	}
	// with the services stopped too, they go
	r.env.stopAgents = true
	r.run("")
	if r.exists(".config/tego/agent.env") {
		t.Errorf("the saved sign-ins stayed after the services were removed:\n%s", r.out)
	}
}

// TestReinstallAfterAnUninstallThatKeptTheRecords: the first removal keeps the records, so the list of what Tego made stays
// with them; the installer's note from the second install is adopted into it; a later `--everything` takes out what both
// installs made, and the machine is as it was before the first one.
func TestReinstallAfterAnUninstallThatKeptTheRecords(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r), createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("first removal: exit %d\n%s", code, r.out)
	}
	if !r.exists(".tego/chain.log") || !r.exists("tego-sample/package.json") || len(r.list().Things) != 3 {
		t.Fatalf("the first removal kept the records, the sample and the list: chain=%v sample=%v list=%+v", r.exists(".tego/chain.log"), r.exists("tego-sample/package.json"), r.list().Things)
	}
	// the second install: the programs are back, and its note names one folder more
	write(t, r.path(".local/bin/tego"), "tego bytes")
	write(t, r.path(".local/bin/tego-control"), rigControl)
	write(t, r.path(".local/bin/"+installNoteName), "folder\t"+r.path(".cache-made")+"\nlinger\toff\ttego\n")
	if n := adoptInstallNote(r.home, r.path(".local/bin")); n != 2 {
		t.Fatalf("adopted %d lines", n)
	}
	if got := r.list(); len(got.of(createdSample)) != 1 || len(got.of(createdFolder)) != 2 || len(got.of(createdLingerAt)) != 1 {
		t.Fatalf("the list after the second install: %+v", got.Things)
	}
	if err := os.Mkdir(r.path(".cache-made"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.env.linger = func() (bool, string) { return false, "" }
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("second removal: exit %d\n%s", code, r.out)
	}
	for _, gone := range []string{".tego", ".config/tego", "tego-sample", ".local/bin", ".cache-made"} {
		if r.exists(gone) {
			t.Errorf("%s is still there after --everything:\n%s", gone, r.out)
		}
	}
	if !strings.Contains(r.out.String(), "Nothing that Tego made remains on this machine.") {
		t.Errorf("last screen:\n%s", r.out)
	}
}

// rigSampleRun makes what `tego start` and its demonstration run leave in the sample project after its files, and has
// Tego record it as it does.
func rigSampleRun(r *uninstallRig) {
	r.t.Helper()
	write(r.t, r.path("tego-sample/demo-out/tego-hello.txt"), "hello\n")
	write(r.t, r.path("tego-sample/.tego/claude/state.json"), "{}\n")
	if err := os.MkdirAll(r.path("tego-sample/.tego/tmp"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	recordSampleGenerated(r.home, r.path("tego-sample"))
}

func TestUninstallEverythingTakesWhatTheSamplesOwnRunsMadeInIt(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r), createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	rigSampleRun(r)
	got := r.list().of(createdSample)[0]
	if got.Files["demo-out/tego-hello.txt"] == "" || !containsString(got.Dirs, ".tego/claude") || !containsString(got.Dirs, "demo-out") {
		t.Fatalf("the list does not name what the sample's runs made: %+v", got)
	}
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if r.exists("tego-sample") || !strings.Contains(r.out.String(), "Nothing that Tego made remains") {
		t.Errorf("the sample and what its runs made should be gone:\n%s", r.out)
	}
}

func TestUninstallEverythingKeepsWhatTheSamplesRunsMadeThatIsYours(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r), createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	rigSampleRun(r)
	write(t, r.path("tego-sample/.tego/agents/mine.yaml"), "name: mine\n")    // a contract of the person's, in Tego's folder
	write(t, r.path("tego-sample/demo-out/tego-hello.txt"), "edited by me\n") // the demonstration's output, changed
	r.everythingYes()
	out := r.out.String()
	if !r.exists("tego-sample/.tego/agents/mine.yaml") || r.read("tego-sample/demo-out/tego-hello.txt") != "edited by me\n" {
		t.Errorf("something of the person's went:\n%s", out)
	}
	if r.exists("tego-sample/package.json") || r.exists("tego-sample/.tego/claude") && !r.exists("tego-sample/.tego/agents") {
		t.Errorf("what Tego wrote stayed:\n%s", out)
	}
	for _, want := range []string{"tego-sample: kept the 1 file you changed (demo-out/tego-hello.txt)", "tego-sample still holds"} {
		if !strings.Contains(out, want) {
			t.Errorf("the last screen lacks %q:\n%s", want, out)
		}
	}
}

func TestSampleGeneratedThingsAreRecordedOnlyForASampleTegoMadeWhole(t *testing.T) {
	r := newRig(t)
	th := rigSample(r)
	th.MadeDir = false // the folder was already the person's
	rigList(r, th)
	rigSampleRun(r)
	if g := r.list().of(createdSample)[0]; len(g.Dirs) != 2 || g.Files["demo-out/tego-hello.txt"] != "" {
		t.Errorf("a folder that was already there got Tego's claim on its .tego and demo-out: %+v", g)
	}
}

// TestUninstallReadsTheInstallersNoteButWritesNothingUntilTheAnswerIsYes: the note counts in what is offered, and a no leaves the
// machine exactly as it was (no list is made, the note stays); a yes adopts it.
func TestUninstallReadsTheInstallersNoteButWritesNothingUntilTheAnswerIsYes(t *testing.T) {
	r := newRig(t)
	note := ".local/bin/" + installNoteName
	write(t, r.path(note), "folder\t"+r.path(".local/bin")+"\n")
	if code := r.run("n\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	if !strings.Contains(r.out.String(), "the folder ~/.local/bin when empty by then") || !strings.Contains(r.out.String(), "Nothing was changed.") {
		t.Errorf("the note's folder is not offered, or the no did not end the run:\n%s", r.out)
	}
	if !r.exists(note) || r.exists(".config/tego/created.json") {
		t.Errorf("a no changed the machine: note=%v list=%v", r.exists(note), r.exists(".config/tego/created.json"))
	}
	r2 := newRig(t)
	write(t, r2.path(note), "folder\t"+r2.path(".local/bin")+"\n")
	if code := r2.run("y\n\ny\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r2.out)
	}
	if r2.exists(note) {
		t.Errorf("the note was not adopted")
	}
}

func TestUninstallEverythingLeavesASystemdFolderThatHoldsAnotherUnit(t *testing.T) {
	r := newRig(t)
	rigServices(r)
	write(t, r.path(".config/systemd/user/mine.service"), "[Unit]\nDescription=mine\n")
	rigList(r, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	r.everythingYes()
	if !r.exists(".config/systemd/user/mine.service") || !r.exists(".config/systemd") {
		t.Errorf("a unit of the person's, or the folder it is in, went:\n%s", r.out)
	}
	if r.exists(".local/share/systemd") {
		t.Errorf("the empty timer folders stayed")
	}
}
