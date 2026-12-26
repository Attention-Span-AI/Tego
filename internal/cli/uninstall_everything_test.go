// SPDX-License-Identifier: AGPL-3.0-only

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
		{"Tego turned it on, on now: turned off", "off", true, true},
		{"found off, off now: nothing to do", "off", false, false},
		{"found on: Tego's to leave", "on", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			by := ""
			if tc.wantOff || tc.name == "found off, off now: nothing to do" {
				by = lingerBy // an entry Tego itself wrote when it changed the state
			}
			rigList(r, createdThing{Kind: createdLingerAt, Linger: tc.found, User: "tego", By: by}, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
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
			if tc.found == "on" && strings.Contains(strings.ToLower(out), "linger") {
				t.Errorf("linger the person had on before Tego is mentioned:\n%s", out)
			}
			if r.exists(".config/tego/created.json") {
				t.Errorf("the list stays with nothing in it to remove: %+v", r.list())
			}
		})
	}
}

func TestUninstallEverythingNamesLingerItCouldNotTurnOff(t *testing.T) {
	r := newRig(t)
	rigList(r, createdThing{Kind: createdLingerAt, Linger: "off", User: "tego", By: lingerBy}, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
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
	// NixOS row, round thirteen: the screen said "Turned linger back off" and then "linger is still on ... Access denied".
	// A step that did not do its thing is not reported as done: one sentence, the true one.
	if strings.Contains(out, "Turned linger back off") {
		t.Errorf("the screen says linger was turned off, and then that it is still on:\n%s", out)
	}
	if got := strings.Count(out, "linger is still on"); got != 1 {
		t.Errorf("linger's state is said %d times, want once:\n%s", got, out)
	}
}

// The other steps that keep something of the person's say so the same way: a folder that holds their files is not reported as
// removed and then as kept.
func TestUninstallEverythingDoesNotReportAKeptFolderAsRemoved(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".local/bin/mine"), "#!/bin/sh\n")
	rigList(r, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
	r.everythingYes()
	out := r.out.String()
	if strings.Contains(out, "Removed the folder ~/.local/bin") || strings.Contains(out, "Removed ~/.local/bin (") {
		t.Errorf("a folder that stays is reported as removed:\n%s", out)
	}
	if !strings.Contains(out, "~/.local/bin: kept, it holds other files of yours") {
		t.Errorf("the kept folder is not named:\n%s", out)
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
	write(t, r.path("tego-sample/src/app.js"), "console.log('mine')\n")
	// yes to the removal, Enter at the last question: the default is no, and the changed sample stays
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
	// a yes to it, and to the changed file, removes it, and the list goes with it
	r2 := newRig(t)
	rigList(r2, rigSample(r2))
	write(t, r2.path("tego-sample/src/app.js"), "console.log('mine')\n")
	if code := r2.run("y\n\ny\ny\n"); code != identity.ExitOK {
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
	write(t, r.path("tego-sample/src/app.js"), "console.log('mine')\n")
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
	sample := rigSample(r)
	// an agent ran in the sample and kept its state there, so the first removal keeps it
	write(t, r.path("tego-sample/.tego/claude/state.json"), "{}\n")
	sample.Dirs = append(sample.Dirs, ".tego", ".tego/claude")
	rigList(r, sample, createdThing{Kind: createdFolder, Path: r.path(".local/bin")})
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

// TestUninstallTakesAnUntouchedSample: a sample project Tego made whole, with every file as Tego wrote it and nothing
// else in it, goes with a plain `tego uninstall`, and the list no longer names it.
func TestUninstallTakesAnUntouchedSample(t *testing.T) {
	r := newRig(t)
	rigList(r, rigSample(r))
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if r.exists("tego-sample") || len(r.list().of(createdSample)) != 0 || !r.exists(".tego/chain.log") {
		t.Errorf("sample=%v list=%+v records=%v\n%s", r.exists("tego-sample"), r.list().Things, r.exists(".tego/chain.log"), out)
	}
	for _, want := range []string{"Removed the sample project ~/tego-sample", "records and contracts stay"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
	// a service of the person's that stays may be working in it
	r2 := newRig(t)
	r2.units.present["tego-agent@retriever.service"] = true
	rigList(r2, rigSample(r2))
	r2.env.yes, r2.env.interactive = true, false
	r2.run("")
	if !r2.exists("tego-sample/package.json") || !strings.Contains(r2.out.String(), "~/tego-sample: kept, a service of yours stays and may use it") {
		t.Errorf("with a kept service:\n%s", r2.out)
	}
}

// TestUninstallKeepsAnyOtherSampleAndSaysWhy: a plain `tego uninstall` leaves a sample project with anything in it that
// may be the person's, and the last screen names it with the reason.
func TestUninstallKeepsAnyOtherSampleAndSaysWhy(t *testing.T) {
	for why, change := range map[string]func(r *uninstallRig, th *createdThing){
		"because you changed src/app.js since Tego wrote it": func(r *uninstallRig, _ *createdThing) {
			write(r.t, r.path("tego-sample/src/app.js"), "console.log('mine')\n")
		},
		"because it holds what Tego did not write (hello.txt)": func(r *uninstallRig, _ *createdThing) {
			write(r.t, r.path("tego-sample/hello.txt"), "hello\n")
		},
		"because the folder was there before Tego wrote in it": func(_ *uninstallRig, th *createdThing) { th.MadeDir = false },
		"because files Tego wrote there are gone": func(_ *uninstallRig, th *createdThing) {
			th.Files["gone.txt"] = sha256Hex([]byte("gone\n"))
		},
		"because an agent kept its sessions or settings in its .tego folder": func(r *uninstallRig, th *createdThing) {
			write(r.t, r.path("tego-sample/.tego/pi/session.jsonl"), "{}\n")
			th.Dirs = append(th.Dirs, ".tego")
		},
		"because Tego has no record of making it": nil,
	} {
		t.Run(why, func(t *testing.T) {
			r := newRig(t)
			th := rigSample(r)
			if change != nil {
				change(r, &th)
				rigList(r, th)
			}
			r.env.yes, r.env.interactive = true, false
			if code := r.run(""); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if !r.exists("tego-sample/package.json") || !strings.Contains(r.out.String(), "Kept: ~/tego-sample, "+why) {
				t.Errorf("want the sample kept and %q:\n%s", why, r.out)
			}
		})
	}
}

// TestUninstallSaysThatEverythingTakesTheAgentsFolders: `tego uninstall --everything` removes an agent's .tego/claude and
// .tego/pi with the .tego folder Tego made in the sample, sessions, settings and sign-in included. The line that keeps
// such a sample says so, and so does the list that --everything shows; neither says it where the folders stay.
func TestUninstallSaysThatEverythingTakesTheAgentsFolders(t *testing.T) {
	const (
		kept   = "That also deletes the agent's .tego/claude and .tego/pi there, with its sessions, settings and sign-in, unless .tego holds a file of yours."
		listed = "and the agent's .tego/claude and .tego/pi (sessions, settings, sign-in)"
	)
	tegoMade := func(r *uninstallRig, th *createdThing) {
		th.Dirs = append(th.Dirs, ".tego")
		rigList(r, *th)
	}
	for name, c := range map[string]struct {
		setup               func(r *uninstallRig, th *createdThing)
		session             string
		warned, list, stays bool
	}{
		"Pi's session":               {tegoMade, ".tego/pi/session.jsonl", true, true, false},
		"Claude Code's after a demo": {func(r *uninstallRig, _ *createdThing) { rigSampleRun(r) }, ".tego/claude/session.jsonl", true, true, false},
		"tego init made the .tego": {func(r *uninstallRig, th *createdThing) {
			rigList(r, *th, createdThing{Kind: createdProject, Path: r.path("tego-sample/.tego")})
		}, ".tego/pi/session.jsonl", true, true, false},
		"a file of yours in .tego": {func(r *uninstallRig, th *createdThing) {
			tegoMade(r, th)
			write(r.t, r.path("tego-sample/.tego/notes.md"), "mine\n")
		}, ".tego/pi/session.jsonl", true, false, true},
		"a .tego Tego did not make": {func(r *uninstallRig, th *createdThing) {
			th.MadeDir = false
			rigList(r, *th)
		}, ".tego/pi/session.jsonl", false, false, true},
		"no file of an agent in .tego": {func(r *uninstallRig, th *createdThing) {
			tegoMade(r, th)
			write(r.t, r.path("tego-sample/src/app.js"), "mine\n")
		}, "", false, false, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			th := rigSample(r)
			rigList(r, th)
			c.setup(r, &th)
			if c.session != "" {
				write(t, r.path("tego-sample/"+c.session), "a session\n")
			}
			r.env.yes, r.env.interactive = true, false
			if code := r.run(""); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if said := r.out.String(); !strings.Contains(said, "Kept: ~/tego-sample, ") || strings.Contains(said, kept) != c.warned {
				t.Errorf("warned that the agent's folders go: want %v\n%s", c.warned, said)
			}
			write(t, r.path(".local/bin/tego"), "tego bytes")
			write(t, r.path(".local/bin/tego-control"), rigControl)
			if code := r.everythingYes(); code != identity.ExitOK {
				t.Fatalf("--everything: exit %d\n%s", code, r.out)
			}
			if said := r.out.String(); strings.Contains(said, listed) != c.list {
				t.Errorf("the list names the agent's folders: want %v\n%s", c.list, said)
			}
			if c.session != "" && r.exists("tego-sample/"+c.session) != c.stays {
				t.Errorf("the session is there after --everything: %v, want %v\n%s", !c.stays, c.stays, r.out)
			}
		})
	}
}

// rigSampleRun makes what `tego start` and its demonstration run leave in the sample project after its files, and has
// Tego record it as it does.
func rigSampleRun(r *uninstallRig) {
	r.t.Helper()
	write(r.t, r.path("tego-sample/demo-out/tego-hello.txt"), "hello\n")
	write(r.t, r.path("tego-sample/.tego/claude/state.json"), "{}\n")
	write(r.t, r.path("tego-sample/.tego/.gitignore"), "/claude/\n")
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

// ~/.config, when tego setup made it (the list names it), goes with the list once it is empty; never one that was
// there before, and never one that holds anything of the person's (a fresh NixOS account left an empty ~/.config).
func TestUninstallEverythingTakesAConfigFolderTegoMadeOnlyWhenEmpty(t *testing.T) {
	t.Run("made by tego, nothing else in it", func(t *testing.T) {
		r := newRig(t)
		rigList(r, createdThing{Kind: createdFolder, Path: r.path(".config")})
		if code := r.everythingYes(); code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, r.out)
		}
		if r.exists(".config") {
			t.Errorf("~/.config, which Tego made, is still there:\n%s", r.out)
		}
		if strings.Contains(r.out.String(), "~/.config: kept") {
			t.Errorf("the last screen says ~/.config stays:\n%s", r.out)
		}
		if r.exists(".config/tego/created.json") {
			t.Errorf("the list stayed")
		}
	})
	t.Run("not listed: it was there before", func(t *testing.T) {
		r := newRig(t)
		rigList(r, createdThing{Kind: createdFolder, Path: r.path("made-empty")})
		if err := os.Mkdir(r.path("made-empty"), 0o755); err != nil {
			t.Fatal(err)
		}
		r.everythingYes()
		if !r.exists(".config") {
			t.Errorf("a ~/.config that Tego has no record of making was removed")
		}
	})
	t.Run("listed, but the person keeps a file in it", func(t *testing.T) {
		r := newRig(t)
		write(t, r.path(".config/mine/settings"), "x")
		rigList(r, createdThing{Kind: createdFolder, Path: r.path(".config")})
		r.everythingYes()
		if !r.exists(".config/mine/settings") {
			t.Errorf("a file of the person's was removed:\n%s", r.out)
		}
		if strings.Contains(r.out.String(), "Nothing that Tego made remains") && r.exists(".config/tego/created.json") {
			t.Errorf("the list was kept yet the screen says nothing remains:\n%s", r.out)
		}
	})
}

// tego setup lists ~/.config when it made it, and only then.
func TestRecordConfigDirMadeOnlyWhenTegoMadeIt(t *testing.T) {
	home := t.TempDir()
	existed := configDirExists(home)
	if existed {
		t.Fatal("a fresh home has a ~/.config")
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	recordConfigDirMade(home, existed)
	c, err := loadCreated(home)
	if err != nil {
		t.Fatal(err)
	}
	if !c.configDirEntry(home) {
		t.Fatalf("~/.config, made by the run, is not listed: %+v", c.Things)
	}
	// Another home where it was there first.
	other := t.TempDir()
	if err := os.MkdirAll(filepath.Join(other, ".config", "tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	recordConfigDirMade(other, true)
	if c, err := loadCreated(other); err != nil || c.configDirEntry(other) {
		t.Fatalf("a ~/.config that was there before is listed: %+v, %v", c, err)
	}
}

// What stays because the person's own files sit in a folder Tego made is said once, with why the list is kept and how to
// end it (round five: the line read as a leftover Tego forgot).
func TestUninstallEverythingSaysWhyTheListStaysAfterAFolderOfTheirsIsKept(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".local/share/mine"), "x")
	rigList(r, createdThing{Kind: createdFolder, Path: r.path(".local")})
	r.everythingYes()
	out := r.out.String()
	if !r.exists(".local/share/mine") || !r.exists(".config/tego/created.json") {
		t.Fatalf("their file or the list is gone:\n%s", out)
	}
	for _, want := range []string{"created.json: stays on purpose", "now holds files of yours", "can remove it once you have emptied it", "delete this file by hand"} {
		if !strings.Contains(out, want) {
			t.Errorf("the last screen lacks %q:\n%s", want, out)
		}
	}
}

// A step that fails after the programs were removed (a folder Tego made that the system does not let it remove) cannot
// be finished by typing tego uninstall, which is gone by then: the closing says to remove the marked items by hand.
func TestUninstallFailureAfterTheProgramsAreGoneDoesNotNameTegoUninstall(t *testing.T) {
	r := newRig(t)
	locked := r.path("locked")
	if err := os.MkdirAll(filepath.Join(locked, "made-empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	rigList(r, createdThing{Kind: createdFolder, Path: filepath.Join(locked, "made-empty")})
	if err := os.Chmod(locked, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	code := r.everythingYes()
	out := r.out.String()
	if code != identity.ExitError || r.exists(".local/bin/tego") || !strings.Contains(out, "made-empty") {
		t.Fatalf("exit %d, tego kept %v:\n%s", code, r.exists(".local/bin/tego"), out)
	}
	if strings.Contains(out, "tego uninstall again") || strings.Contains(out, "run: tego uninstall") {
		t.Errorf("after the programs were removed, the words still say to run tego uninstall:\n%s", out)
	}
	if !strings.Contains(out, "by hand") {
		t.Errorf("the words do not say to finish by hand:\n%s", out)
	}
}

// TestUninstallThatDeletesRecordsSaysSoAndEnterIsNo: a removal whose flag deletes the records said "kept unless you say so"
// and "Kept: your records", asked only about "Tego will remove" with yes as Enter, and then deleted them.
func TestUninstallThatDeletesRecordsSaysSoAndEnterIsNo(t *testing.T) {
	const proof = " The records are the proof of what your agents did. This cannot be undone. [y/N]"
	for _, c := range []struct {
		name, question string
		flags          func(e *uninstallEnv)
		services       bool
	}{
		{"everything", "Remove everything listed above, your records and contracts too?" + proof, func(e *uninstallEnv) { e.everything = true }, true},
		{"the records alone", "Remove what is listed under \"Tego will remove\", and delete your records and contracts?" + proof,
			func(e *uninstallEnv) { e.deleteRecords = true }, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.units.present["tego-agent@retriever.service"] = c.services
			c.flags(r.env)
			if code := r.run("\n"); code != identity.ExitOK || !strings.Contains(r.out.String(), "Nothing was changed.") {
				t.Fatalf("Enter: exit %d\n%s", code, r.out)
			}
			out := r.out.String()
			for _, rel := range []string{".tego/runs/" + rigRunOne + "/ledger", ".config/tego/agents/claude.yaml", ".local/bin/tego"} {
				if !r.exists(rel) {
					t.Errorf("Enter deleted %s", rel)
				}
			}
			if !strings.Contains(out, c.question) || !strings.Contains(out, "Your records and contracts (deleted too, for good)") {
				t.Errorf("the screen does not say that the records go:\n%s", out)
			}
			if strings.Contains(out, "Kept: your records") || c.services && strings.Contains(out, "if you say so") {
				t.Errorf("the screen says that something stays which goes:\n%s", out)
			}
			if code := r.run("y\n"); code != identity.ExitOK || r.exists(".tego/runs") {
				t.Errorf("a yes: exit %d, records there: %v\n%s", code, r.exists(".tego/runs"), r.out)
			}
		})
	}
}

// TestUninstallEverythingAsksWhenNoRecordsAreLeft: with the records and contracts gone, --everything still asks before the
// services and the made things go, names them, and Enter is a no.
func TestUninstallEverythingAsksWhenNoRecordsAreLeft(t *testing.T) {
	r := newRig(t)
	r.units.present["tego-agent@retriever.service"] = true
	for _, rel := range []string{".tego", ".config/tego/agents"} {
		if err := os.RemoveAll(r.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	rigList(r, rigSample(r))
	r.env.everything = true
	if code := r.run("\n"); code != identity.ExitOK || !r.exists("tego-sample/package.json") || !r.exists(".local/bin/tego") || !r.units.present["tego-agent@retriever.service"] {
		t.Fatalf("Enter removed something: exit %d\n%s", code, r.out)
	}
	if out := r.out.String(); !strings.Contains(out, "Remove everything listed above? [y/N]") || !strings.Contains(out, "Nothing was changed.") {
		t.Errorf("the question:\n%s", out)
	}
	if code := r.run("y\n"); code != identity.ExitOK || r.exists("tego-sample") || r.exists(".local/bin/tego") {
		t.Errorf("a yes: exit %d\n%s", code, r.out)
	}
}

// TestUninstallTakesPythonsCopiesWithTheSample: the sample's page says to run its tests, and Python then keeps a compiled
// copy of each file beside it. The sample went only with files of the person's own in it before, so it stayed after that.
func TestUninstallTakesPythonsCopiesWithTheSample(t *testing.T) {
	for _, c := range []struct {
		name  string
		extra string
		stays bool
	}{
		{"compiled copies of Tego's files", "", false},
		{"a file of another kind beside them", "tests/__pycache__/notes.txt", true},
		{"the copy of a file Tego did not write", "tests/__pycache__/mine.cpython-312.pyc", true},
		{"a second copy, as pytest names it", "tests/__pycache__/test_notes.cpython-312-pytest-8.3.4.pyc", false},
		{"a file of one's own that ends as a copy does", "tests/__pycache__/test_notes.backup-2024.pyc", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			sample := createdThing{Kind: createdSample, Path: r.path("tego-sample"), MadeDir: true, Dirs: []string{"tests"},
				Files: map[string]string{"tests/test_notes.py": sha256Hex([]byte("pass\n"))}}
			write(t, r.path("tego-sample/tests/test_notes.py"), "pass\n")
			write(t, r.path("tego-sample/tests/__pycache__/test_notes.cpython-312.pyc"), "compiled")
			if c.extra != "" {
				write(t, r.path("tego-sample/"+c.extra), "mine")
			}
			rigList(r, sample)
			if code := r.run("y\n\n\n"); code != identity.ExitOK || r.exists("tego-sample") != c.stays {
				t.Fatalf("exit %d, the sample is there: %v, want %v\n%s", code, r.exists("tego-sample"), c.stays, r.out)
			}
			if c.stays && !r.exists("tego-sample/"+c.extra) {
				t.Errorf("a file of the person's is gone:\n%s", r.out)
			}
		})
	}
}
