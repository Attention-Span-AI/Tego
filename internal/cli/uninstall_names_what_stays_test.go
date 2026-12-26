// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const nothingRemains = "Nothing that Tego made remains"

// TestUninstallNamesThePathLineThatStays: with another program in ~/.local/bin the installer's PATH line stays, so the last
// screen of a removal of everything names it and does not say that nothing remains.
func TestUninstallNamesThePathLineThatStays(t *testing.T) {
	r := newRig(t)
	write(t, r.path(".profile"), installerPathLine+"\n")
	write(t, r.path(".local/bin/mine"), "theirs")
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if r.read(".profile") != installerPathLine+"\n" || !r.exists(".local/bin/mine") {
		t.Fatalf("the line or the person's program went:\n%s", out)
	}
	if strings.Contains(out, nothingRemains) || !strings.Contains(out, "  - the PATH line in ~/.profile: ~/.local/bin holds 1 other file that may need it") {
		t.Errorf("the last screen does not name the line that stays:\n%s", out)
	}
}

// TestUninstallTakesThePathLineWithTegosNode: the links into the Node.js that goes too are no other programs. It is
// different while that Node.js holds packages of the person's, since then it may stay.
func TestUninstallTakesThePathLineWithTegosNode(t *testing.T) {
	for name, theirs := range map[string]bool{"Tego's alone": false, "with a package of the person's": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			write(t, r.path(".profile"), installerPathLine+"\n")
			write(t, r.path(nodeDirRel+"/bin/node"), "")
			if theirs {
				write(t, r.path(nodeDirRel+"/lib/node_modules/typescript/package.json"), "{}")
			}
			if err := os.Symlink(r.path(nodeDirRel+"/bin/node"), r.path(localBin+"/node")); err != nil {
				t.Fatal(err)
			}
			rigList(r, createdThing{Kind: createdNode, Path: r.path(nodeDirRel)})
			if code := r.everythingYes(); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			if stays := r.exists(".profile") && strings.Contains(r.read(".profile"), installerPathLine); stays != theirs {
				t.Errorf("the PATH line stays: %v, want %v\n%s", stays, theirs, r.out)
			}
			if works := r.exists(localBin + "/node"); works != theirs {
				t.Errorf("the link to node stays: %v, want %v\n%s", works, theirs, r.out)
			}
		})
	}
}

// TestUninstallNamesRecordsKeptElsewhere: records that ledger_root puts outside ~/.tego are named in the list and at the end of a
// removal of everything, and never deleted.
func TestUninstallNamesRecordsKeptElsewhere(t *testing.T) {
	r := newRig(t)
	run := r.path("big-disk/tego/runs/" + rigRunOne + "/ledger")
	write(t, run, "run\n")
	r.env.recordsAt = r.path("big-disk/tego")
	if code := r.run("n\n"); code != identity.ExitOK || !strings.Contains(r.out.String(), "Left your records in ~/big-disk/tego") {
		t.Errorf("exit %d, and the list does not name them:\n%s", code, r.out)
	}
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if _, err := os.Stat(run); err != nil {
		t.Fatalf("the records went: %v\n%s", err, out)
	}
	if strings.Contains(out, nothingRemains) || !strings.Contains(out, "  - your records in ~/big-disk/tego, where ledger_root in your configuration puts them") {
		t.Errorf("the last screen does not name the records that stay:\n%s", out)
	}
}

// TestRecordsElsewhereIsTheConfiguredFolder: only a ledger_root outside ~/.tego is one, and a configuration that cannot
// be read names none (Tego keeps the records in ~/.tego then).
func TestRecordsElsewhereIsTheConfiguredFolder(t *testing.T) {
	_, home, _ := machineSources(os.Getuid(), false)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { // a configuration others can change is not read
		t.Fatal(err)
	}
	at := filepath.Join(dir, "tego.yaml")
	t.Setenv(config.EnvConfigVar, at)
	for name, tc := range map[string]struct{ config, want string }{
		"in ~/.tego":       {"ledger_root: " + home + "/.tego/runs\n", ""},
		"on another disk":  {"ledger_root: " + home + "/disk/records\n", home + "/disk/records"},
		"cannot be read":   {"ledger_root: [\n", ""},
		"a sibling's name": {"ledger_root: " + home + "/.tego-records\n", home + "/.tego-records"},
	} {
		write(t, at, tc.config)
		if got := recordsElsewhere(home); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// TestUninstallSaysWhatGoesWithAProjectsFolder: a project's .tego folder may hold an agent's sessions and sign-in, and the
// line that removes it says so.
func TestUninstallSaysWhatGoesWithAProjectsFolder(t *testing.T) {
	r := newRig(t)
	write(t, r.path("proj/.tego/claude/projects/session.jsonl"), "{}\n")
	if err := os.MkdirAll(r.path("bare/.tego/tmp"), 0o755); err != nil {
		t.Fatal(err)
	}
	rigList(r, createdThing{Kind: createdProject, Path: r.path("proj/.tego")}, createdThing{Kind: createdProject, Path: r.path("bare/.tego")})
	r.env.everything = true
	r.run("n\n")
	out := r.out.String()
	const sessions = "with claude in it: the agent's sessions, settings and sign-in"
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.Contains(l, "~/proj/.tego") && !strings.Contains(l, sessions):
			t.Errorf("the line does not say what goes with the folder: %q", l)
		case strings.Contains(l, "~/bare/.tego") && strings.Contains(l, sessions):
			t.Errorf("the line names an agent's folder that is not there: %q", l)
		}
	}
	if !strings.Contains(out, "~/proj/.tego") || !strings.Contains(out, "~/bare/.tego") {
		t.Errorf("the list lacks a project's folder:\n%s", out)
	}
}

// TestADownloadThatNeverEndedGoes: the folder of a download of Node.js that the computer's end cut short is removed by
// the next install and by the removal; one that may still be another window's stays, and so does any other folder.
func TestADownloadThatNeverEndedGoes(t *testing.T) {
	made := func(t *testing.T, home string) (old, young, theirs string) {
		t.Helper()
		parent := filepath.Dir(filepath.Join(home, nodeDirRel))
		old, young, theirs = filepath.Join(parent, nodeStages+"111"), filepath.Join(parent, nodeStages+"222"), filepath.Join(parent, nodeStages+"mine")
		for _, dir := range []string{old, young, theirs} {
			write(t, filepath.Join(dir, "node.tar.gz"), "half")
		}
		before := time.Now().Add(-48 * time.Hour)
		for _, dir := range []string{old, theirs} {
			if err := os.Chtimes(dir, before, before); err != nil {
				t.Fatal(err)
			}
		}
		return old, young, theirs
	}
	check := func(t *testing.T, old, young, theirs, out string) {
		t.Helper()
		if fileExistsLstat(old) || !fileExistsLstat(young) || !fileExistsLstat(theirs) {
			t.Errorf("left: the old one %v, a young one %v, another folder %v\n%s", fileExistsLstat(old), fileExistsLstat(young), fileExistsLstat(theirs), out)
		}
	}
	t.Run("install", func(t *testing.T) {
		r := newNodeRig(t)
		old, young, theirs := made(t, r.home)
		code, out, _ := r.pi("1\n")
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, out)
		}
		check(t, old, young, theirs, out)
	})
	t.Run("uninstall", func(t *testing.T) {
		r := newRig(t)
		old, young, theirs := made(t, r.home)
		if code := r.everythingYes(); code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, r.out)
		}
		check(t, old, young, theirs, r.out.String())
	})
}
