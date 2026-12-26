// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	nameStoreGit = "/nix/store/gggggggg-git-2.50/bin/git"
	nameSysGit   = "/run/current-system/sw/bin/git"
	nameYourGit  = "/home/u/.nix-profile/bin/git"
)

// nameLastRun makes a repository whose one run of nameContract in cwd bound bound in store folders and found elsewhere's
// names in the classes it says, written through the real Writer.
func nameLastRun(t *testing.T, cwd string, bound []record.ExecBound, elsewhere []record.ExecElsewhere) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	id := "r-00000000-0000000000001-aaaaaa"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"}, ledger.WithAnchor(nameNopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"bash"}, RecordMinor: record.Minor, Cwd: cwd,
		ContractSource: &record.ContractSource{Path: nameContract}, ExecBound: bound, ExecBoundElsewhere: elsewhere}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	return root
}

// nameWhere describes a machine with a /nix/store, and the class of every file by its folder, for the rest of the test.
func nameWhere(t *testing.T, store bool) {
	t.Helper()
	oldStore, oldClass := agent.NixStorePresent, nameFileClass
	t.Cleanup(func() { agent.NixStorePresent, nameFileClass = oldStore, oldClass })
	agent.NixStorePresent = func() bool { return store }
	nameFileClass = func(f string) string {
		switch {
		case strings.HasPrefix(f, "/home/"):
			return record.ExecClassYours
		case strings.HasPrefix(f, "/run/"), strings.HasPrefix(f, "/usr/"):
			return record.ExecClassSystem
		}
		return record.ExecClassOther
	}
	nameFilesStandIn(t)
}

// nameTableOf is a table whose PATH is path and whose bare exec.allow names are found at the files given.
func nameTableOf(path string, files ...string) *agent.RuleTable {
	rt := &agent.RuleTable{PATH: path}
	for _, f := range files {
		rt.Exec = append(rt.Exec, agent.ExecRule{Raw: filepath.Base(f), Path: f, ByName: true, Source: agent.ExecSourceAllow})
	}
	return rt
}

// TestNameNoticeSaysANameNowChosenByTheDevShellWhenTheLastRunBoundNoneThere: the last run bound no name in a store folder (so
// it has an empty exec_bound), found git in the system's folders, and this run finds git in a store folder: the block says
// the dev shell chose it. Today's start returns before it compares anything when the last run's exec_bound is empty.
func TestNameNoticeSaysANameNowChosenByTheDevShellWhenTheLastRunBoundNoneThere(t *testing.T) {
	nameWhere(t, true)
	cwd := t.TempDir()
	root := nameLastRun(t, cwd, nil, []record.ExecElsewhere{{Name: "git", Class: record.ExecClassSystem}})
	rt := nameTableOf("/nix/store/gggggggg-git-2.50/bin:/run/current-system/sw/bin", nameStoreGit)
	text := nameNotice(context.Background(), ledger.NewRunRepository(root), rt, nameContract, cwd, "tego run")
	for _, want := range []string{"since the last run of a.yaml in this folder (r-00000000-0000000000001-aaaaaa,",
		"  git: now chosen by your dev shell: " + nameStoreGit + " (now a shell script); the last run here found it in the system's folders",
		"No run's record names a write to the files it is built from since then.", "It does not see a file that changed inside your own folders"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	// The control: the last run found git in the store too, or this run finds it where the last one did.
	same := nameLastRun(t, cwd, []record.ExecBound{{Name: "git", File: nameStoreGit}}, nil)
	if got := nameNotice(context.Background(), ledger.NewRunRepository(same), rt, nameContract, cwd, "tego run"); got != "" {
		t.Errorf("git in the store both times: %s", got)
	}
	rtSys := nameTableOf("/run/current-system/sw/bin", nameSysGit)
	if got := nameNotice(context.Background(), ledger.NewRunRepository(root), rtSys, nameContract, cwd, "tego run"); got != "" {
		t.Errorf("git in the system's folders both times: %s", got)
	}
	// A name the last run did not list at all was not in its contract: nothing is said about it.
	other := nameLastRun(t, cwd, nil, []record.ExecElsewhere{{Name: "ls", Class: record.ExecClassSystem}})
	if got := nameNotice(context.Background(), ledger.NewRunRepository(other), rt, nameContract, cwd, "tego run"); got != "" {
		t.Errorf("a name the last run did not have: %s", got)
	}
}

// TestNameNoticeSaysANameNowInYourFolderWhenThisRunBindsNoneInAStoreFolder: the last run's jq was the dev shell's, this run
// binds no name in a store folder and finds jq in a folder of the person's own: the block says so. It calls nameNotice, so it
// holds the comparison of a name found in a folder of the person's own, not the start's gate that skips the ledger when this
// run binds none in a store folder (TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout holds that).
func TestNameNoticeSaysANameNowInYourFolderWhenThisRunBindsNoneInAStoreFolder(t *testing.T) {
	nameWhere(t, true)
	cwd := t.TempDir()
	root := nameLastRun(t, cwd, []record.ExecBound{{Name: "jq", File: nameOldJq}}, nil)
	rt := nameTableOf("/home/u/.nix-profile/bin:/run/current-system/sw/bin", "/home/u/.nix-profile/bin/jq")
	text := nameNotice(context.Background(), ledger.NewRunRepository(root), rt, nameContract, cwd, "tego run")
	want := "  jq: now found at /home/u/.nix-profile/bin/jq, in your own folders, which an install of yours or your shell can fill; the last run here found it in your dev shell's folders"
	if !strings.Contains(text, want) || strings.Contains(text, "Your dev shell chose them") {
		t.Errorf("missing %q, or the block says a dev shell chose it:\n%s", want, text)
	}
	// A name found in a system folder now is not a name the person's folders took.
	rtSys := nameTableOf("/run/current-system/sw/bin", "/run/current-system/sw/bin/jq")
	if got := nameNotice(context.Background(), ledger.NewRunRepository(root), rtSys, nameContract, cwd, "tego run"); got != "" {
		t.Errorf("a name that moved to the system's folders: %s", got)
	}
}

// TestNameNoticeSaysASystemNameNowInYourFolder: the last run found git in the system's folders and no store folder was
// involved in either run; this run finds it in the person's own folder, which is where a profile install lands first on a NixOS
// login PATH. Silence when git is in a folder of the person's own both times (a file that changed there is not compared).
func TestNameNoticeSaysASystemNameNowInYourFolder(t *testing.T) {
	nameWhere(t, true)
	cwd := t.TempDir()
	root := nameLastRun(t, cwd, nil, []record.ExecElsewhere{{Name: "git", Class: record.ExecClassSystem}})
	rt := nameTableOf("/home/u/.nix-profile/bin:/run/current-system/sw/bin", nameYourGit)
	text := nameNotice(context.Background(), ledger.NewRunRepository(root), rt, nameContract, cwd, "tego run")
	want := "  git: now found at " + nameYourGit + ", in your own folders, which an install of yours or your shell can fill; the last run here found it in the system's folders"
	if !strings.Contains(text, want) || !strings.Contains(text, "Your own folders hold what you or your shell installed there.") {
		t.Errorf("missing %q:\n%s", want, text)
	}
	yours := nameLastRun(t, cwd, nil, []record.ExecElsewhere{{Name: "git", Class: record.ExecClassYours}})
	if got := nameNotice(context.Background(), ledger.NewRunRepository(yours), rt, nameContract, cwd, "tego run"); got != "" {
		t.Errorf("a name in your own folders both times: %s", got)
	}
}

// TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout: on a machine with a /nix/store a run with bare names
// reads the ledger even when none of them is in a store folder (the last run may have found one there), prints the block
// before the agent starts, and prints nothing when nothing moved; with no store, no contract file or no bare name it asks
// for no ledger at all.
func TestWriteNameNoticeReadsTheLedgerOnAMachineWithAStoreAndNeverWithout(t *testing.T) {
	cwd := t.TempDir()
	root := nameLastRun(t, cwd, []record.ExecBound{{Name: "git", File: nameStoreGit}}, nil)
	asked := 0
	old := ledgerRootOf
	t.Cleanup(func() { ledgerRootOf = old })
	ledgerRootOf = func(*config.Machine) (string, error) { asked++; return root, nil }
	t.Chdir(cwd)
	src := &record.ContractSource{Path: nameContract}
	run := func() string {
		var out bytes.Buffer
		return func() string {
			writeNameNotice(context.Background(), &out, "tego run", nil, nameTableOf("/home/u/.nix-profile/bin", nameYourGit), src)
			return out.String()
		}()
	}
	nameWhere(t, false)
	if got := run(); asked != 0 || got != "" {
		t.Fatalf("no store on the machine: asked %d times, printed %q", asked, got)
	}
	nameWhere(t, true)
	var out bytes.Buffer
	writeNameNotice(context.Background(), &out, "tego run", nil, &agent.RuleTable{PATH: "/home/u/bin"}, src)
	writeNameNotice(context.Background(), &out, "tego run", nil, nameTableOf("/home/u/.nix-profile/bin", nameYourGit), nil)
	if asked != 0 || out.Len() != 0 {
		t.Fatalf("no bare name, or no contract file: asked %d times, printed %q", asked, out.String())
	}
	if got := run(); asked != 1 || !strings.Contains(got, "git: now found at "+nameYourGit+", in your own folders") {
		t.Fatalf("a store machine: asked %d times, printed %q", asked, got)
	}
	if lines := strings.Split(strings.TrimSuffix(run(), "\n"), "\n"); len(lines) != 4 || !strings.HasPrefix(lines[1], "  git: now found at ") {
		t.Fatalf("the block is not four lines: %q", lines)
	}
}
