// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func elsewhere(pairs ...string) []record.ExecElsewhere {
	var out []record.ExecElsewhere
	for i := 0; i < len(pairs); i += 2 {
		out = append(out, record.ExecElsewhere{Name: pairs[i], Class: pairs[i+1]})
	}
	return out
}

func TestFindPreviousReadsWhereTheLastRunFoundTheOtherNames(t *testing.T) {
	repo := writeRuns(t, fakeRun{n: 1, contract: contract, cwd: project, bound: jqBound(oldJq), elsewhere: elsewhere("git", record.ExecClassSystem)})
	got, err := FindPrevious(context.Background(), repo, contract, project)
	if err != nil || got == nil || len(got.Elsewhere) != 1 || got.Elsewhere[0].Name != "git" || got.Elsewhere[0].Class != record.ExecClassSystem {
		t.Fatalf("FindPrevious = %+v, %v", got, err)
	}
}

// TestCompareWhere: the two moves Compare cannot see. A name the last run found outside the dev shell's folders that a store
// folder now supplies, and a name now found in a folder of the person's own that was found in a dev shell's folder or in a place
// that was not the person's; nothing for a name in neither list, for a name found in the person's folders both times, for a
// name that moved into a system folder, or for a run that did not write the member.
func TestCompareWhere(t *testing.T) {
	store := []agent.BoundName{{Name: "git", File: "/nix/store/gggggggg-git/bin/git"}, {Name: "rg", File: "/nix/store/rrrrrrrr-rg/bin/rg"}, {Name: "new", File: "/nix/store/nnnnnnnn-new/bin/new"}}
	now := []agent.ClassedName{
		{Name: "python3", File: "/home/u/.nix-profile/bin/python3", Class: record.ExecClassYours},
		{Name: "node", File: "/home/u/.nix-profile/bin/node", Class: record.ExecClassYours},
		{Name: "curl", File: "/home/u/bin/curl", Class: record.ExecClassYours},
		{Name: "sed", File: "/home/u/bin/sed", Class: record.ExecClassYours},
		{Name: "make", File: "/home/u/bin/make", Class: record.ExecClassYours},
		{Name: "ls", File: "/run/current-system/sw/bin/ls", Class: record.ExecClassSystem},
		{Name: "awk", File: "/run/current-system/sw/bin/awk", Class: record.ExecClassSystem},
	}
	prev := Previous{
		Bound: []record.ExecBound{{Name: "python3", File: "/nix/store/pppppppp-python3/bin/python3"}, {Name: "ls", File: "/nix/store/llllllll-ls/bin/ls"}},
		Elsewhere: elsewhere("git", record.ExecClassSystem, "node", record.ExecClassSystem, "curl", record.ExecClassOther, "sed", record.ExecClassYours,
			"awk", record.ExecClassYours),
	}
	got := CompareWhere(prev, store, now, func(string) string { return "a compiled program" })
	var lines []string
	for _, c := range got {
		lines = append(lines, c.Name+" "+map[ChangeKind]string{ChangeChosen: "chosen", ChangeInYourFolder: "yours"}[c.Kind]+" from "+c.Was)
	}
	want := "curl yours from other|git chosen from system|node yours from system|python3 yours from store"
	if strings.Join(lines, "|") != want {
		t.Fatalf("CompareWhere:\n got %q\nwant %q", strings.Join(lines, "|"), want)
	}
	if got[1].New != "/nix/store/gggggggg-git/bin/git" || got[1].NewKind != "a compiled program" || got[2].New != "/home/u/.nix-profile/bin/node" || got[2].NewKind != "" {
		t.Errorf("the files: %+v", got)
	}
	// A last run of a build that wrote no such member says nothing about where its other names were found.
	if got := CompareWhere(Previous{Bound: prev.Bound}, store, now, func(string) string { return "" }); len(got) != 1 || got[0].Name != "python3" {
		t.Errorf("a last run with no member: %+v", got)
	}
	// Changes puts Compare's and CompareWhere's lines in one name order.
	all := Changes(Previous{Bound: []record.ExecBound{{Name: "rg", File: "/nix/store/old-rg/bin/rg"}}, Elsewhere: elsewhere("git", record.ExecClassSystem)}, store, nil,
		func(string) bool { return true }, func(string) string { return "a compiled program" })
	if len(all) != 2 || all[0].Name != "git" || all[0].Kind != ChangeChosen || all[1].Name != "rg" || all[1].Kind != ChangeMoved {
		t.Errorf("Changes = %+v", all)
	}
}

func TestNoticeWordsForTheNewKinds(t *testing.T) {
	prev := Previous{RunID: runID(2), Start: time.Date(2026, 12, 16, 10, 2, 0, 0, time.UTC)}
	n := Notice{Contract: contract, Previous: prev, Changes: []Change{
		{Kind: ChangeChosen, Name: "git", New: "/nix/store/gggggggg-git/bin/git", NewKind: "a compiled program", Was: record.ExecClassSystem},
		{Kind: ChangeInYourFolder, Name: "python3", New: "/home/u/.nix-profile/bin/python3", Was: wasStore},
		{Kind: ChangeInYourFolder, Name: "tar", New: "/home/u/bin/tar", Was: record.ExecClassSystem},
		{Kind: ChangeChosen, Name: "zz", New: "/nix/store/zzzzzzzz-zz/bin/zz", NewKind: "a shell script", Was: record.ExecClassOther},
	}, Writers: []Writer{{RunID: runID(3), Files: []string{"flake.nix"}}}}
	text := n.Text("tego run")
	for _, want := range []string{
		"tego run: warning: since the last run of a.yaml in this folder (" + runID(2) + ", 2026-12-16 10:02 UTC), these names lead to other programs than they did then:",
		"  git: now chosen by your dev shell: /nix/store/gggggggg-git/bin/git (now a compiled program); the last run here found it in the system's folders",
		"  python3: now found at /home/u/.nix-profile/bin/python3, in your own folders, which an install of yours or your shell can fill; the last run here found it in your dev shell's folders",
		"  tar: now found at /home/u/bin/tar, in your own folders, which an install of yours or your shell can fill; the last run here found it in the system's folders",
		"  zz: now chosen by your dev shell: /nix/store/zzzzzzzz-zz/bin/zz (now a shell script); the last run here found it somewhere else",
		"Your dev shell chose them. The files it is built from were written since then by run " + runID(3) + " (flake.nix).",
		"It does not see a file that changed inside your own folders, a change made before the last run, names past 64 in a run, or variables that tell programs where to load code from",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	// Names that only moved into the person's own folders were chosen by no dev shell: the block does not say it did.
	n.Changes = n.Changes[1:3]
	only := n.Text("tego run")
	if strings.Contains(only, "Your dev shell chose them") || !strings.Contains(only, "Your own folders hold what you or your shell installed there. The files your dev shell is built from were written since then by run") {
		t.Errorf("only moves into your folders:\n%s", only)
	}
	for _, text := range []string{text, only} {
		for _, bad := range []string{"approved", "accepted", "protected", "pinned", "detected", "unchanged", "same", "sandbox", "safe"} {
			if strings.Contains(strings.ToLower(text), bad) {
				t.Errorf("the words say %q:\n%s", bad, text)
			}
		}
	}
}

// countingRepo counts the runs a search reads: each Open, and each run List reads the first line of to name its agent.
type countingRepo struct {
	ledger.RunRepository
	reads int
}

func (c *countingRepo) List(ctx context.Context) ([]record.RunRef, error) {
	refs, err := c.RunRepository.List(ctx)
	c.reads += len(refs)
	return refs, err
}

func (c *countingRepo) Open(ctx context.Context, id string) (*ledger.Reader, error) {
	c.reads++
	return c.RunRepository.Open(ctx, id)
}

// TestFindPreviousReadsOnlyTheNewestRunsOfALargeLedger: in a ledger root with thousands of run folders the search names the runs
// from the folder names and opens at most the newest MaxRunsScanned, so a long ledger does not use up the start's time budget; a
// last run past them is not found (the block says it then says nothing).
func TestFindPreviousReadsOnlyTheNewestRunsOfALargeLedger(t *testing.T) {
	const folders = 2500
	root := filepath.Join(t.TempDir(), "runs")
	for n := 100; n < 100+folders; n++ {
		if err := os.MkdirAll(filepath.Join(root, runID(n)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	repo := &countingRepo{RunRepository: writeRunsIn(t, root,
		fakeRun{n: 1, contract: contract, cwd: project, bound: jqBound(oldJq)},
		fakeRun{n: 100 + folders, contract: "/home/u/agents/other.yaml", cwd: project})}
	if got, err := FindPrevious(context.Background(), repo, contract, project); err != nil || got != nil {
		t.Fatalf("a last run past the newest %d: %+v, %v", MaxRunsScanned, got, err)
	}
	if repo.reads > MaxRunsScanned {
		t.Errorf("%d runs read in a ledger of %d, at most %d", repo.reads, folders+2, MaxRunsScanned)
	}
	// A matching run among the newest is found, and the search stops at it.
	repo = &countingRepo{RunRepository: writeRunsIn(t, root, fakeRun{n: 100 + folders + 1, contract: contract, cwd: project, bound: jqBound(newJq)})}
	got, err := FindPrevious(context.Background(), repo, contract, project)
	if err != nil || got == nil || got.RunID != runID(100+folders+1) || repo.reads > 2 {
		t.Fatalf("the newest run: %+v, %v, %d read", got, err, repo.reads)
	}
}
