// SPDX-License-Identifier: AGPL-3.0-only

package devnames

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// nopAnchor keeps these tests out of the host-wide chain.log.
type nopAnchor struct{}

func (nopAnchor) Append(string, string) error       { return nil }
func (nopAnchor) Head(string) (string, bool, error) { return "", false, nil }

const (
	contract = "/home/u/agents/a.yaml"
	project  = "/home/u/proj"
	oldJq    = "/nix/store/aaaaaaaa-jq-1.8.2-bin/bin/jq"
	newJq    = "/nix/store/bbbbbbbb-jq/bin/jq"
)

// runID is the id of the n-th run: ids sort by their middle part.
func runID(n int) string { return fmt.Sprintf("r-00000000-%013d-aaaaaa", n) }

type fakeRun struct {
	n        int
	contract string
	cwd      string
	bound    []record.ExecBound
	// elsewhere is the run_start.exec_bound_elsewhere the run writes.
	elsewhere []record.ExecElsewhere
	minor     int
	events    []record.FSPayload // allowed fs lines
	verdict   record.Verdict
}

// writeRuns writes runs through the real Writer into a repository.
func writeRuns(t *testing.T, runs ...fakeRun) Repository {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	return writeRunsIn(t, root, runs...)
}

// writeRunsIn is writeRuns into the ledger root root.
func writeRunsIn(t *testing.T, root string, runs ...fakeRun) ledger.RunRepository {
	t.Helper()
	for _, r := range runs {
		id := runID(r.n)
		w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"}, ledger.WithAnchor(nopAnchor{}))
		if err != nil {
			t.Fatal(err)
		}
		minor := r.minor
		if minor == 0 {
			minor = record.Minor
		}
		start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"bash"}, RecordMinor: minor, Cwd: r.cwd,
			ContractSource: &record.ContractSource{Path: r.contract}, ExecBound: r.bound, ExecBoundElsewhere: r.elsewhere}
		if err := w.WriteRunStart(start); err != nil {
			t.Fatal(err)
		}
		verdict := r.verdict
		if verdict == "" {
			verdict = record.VerdictAllow
		}
		for i, p := range r.events {
			e := &record.Event{Kind: record.KindFS, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: uint64(2 + i), Rule: "fs.write[proj]",
				Verdict: verdict, Authority: record.AuthorityRule, Attr: record.Unattributed()}
			if err := e.SetPayload(p); err != nil {
				t.Fatal(err)
			}
			if err := w.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
			t.Fatal(err)
		}
	}
	return ledger.NewRunRepository(root)
}

func jqBound(file string) []record.ExecBound { return []record.ExecBound{{Name: "jq", File: file}} }

func TestFindPreviousIsTheNewestRunOfThisContractInThisFolder(t *testing.T) {
	repo := writeRuns(t,
		fakeRun{n: 1, contract: contract, cwd: project, bound: jqBound("/nix/store/00000000-jq/bin/jq")},
		fakeRun{n: 2, contract: contract, cwd: project, bound: jqBound(oldJq)},
		fakeRun{n: 3, contract: "/home/u/agents/other.yaml", cwd: project, bound: jqBound(newJq)},
		fakeRun{n: 4, contract: contract, cwd: "/home/u/elsewhere", bound: jqBound(newJq)},
	)
	got, err := FindPrevious(context.Background(), repo, contract, project)
	if err != nil || got == nil || got.RunID != runID(2) || len(got.Bound) != 1 || got.Bound[0].File != oldJq {
		t.Fatalf("FindPrevious = %+v, %v; want run 2 with %s", got, err, oldJq)
	}
	if got, _ := FindPrevious(context.Background(), repo, "/home/u/agents/never.yaml", project); got != nil {
		t.Errorf("a contract never run here has a previous run: %+v", got)
	}
}

func TestFindPreviousReadsARunWrittenBeforeTheRecordHeldTheFiles(t *testing.T) {
	repo := writeRuns(t, fakeRun{n: 1, contract: contract, cwd: project, minor: record.MinorAttemptMarks})
	got, err := FindPrevious(context.Background(), repo, contract, project)
	if err != nil || got == nil || got.RunID != runID(1) || len(got.Bound) != 0 {
		t.Fatalf("a record of 42: %+v, %v", got, err)
	}
}

func TestCompare(t *testing.T) {
	old := []record.ExecBound{{Name: "git", File: "/nix/store/aaaaaaaa-git/bin/git"}, {Name: "jq", File: oldJq}, {Name: "node", File: "/nix/store/aaaaaaaa-node/bin/node"}, {Name: "sed", File: "/nix/store/aaaaaaaa-sed/bin/sed"}}
	now := []agent.BoundName{
		{Name: "git", File: "/nix/store/aaaaaaaa-git/bin/git"}, // same file
		{Name: "jq", File: newJq},                              // another file
		{Name: "node", File: "/nix/store/cccccccc-node/bin/node"},
		{Name: "new", File: "/nix/store/dddddddd-new/bin/new"}, // not in the last run
	} // sed is no longer found in a store folder
	exists := func(f string) bool { return f != "/nix/store/aaaaaaaa-node/bin/node" }
	got := Compare(old, now, exists, func(string) string { return "a shell script" })
	if len(got) != 2 || got[0].Name != "jq" || got[0].Old != oldJq || got[0].New != newJq || got[0].OldGone || got[0].NewKind != "a shell script" ||
		got[1].Name != "node" || !got[1].OldGone {
		t.Fatalf("Compare = %+v", got)
	}
	if got := Compare(nil, now, exists, Kind); got != nil {
		t.Errorf("a last run with no names: %+v", got)
	}
}

func TestKind(t *testing.T) {
	for head, want := range map[string]string{
		"\x7fELF\x02\x01":                         "a compiled program",
		"#!/nix/store/x-bash-5.3/bin/bash\necho":  "a shell script",
		"#! /usr/bin/env sh\n":                    "a shell script",
		"#!/nix/store/x-python3/bin/python3 -u\n": "a script run by python3",
		"plain text":                              "a file that is neither a program nor a script",
	} {
		if got := kindOf([]byte(head)); got != want {
			t.Errorf("%q: %q, want %q", head, got, want)
		}
	}
	store := t.TempDir()
	f := filepath.Join(store, "jq")
	if err := os.WriteFile(f, []byte("#!/bin/sh\necho stand-in\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := kindUnder(store, f); got != "a shell script" {
		t.Errorf("Kind of a file in the store = %q", got)
	}
	if got := Kind(f); got != unreadable {
		t.Errorf("Kind of a file outside /nix/store = %q", got)
	}
	if !Exists(f) || Exists(f+".gone") {
		t.Error("Exists")
	}
}

func TestWritersNameTheRunThatWroteAShellFileSinceThePreviousRun(t *testing.T) {
	open := func(p string) record.FSPayload {
		return record.FSPayload{Op: record.FSOpen, Path: p, Flags: 0o1 | 0o1000}
	}
	repo := writeRuns(t,
		fakeRun{n: 1, contract: contract, cwd: project, events: []record.FSPayload{open(project + "/flake.nix")}}, // before the previous run
		fakeRun{n: 2, contract: contract, cwd: project, events: []record.FSPayload{open(project + "/main.go"), {Op: record.FSOpen, Path: project + "/flake.lock"}}},
		fakeRun{n: 3, contract: "/home/u/agents/other.yaml", cwd: "/home/u/proj/sub", events: []record.FSPayload{open(project + "/flake.lock"), open(project + "/.envrc"),
			open("/home/u/other/flake.nix"), {Op: record.FSRename, Path: "/tmp/x", Path2: project + "/shell.nix"}}},
		fakeRun{n: 4, contract: contract, cwd: project, verdict: record.VerdictRefused, events: []record.FSPayload{open(project + "/flake.nix")}},
		fakeRun{n: 5, contract: contract, cwd: project, events: []record.FSPayload{{Op: record.FSOpen, Path: project + "/flake.nix", Errno: 13, Flags: 1}}},
	)
	got, cut := Writers(context.Background(), repo, runID(2), project)
	if cut || len(got) != 1 || got[0].RunID != runID(3) || strings.Join(got[0].Files, " ") != ".envrc flake.lock shell.nix" {
		t.Fatalf("Writers = %+v (cut %v): want run 3 with .envrc flake.lock shell.nix only", got, cut)
	}
	// From run 1 on, run 1's own write of flake.nix counts too, oldest first.
	got, _ = Writers(context.Background(), repo, runID(1), project)
	if len(got) != 2 || got[0].RunID != runID(1) || got[1].RunID != runID(3) {
		t.Fatalf("Writers from run 1 = %+v", got)
	}
}

func TestWritersReadOnlyTheNewestRuns(t *testing.T) {
	var runs []fakeRun
	for n := 1; n <= MaxWriterRuns+2; n++ {
		runs = append(runs, fakeRun{n: n, contract: contract, cwd: project})
	}
	runs[0].events = []record.FSPayload{{Op: record.FSOpen, Path: project + "/flake.nix", Flags: 1}}
	got, cut := Writers(context.Background(), writeRuns(t, runs...), runID(1), project)
	if !cut || len(got) != 0 {
		t.Fatalf("Writers = %+v, cut %v: the oldest run is past the bound and is not read", got, cut)
	}
}

func TestNoticeWords(t *testing.T) {
	prev := Previous{RunID: runID(2), Start: time.Date(2026, 12, 16, 10, 2, 0, 0, time.UTC)}
	n := Notice{Contract: contract, Previous: prev, Changes: []Change{{Name: "jq", Old: oldJq, New: newJq, NewKind: "a shell script"}},
		Writers: []Writer{{RunID: runID(3), Files: []string{"flake.nix"}}}}
	text := n.Text("tego run")
	for _, want := range []string{"tego run: warning: since the last run of a.yaml in this folder (" + runID(2) + ", 2026-12-16 10:02 UTC), these names lead to other programs than they did then:",
		"  jq: " + oldJq + " -> " + newJq + " (now a shell script)",
		"Your dev shell chose them. The files it is built from were written since then by run " + runID(3) + " (flake.nix).",
		"Tego compares where each name was found with the last run of this contract in this folder, not with any state you checked or chose, and takes that run's start line as it stands in your ledger folder, which it does not verify. When it cannot read that ledger within a few seconds, or the last run lies past the newest 400 runs, it says nothing, and that silence does not mean nothing changed. It does not see a file that changed inside your own folders, a change made before the last run, names past 64 in a run, or variables that tell programs where to load code from, and it speaks only after your shell has already run the project's code as you. The run starts."} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q in:\n%s", want, text)
		}
	}
	n.Writers = nil
	if !strings.Contains(n.Text("tego run"), "No run's record names a write to the files it is built from since then.") {
		t.Errorf("no writer:\n%s", n.Text("tego run"))
	}
	n.WritersCut = true
	if got := n.Text("tego run"); !strings.Contains(got, fmt.Sprintf("None of the newest %d runs' records since then names a write", MaxWriterRuns)) || strings.Contains(got, "No run's record") {
		t.Errorf("a search that read only the newest runs says so:\n%s", got)
	}
	n.Changes = []Change{{Name: "jq", Old: oldJq, New: newJq, OldGone: true, NewKind: "a compiled program"}}
	got := n.Text("tego run")
	if !strings.Contains(got, "the files these names led to then are gone:") ||
		!strings.Contains(got, "jq: the last run's file ("+oldJq+") is no longer in the store; Tego cannot say whether jq changed") {
		t.Errorf("a file that is gone:\n%s", got)
	}
	if (Notice{Contract: contract, Previous: prev}).Text("tego run") != "" {
		t.Error("a notice with no change says something")
	}
	for _, text := range []string{n.Text("x"), text} {
		for _, bad := range []string{"approved", "accepted", "protected", "pinned", "detected", "unchanged", "same"} {
			if strings.Contains(strings.ToLower(text), bad) {
				t.Errorf("the words say %q:\n%s", bad, text)
			}
		}
	}
}

func TestNoticeListsUpToTheBoundAndCountsTheRest(t *testing.T) {
	var cs []Change
	for i := 0; i < MaxNamesShown+5; i++ {
		cs = append(cs, Change{Name: fmt.Sprintf("n%02d", i), Old: "/nix/store/a/bin/x", New: "/nix/store/b/bin/x", NewKind: "a compiled program"})
	}
	text := Notice{Contract: contract, Previous: Previous{RunID: runID(1)}, Changes: cs}.Text("tego run")
	if got := strings.Count(text, " -> "); got != MaxNamesShown {
		t.Errorf("%d names listed, want %d:\n%s", got, MaxNamesShown, text)
	}
	if !strings.Contains(text, "and 5 more names;") || strings.Contains(text, "n08") {
		t.Errorf("the rest is one line:\n%s", text)
	}
}

// TestKindReadsOnlyARegularFileUnderTheStore: a store folder's entry may be a link to anywhere, and the start reads it as the
// launcher. A link that leaves the store, a FIFO and a link to one are answered at once as a file Tego could not read, and the
// file a link leaves the store for is never read; a link inside the store is followed.
func TestKindReadsOnlyARegularFileUnderTheStore(t *testing.T) {
	base := t.TempDir()
	store, outside := filepath.Join(base, "store"), filepath.Join(base, "yours")
	for _, d := range []string{filepath.Join(store, "x-jq", "bin"), filepath.Join(store, "y-real"), outside} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, name); err != nil {
			t.Fatal(err)
		}
	}
	fifo := func(p string) {
		t.Helper()
		if err := unix.Mkfifo(p, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(store, "y-real", "jq"), "\x7fELF\x02\x01")
	write(filepath.Join(outside, "jq"), "\x7fELF\x02\x01")
	link(filepath.Join(store, "y-real", "jq"), filepath.Join(store, "x-jq", "bin", "inside"))
	link(filepath.Join(outside, "jq"), filepath.Join(store, "x-jq", "bin", "leaves"))
	fifo(filepath.Join(outside, "pipe"))
	link(filepath.Join(outside, "pipe"), filepath.Join(store, "x-jq", "bin", "leaves-to-pipe"))
	fifo(filepath.Join(store, "x-jq", "bin", "pipe"))
	for name, want := range map[string]string{
		"inside":         "a compiled program",
		"leaves":         unreadable,
		"leaves-to-pipe": unreadable,
		"pipe":           unreadable,
		"missing":        unreadable,
	} {
		file := filepath.Join(store, "x-jq", "bin", name)
		got := make(chan string, 1)
		go func() { got <- kindUnder(store, file) }()
		if g := testutil.Await(t, got, name+": Kind returns (an open of a FIFO blocks)"); g != want {
			t.Errorf("%s: %q, want %q", name, g, want)
		}
	}
}
