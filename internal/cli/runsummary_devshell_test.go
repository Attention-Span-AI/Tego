// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/devnames"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestClosingLinesNameTheShellFilesTheRunChanged: a run whose receipt lists a change to a file a Nix dev shell is made from says
// so in its closing lines, in the folder that holds it (two folders, two lines: a file above the working folder is a change
// "in" its own folder), with what to read and that it cannot undo the entry into the shell, as "changed" (a removal and a
// rename are changes), and the full summary and the footer both carry it.
func TestClosingLinesNameTheShellFilesTheRunChanged(t *testing.T) {
	rc := &receipt.Receipt{Cwd: "/home/u/proj"}
	rc.Files = receiptspec.Files{Recorded: true, Written: []string{"/home/u/proj/flake.nix", "/home/u/proj/main.go"}, Deleted: []string{"/home/u/flake.lock"}}
	s := &endSummary{run: "r-1", rc: rc, chain: "chain verified", mayWrite: devnames.MayWriteYes}
	got := s.disclosures()
	for _, want := range []string{
		"  dev shell: this run changed flake.lock in /home/u. Your next `nix develop` or `nix-shell` there runs what they say, as you and outside Tego, and chooses which programs the next run's names lead to. Read them first: `git -C /home/u diff HEAD -- flake.lock` shows what is not committed, `git -C /home/u log -p -- flake.lock` a commit this run made.\n",
		"  dev shell: this run changed flake.nix in /home/u/proj. ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "wrote flake") || strings.Contains(got, "cannot say") {
		t.Errorf("the lines say wrote, or cannot say, for a record that answers:\n%s", got)
	}
	if !strings.Contains(s.text(), "dev shell: this run changed flake.nix") {
		t.Errorf("the closing summary lacks the line:\n%s", s.text())
	}
	// Nothing for a run whose record answers and changed none.
	rc.Files = receiptspec.Files{Recorded: true, Written: []string{"/home/u/proj/main.go"}}
	if got := s.disclosures(); strings.Contains(got, "dev shell") {
		t.Errorf("a run that changed no such file:\n%s", got)
	}
}

// TestClosingLinesSayTheyCannotSayWhenTheRecordIsOffOrCut: a run whose contract could write a dev shell's files and whose record
// cannot say what it changed (record off, allowed writes not recorded, a cut list, no summary) says so and that the person
// should read them; a contract that could not write them says nothing, and the words never say "nothing changed".
func TestClosingLinesSayTheyCannotSayWhenTheRecordIsOffOrCut(t *testing.T) {
	const sure = "cannot say whether this run changed them"
	off := &endSummary{run: "r-1", rc: &receipt.Receipt{Cwd: "/p"}, recordOff: true, mayWrite: devnames.MayWriteYes}
	if got := off.disclosures(); !strings.Contains(got, "  dev shell: this run could write the files your dev shell is made from, and its record "+sure+" (the run's record was off). Read them before you enter the shell again.\n") {
		t.Errorf("record off:\n%s", got)
	}
	unrecorded := &endSummary{run: "r-1", rc: &receipt.Receipt{Cwd: "/p"}, mayWrite: devnames.MayWriteYes}
	unrecorded.rc.Files = receiptspec.Files{Recorded: false, Note: "not recorded: tier landlock records refused writes only"}
	if got := unrecorded.disclosures(); !strings.Contains(got, sure) {
		t.Errorf("allowed writes not recorded:\n%s", got)
	}
	cut := &endSummary{run: "r-1", rc: &receipt.Receipt{Cwd: "/p"}, mayWrite: devnames.MayWriteYes}
	cut.rc.Files = receiptspec.Files{Recorded: true, Truncated: true, Written: []string{"/p/a.txt"}}
	if got := cut.disclosures(); !strings.Contains(got, sure) || !strings.Contains(got, "stops at 1000 paths") {
		t.Errorf("a cut list:\n%s", got)
	}
	none := &endSummary{run: "r-1", err: os.ErrDeadlineExceeded, chain: "chain not checked", mayWrite: devnames.MayWriteYes}
	if got := none.text(); !strings.Contains(got, "  dev shell: this run could write the files your dev shell is made from, and its record "+sure+" (its summary could not be built).") {
		t.Errorf("no summary:\n%s", got)
	}
	// A contract that could not write them, or a summary built for another command whose cwd holds none: nothing.
	for name, s := range map[string]*endSummary{
		"a contract that cannot write them":                {run: "r-1", rc: off.rc, recordOff: true, mayWrite: devnames.MayWriteNo},
		"no shell file in the folder":                      {run: "r-1", rc: &receipt.Receipt{Cwd: "/nonexistent-folder-for-names2"}, recordOff: true},
		"no summary and a contract that cannot write them": {run: "r-1", err: os.ErrDeadlineExceeded, mayWrite: devnames.MayWriteNo},
	} {
		if got := s.text(); strings.Contains(got, "dev shell") {
			t.Errorf("%s:\n%s", name, got)
		}
	}
}

// TestClosingLinesReadTheRealReceiptOfARunThatChangedAShellFile: through the real writer and the real receipt builder, a run that
// created flake.lock and renamed a temporary file over flake.nix is told in the closing lines, with the folder as the run
// recorded it and no home-folder abbreviation.
func TestClosingLinesReadTheRealReceiptOfARunThatChangedAShellFile(t *testing.T) {
	cwd := t.TempDir()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	id := "r-00000000-0000000000001-aaaaaa"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"}, ledger.WithAnchor(nameNopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"bash"}, RecordMinor: record.Minor, Cwd: cwd}); err != nil {
		t.Fatal(err)
	}
	fs := func(mono uint64, p record.FSPayload) {
		e := &record.Event{Kind: record.KindFS, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: mono, Rule: "fs.write[proj]",
			Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
		if err := e.SetPayload(p); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	fs(2, record.FSPayload{Op: record.FSOpen, Path: cwd + "/flake.lock", Flags: 0o101, Created: true})
	fs(3, record.FSPayload{Op: record.FSRename, Path: cwd + "/.flake.nix.tmp", Path2: cwd + "/flake.nix"})
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	r, err := ledger.OpenReader(filepath.Join(root, id))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	rc, err := receipt.Compute(context.Background(), r, receipt.Options{Home: filepath.Dir(cwd)})
	if err != nil {
		t.Fatal(err)
	}
	got := (&endSummary{run: id, rc: rc, mayWrite: devnames.MayWriteYes}).disclosures()
	if want := "  dev shell: this run changed flake.lock, flake.nix in " + cwd + ". "; !strings.Contains(got, want) {
		t.Errorf("missing %q in:\n%s", want, got)
	}
}

// TestClosingLinesSayTheyCannotSayWhenTheRecordLostEvents: a run whose record lost some events (a record gap of missed actions)
// and shows no change to a shell file the contract could write says it cannot say, never nothing; with a change listed it
// says the change and that there may be more; a tier's declared blind spot is not a loss.
func TestClosingLinesSayTheyCannotSayWhenTheRecordLostEvents(t *testing.T) {
	const sure = "  dev shell: this run could write the files your dev shell is made from, and its record cannot say whether this run changed them (its record lost, or may have lost, some events). Read them before you enter the shell again.\n"
	rc := &receipt.Receipt{Cwd: "/p"}
	rc.Files = receiptspec.Files{Recorded: true, Written: []string{"/p/main.go"}}
	rc.Coverage.Gaps = []receiptspec.CoverageGap{{Field: "record", Code: receiptspec.CodeMissedActions, Why: "tego missed some actions"}}
	s := &endSummary{run: "r-1", rc: rc, mayWrite: devnames.MayWriteYes}
	if got := s.disclosures(); !strings.Contains(got, sure) {
		t.Errorf("a lost window and no change listed:\n%s", got)
	}
	rc.Files.Written = []string{"/p/flake.nix"}
	got := s.disclosures()
	if !strings.Contains(got, "  dev shell: this run changed flake.nix in /p. ") || !strings.Contains(got, "  dev shell: its record lost, or may have lost, some events, so there may be more.\n") {
		t.Errorf("a lost window and a change listed:\n%s", got)
	}
	rc.Files.Written = []string{"/p/main.go"}
	rc.Coverage.Gaps = []receiptspec.CoverageGap{{Field: "record", Code: receiptspec.CodeMissedActions, Class: receiptspec.ClassDeclaredTierLimit}}
	if got := s.disclosures(); strings.Contains(got, "dev shell") {
		t.Errorf("a tier's declared limit is no lost window:\n%s", got)
	}
}
