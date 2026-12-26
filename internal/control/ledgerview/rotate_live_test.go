// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestARunTheWriterRotatesIsReadAsAppends: the dashboard's store reads a live run that the real Writer splits (it is
// the Writer's own lock that makes the run live), round by round. Each look finds the lines written since the last,
// reads exactly their bytes from where the last look stopped, keeps the run's cache entry, and the run ends as the
// record the Writer left.
func TestARunTheWriterRotatesIsReadAsAppends(t *testing.T) {
	noRacy(t)
	root := t.TempDir()
	const id = chainID
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "seg-test"},
		ledger.WithAnchor(ledger.NewFileChainAnchor(filepath.Join(root, "chain.log"))), ledger.WithSegmentBytes(4096))
	if err != nil {
		t.Fatal(err)
	}
	if err := ledger.MarkLive(root, id); err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{LauncherPID: 1, LauncherStartNS: 1, TegoVersion: "0.1.0-dev",
		Tier: "landlock", Capture: "off", Kernel: "6.17.0", ContractHash: strings.Repeat("7a", 32), StopGrace: "10s",
		Command: []string{"sh"}, Cwd: "/p"}); err != nil {
		t.Fatal(err)
	}
	s := Open(root)
	first, err := s.Run(id)
	if err != nil {
		t.Fatal(err)
	}
	st := first.st
	var log readLog
	log.install(t)
	readTo := st.off
	file := 0
	for round := range 12 {
		for range 6 {
			e := &record.Event{Kind: record.KindFS, Source: record.SourceLandlock, PID: 48212, TID: 48212, Cgroup: 9001,
				Rule: "fs.write[./out]", Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
			if err := e.SetPayload(record.FSPayload{Op: record.FSOpen, Path: fmt.Sprintf("/home/u/proj/out/f%d.md", file), Flags: 0x241}); err != nil {
				t.Fatal(err)
			}
			file++
			if err := w.Append(e); err != nil {
				t.Fatal(err)
			}
		}
		log.reset()
		r, err := s.Run(id)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if r.State() != "running" || r.Lines != int(w.Seq()) || r.st != st || s.runs[id] != st {
			t.Fatalf("round %d: state %s, %d lines (the Writer wrote %d), same cache entry %v", round, r.State(), r.Lines,
				w.Seq(), r.st == st)
		}
		if total, lowest := log.bytes(); total != w.Size()-readTo || (total > 0 && lowest != readTo) {
			t.Fatalf("round %d: the store read %d bytes from %d, want the %d bytes written since %d", round, total, lowest,
				w.Size()-readTo, readTo)
		}
		readTo = w.Size()
	}
	info, err := ledger.RecordStat(filepath.Join(root, id))
	if err != nil || info.Segments < 4 || info.Layout != ledger.LayoutSegmented {
		t.Fatalf("RecordStat = %+v, %v: the Writer made too few segments for the test", info, err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	if err := ledger.ClearLive(root, id); err != nil {
		t.Fatal(err)
	}
	end, err := s.Run(id)
	if err != nil {
		t.Fatal(err)
	}
	if end.State() != "ended" || end.Lines != int(w.Seq()) {
		t.Fatalf("after run_end: state %s, %d lines, the Writer wrote %d", end.State(), end.Lines, w.Seq())
	}
}
