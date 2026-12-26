// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// standingLine is line i of the run's events.jsonl as written.
func standingLine(t *testing.T, dir string, i int) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if i >= len(lines) {
		t.Fatalf("events.jsonl holds %d lines, want line %d", len(lines), i)
	}
	return lines[i]
}

const standingTestRun = "r-0123abcd-0123456789abc-abc123"

// standingSummary is a summary of n entries whose target and second target are each size bytes of the control byte
// 0x01, which JSON writes in six bytes, so a few entries pass BlobThreshold many times over.
func standingSummary(n, size int) *record.StandingSummary {
	s := &record.StandingSummary{KeyV: record.StandingKeyVersion, Identity: "name:user:bot", Contract: strings.Repeat("a1", 32),
		Effective: strings.Repeat("b2", 32), Commit: "5330a30", Tier: "landlock", UID: 1000, Host: "box",
		CommandSHA256: strings.Repeat("c3", 32), Cwd: "/home/u/proj", Entries: []record.StandingEntry{}}
	for i := range n {
		s.Entries = append(s.Entries, record.StandingEntry{AskID: "q-" + strings.Repeat("0", 30) + string(rune('a'+i%26)) + string(rune('a'+i/26)),
			Run: standingTestRun, At: time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC), Approved: i%2 == 0, Op: "open", Rule: "fs.ask[0]",
			Target: fmt.Sprintf("/%03d", i) + strings.Repeat("\x01", size-4), Target2: strings.Repeat("\x01", size)})
	}
	return s
}

// TestStandingMembersStayOnTheirLine: run_end.standing and the gap's standing block are reserved members. A gap line goes
// through the blob stage, which would move a block of more than BlobThreshold bytes to a file; the reader would find no
// block and a second file to prove. Both stay on the line, read back whole, and verify. run_end is written by Close,
// which has no blob stage: its member is bounded by its encoded size instead, and a member past the bound is refused.
func TestStandingMembersStayOnTheirLine(t *testing.T) {
	t.Run("run_end", func(t *testing.T) {
		w, dir, anchor := openTestWriter(t)
		start := startPayload()
		start.RecordMinor = record.MinorAskResolverPath
		if err := w.WriteRunStart(start); err != nil {
			t.Fatal(err)
		}
		sum := standingSummary(20, record.MaxStandingTarget)
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit, Standing: sum}); err != nil {
			t.Fatalf("Close with a standing summary of %d entries: %v", len(sum.Entries), err)
		}
		line := standingLine(t, dir, 1)
		if bytes.Contains(line, []byte(`standing_blob`)) || !bytes.Contains(line, []byte(`"standing":{`)) {
			t.Fatalf("run_end moved its standing summary off the line: %.200s", line)
		}
		var p record.RunEndPayload
		if err := readAll(t, dir)[1].DecodePayload(&p); err != nil || p.Standing == nil || len(p.Standing.Entries) != 20 {
			t.Fatalf("run_end reads back %v (%v), want 20 entries", p.Standing, err)
		}
		if rep := verify(t, dir, anchor); rep.Lines != 2 {
			t.Fatalf("Verify read %d lines, want 2", rep.Lines)
		}
	})
	t.Run("gap", func(t *testing.T) {
		w, dir, _ := openTestWriter(t)
		start := startPayload()
		start.RecordMinor = record.MinorAskResolverPath
		if err := w.WriteRunStart(start); err != nil {
			t.Fatal(err)
		}
		forgot := standingSummary(1, record.MaxStandingTarget).Entries[0]
		e := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor, PID: 1, TID: 1}
		if err := e.SetPayload(record.GapPayload{What: record.GapEnforce, Why: record.GapStandingForgotten,
			Standing: &record.StandingChange{Entry: &forgot, By: "uid:1000 pid:42"}}); err != nil {
			t.Fatal(err)
		}
		if err := w.SplitBlobsStage(w.Append)(e); err != nil {
			t.Fatalf("a forgotten answer with a 4096-byte target is refused: %v", err)
		}
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
			t.Fatal(err)
		}
		if line := standingLine(t, dir, 1); bytes.Contains(line, []byte(`standing_blob`)) {
			t.Fatalf("the gap moved its standing block off the line: %.200s", line)
		}
	})
	t.Run("a member past its bound is refused", func(t *testing.T) {
		w, _, _ := openTestWriter(t)
		start := startPayload()
		start.RecordMinor = record.MinorAskResolverPath
		if err := w.WriteRunStart(start); err != nil {
			t.Fatal(err)
		}
		err := w.Close(record.RunEndPayload{Reason: record.RunEndExit, Standing: standingSummary(30, record.MaxStandingTarget)})
		if record.FieldCode(err) != "standing" {
			t.Fatalf("a summary over %d bytes: %v, want [standing]", record.MaxStandingBytes, err)
		}
	})
}
