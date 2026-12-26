// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"crypto/rand"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestCommandsReadALiveRunTheWriterRotates: a run whose own Writer splits its record, read while it is live through the
// commands that follow a live record: pause's wait for the launcher's answer (a byte offset taken before the answer
// existed), status (the state, the pause, the size of the whole record) and events. The answer is written in a segment
// that is several boundaries past the offset.
func TestCommandsReadALiveRunTheWriterRotates(t *testing.T) {
	root := gcRoot(t)
	var host [32]byte
	rid, err := identity.NewRunID(host, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(rid)
	dir := filepath.Join(root, id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "tester"}, ledger.WithAnchor(nopAnchor{}), ledger.WithSegmentBytes(1500))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = w.Close(record.RunEndPayload{Reason: "exit"}) })
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"true"}, Cwd: "/", Tier: "landlock", RecordMinor: record.MinorLearn}); err != nil {
		t.Fatal(err)
	}
	gap := func(g record.GapPayload) {
		t.Helper()
		ev := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor}
		if err := ev.SetPayload(g); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(ev); err != nil {
			t.Fatal(err)
		}
	}
	for range 4 {
		gap(record.GapPayload{What: record.GapRecord, Why: "filler"})
	}
	// pause takes the size of the record, then asks; the launcher answers later.
	from := eventsSize(dir)
	if from != w.Size() {
		t.Fatalf("eventsSize %d, the Writer holds %d", from, w.Size())
	}
	type found struct {
		why string
		seq uint64
		err error
	}
	done := make(chan found, 1)
	go func() {
		why, seq, err := awaitControl(t.Context(), dir, 1, from, 60*time.Second)
		done <- found{why, seq, err}
	}()
	for range 30 {
		gap(record.GapPayload{What: record.GapRecord, Why: "filler"})
	}
	gap(pauseGap(record.GapRunPaused, 1))
	segments, err := ledger.RecordStat(dir)
	if err != nil || segments.Layout != ledger.LayoutSegmented || segments.Segments < 5 || segments.Size != w.Size() {
		t.Fatalf("RecordStat = %+v, %v; the Writer holds %d bytes: too few boundaries crossed", segments, err, w.Size())
	}
	select {
	case f := <-done:
		if f.err != nil || f.why != record.GapRunPaused || f.seq != w.Seq()-1 {
			t.Fatalf("awaitControl = %q (seq %d), %v; want the pause line, seq %d", f.why, f.seq, f.err, w.Seq()-1)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("awaitControl did not find the launcher's line across the rotations")
	}

	code, out, errs := run(t, "status", id, "--json")
	var st map[string]any
	if code != identity.ExitOK || json.Unmarshal([]byte(out), &st) != nil {
		t.Fatalf("status --json: exit %d stdout %q stderr %q", code, out, errs)
	}
	if st["state"] != "running" || st["paused"] != true || int64(st["ledger_bytes"].(float64)) < w.Size() {
		t.Fatalf("status of the live split run: state %v paused %v ledger_bytes %v, the Writer holds %d", st["state"], st["paused"],
			st["ledger_bytes"], w.Size())
	}
	code, out, errs = run(t, "events", id, "--json")
	if code != identity.ExitOK || strings.Count(out, "\n") != int(w.Seq()) {
		t.Fatalf("events --json: exit %d, %d lines for the %d the Writer wrote; stderr %q", code, strings.Count(out, "\n"), w.Seq(), errs)
	}
}
