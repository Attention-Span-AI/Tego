// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"fmt"
	"iter"
	"math/rand"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// mayBeLiftedForward is the scan restore made before it read from the newest line backwards: the whole ledger, oldest
// line first. The tests hold the backward scan to it.
func mayBeLiftedForward(dir string, o *liveblock.Overlay, c liveblock.Change, now time.Time) bool {
	rd, err := ledger.OpenReader(dir)
	if err != nil {
		return true
	}
	defer func() { _ = rd.Close() }()
	answered := map[uint64]bool{}
	lifted, until := false, time.Time{}
	for line, err := range rd.LinesFrom(0) {
		if err != nil {
			return true
		}
		if !bytes.Contains(line, []byte(`"what":"enforce"`)) {
			continue
		}
		e, err := record.Decode(line)
		if err != nil || e.Kind != record.KindGap {
			continue
		}
		var p record.GapPayload
		if e.DecodePayload(&p) != nil || p.What != record.GapEnforce || p.LiveBlock == nil ||
			!slices.Contains(append([]string{record.GapLiveLiftExpired}, fenceWhys...), p.Why) {
			continue
		}
		l := p.LiveBlock
		answered[l.Serial] = true
		if l.Serial >= c.Serial || liveblock.Kind(l.Kind) != c.Kind || l.Value != c.Value {
			continue
		}
		switch p.Why {
		case record.GapLiveRuleLifted:
			lifted, until = true, l.Until
		case record.GapLiveRuleRestored, record.GapLiveLiftExpired:
			lifted = false
		}
	}
	if lifted && (until.IsZero() || now.Before(until)) {
		return true
	}
	for _, ch := range o.Changes {
		if ch.Serial < c.Serial && ch.Op == liveblock.OpLift && ch.Kind == c.Kind && ch.Value == c.Value && !answered[ch.Serial] {
			return true
		}
	}
	return false
}

// appendFiller appends n lines that say nothing about the fence (a gap line of another kind), in one write.
func appendFiller(t *testing.T, dir, run string, from, n int) {
	t.Helper()
	var b bytes.Buffer
	ts := time.Now().UTC().Format(time.RFC3339Nano)
	for i := range n {
		seq := from + i
		fmt.Fprintf(&b, `{"v":1,"seq":%d,"id":"%064x","prev":"%064x","ts":"%s","mono_ns":%d,"run":"%s","agent":"tester","pid":10,"tid":10,"cgroup":1,"kind":"gap","source":"supervisor","what":"record","why":"no-price-table"}`+"\n",
			seq, seq+1, seq, ts, seq+1, run)
	}
	f, err := os.OpenFile(filepath.Join(dir, ledger.EventsFile), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Write(b.Bytes()); err != nil {
		t.Fatal(err)
	}
}

// countLines makes restoreLines count the lines the scan takes.
func countLines(t *testing.T) *int {
	t.Helper()
	prev := restoreLines
	t.Cleanup(func() { restoreLines = prev })
	n := new(int)
	restoreLines = func(r *ledger.Reader) iter.Seq2[ledger.Entry, error] {
		return func(yield func(ledger.Entry, error) bool) {
			for e, err := range prev(r) {
				*n++
				if !yield(e, err) {
					return
				}
			}
		}
	}
	return n
}

// TestRestoreScanStopsAtTheNewestLineOfTheEntry: a restore asks whether its entry may be lifted. The answer is the
// newest line that names the entry, so the scan reads from the end of the ledger and stops there: a ledger of 200,000
// lines with the entry's last line at its end is read for one line, not 200,000.
func TestRestoreScanStopsAtTheNewestLineOfTheEntry(t *testing.T) {
	const filler = 200_000
	for _, tc := range []struct {
		name string
		last string // the entry's newest line
		want bool
	}{
		{"lifted last", record.GapLiveRuleLifted, true},
		{"restored last", record.GapLiveRuleRestored, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, id := adjustableRun(t)
			appendFiller(t, dir, id, 1000, filler)
			appendFenceLine(t, dir, id, 1000+filler, record.GapLiveRuleLifted, record.LiveOpLift, "exec", "/usr/bin/psql", 1, "")
			if tc.last == record.GapLiveRuleRestored {
				appendFenceLine(t, dir, id, 1001+filler, record.GapLiveRuleRestored, record.LiveOpRestore, "exec", "/usr/bin/psql", 2, "")
			}
			n := countLines(t)
			c := liveblock.Change{Serial: 3, Op: liveblock.OpRestore, Kind: "exec", Value: "/usr/bin/psql"}
			if got := mayBeLifted(dir, &liveblock.Overlay{}, c, time.Now()); got != tc.want {
				t.Errorf("mayBeLifted = %t, want %t", got, tc.want)
			}
			if *n > 10 {
				t.Errorf("the scan took %d lines of a ledger of %d: it must stop at the entry's newest line", *n, filler)
			}
		})
	}
}

// TestRestoreScanAgreesWithTheWholeLedgerScan: whatever the lines say, the backward scan answers as the scan of the
// whole ledger did: lines of the entry and of other entries in any order, lifts with and without a time limit, and
// lifts the overlay holds that the launcher has not answered.
func TestRestoreScanAgreesWithTheWholeLedgerScan(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	whys := []string{record.GapLiveRuleLifted, record.GapLiveRuleRestored, record.GapLiveLiftExpired, record.GapLiveLiftRefused}
	ops := map[string]string{record.GapLiveRuleLifted: record.LiveOpLift, record.GapLiveRuleRestored: record.LiveOpRestore,
		record.GapLiveLiftExpired: record.LiveOpLift, record.GapLiveLiftRefused: record.LiveOpLift}
	values := []string{"/usr/bin/psql", "/usr/bin/curl"}
	for round := range 60 {
		dir, id := adjustableRun(t)
		var o liveblock.Overlay
		seq, serial := 1000, uint64(0)
		for range 1 + rng.Intn(12) {
			serial++
			v := values[rng.Intn(len(values))]
			why := whys[rng.Intn(len(whys))]
			switch rng.Intn(4) {
			case 0: // a change the overlay holds and the launcher may not have answered
				o.Changes = append(o.Changes, liveblock.Change{Serial: serial, Op: liveblock.OpLift, Kind: "exec", Value: v, At: time.Now()})
				if rng.Intn(2) == 0 {
					appendFenceLine(t, dir, id, seq, record.GapLiveRuleLifted, record.LiveOpLift, "exec", v, serial, "")
					seq++
				}
			case 1:
				appendFiller(t, dir, id, seq, 1+rng.Intn(3))
				seq += 3
			default:
				appendFenceLine(t, dir, id, seq, why, ops[why], "exec", v, serial, "")
				seq++
			}
		}
		for _, at := range []uint64{serial + 1, 3, 1} {
			c := liveblock.Change{Serial: at, Op: liveblock.OpRestore, Kind: "exec", Value: values[0]}
			if got, want := mayBeLifted(dir, &o, c, time.Now()), mayBeLiftedForward(dir, &o, c, time.Now()); got != want {
				t.Fatalf("round %d, restore at serial %d: backward %t, whole ledger %t\n%s", round, at, got, want, strings.Join(ledgerLines(t, dir), "\n"))
			}
		}
	}
}

// ledgerLines is the ledger's lines, for a failure to show.
func ledgerLines(t *testing.T, dir string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, ledger.EventsFile))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}
