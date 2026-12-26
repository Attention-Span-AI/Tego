// SPDX-License-Identifier: AGPL-3.0-only

package budgetwindow

import (
	"errors"
	"path/filepath"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
)

// byMinute returns the carry sorted by its minute, model and input count: a reading builds its entries from a map, so
// their order differs from one reading to the next and only the set is the reading's answer.
func byMinute(in []limits.CarryUse) []limits.CarryUse {
	out := append([]limits.CarryUse(nil), in...)
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.Before(out[j].At)
		}
		if out[i].Usage.Model != out[j].Usage.Model {
			return out[i].Usage.Model < out[j].Usage.Model
		}
		return out[i].Usage.In < out[j].Usage.In
	})
	return out
}

// TestReadASplitRecordIsCountedAsTheOneFile: another run's folder is read through the ledger, so a run whose record is
// split into segments adds the same spend as the one file, and one with a segment missing is not counted as a shorter
// run: it is left out and named (the first line cannot say whose it is, or the state cannot be proved), never summed as
// what is left.
func TestReadASplitRecordIsCountedAsTheOneFile(t *testing.T) {
	f := newFixture(t)
	id := f.run(spec{source: sourceA, start: now.Add(-2 * time.Hour), spends: []int{100, 200, 300}, end: true})
	one, err := f.read(f.runID(now))
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(f.root, id)
	ledgertest.SplitRecord(t, dir, 3)
	split, err := f.read(f.runID(now))
	if err != nil {
		t.Fatalf("a split record: %v", err)
	}
	if split.Runs != one.Runs || !reflect.DeepEqual(byMinute(split.Carry), byMinute(one.Carry)) || len(split.Unattributed) != len(one.Unattributed) {
		t.Fatalf("a split record counts %+v, the one file %+v", split, one)
	}
	ledgertest.DropSegment(t, dir, 1)
	res, err := f.read(f.runID(now))
	if err == nil && len(res.Unattributed) == 0 && reflect.DeepEqual(byMinute(res.Carry), byMinute(one.Carry)) && res.Runs == one.Runs {
		t.Fatalf("a record with a segment missing was read as the whole run: %+v", res)
	}
	if err != nil && !errors.Is(err, ErrUnprovable) {
		t.Fatalf("err = %v, want ErrUnprovable or the run named unattributed", err)
	}
}

// TestReadARunTheWriterSplitIsCountedAsTheOneFile: the same spends recorded by a Writer that rotates every few lines
// and by one that does not add up the same, so a run split across segment boundaries loses and doubles nothing.
func TestReadARunTheWriterSplitIsCountedAsTheOneFile(t *testing.T) {
	spends := []int{100, 200, 300, 400, 500, 600, 700, 800}
	one := newFixture(t)
	one.run(spec{source: sourceA, start: now.Add(-2 * time.Hour), spends: spends, end: true})
	want, err := one.read(one.runID(now))
	if err != nil {
		t.Fatal(err)
	}
	split := newFixture(t)
	id := split.run(spec{source: sourceA, start: now.Add(-2 * time.Hour), spends: spends, end: true, segment: 700})
	if segs, err := ledger.RecordStat(filepath.Join(split.root, id)); err != nil || segs.Layout != ledger.LayoutSegmented || segs.Segments < 4 {
		t.Fatalf("RecordStat = %+v, %v: the Writer made too few segments", segs, err)
	}
	got, err := split.read(split.runID(now))
	if err != nil {
		t.Fatalf("a run the Writer split: %v", err)
	}
	if got.Runs != want.Runs || tokens(got) != tokens(want) || tokens(want) != 3600 || !reflect.DeepEqual(byMinute(got.Carry), byMinute(want.Carry)) {
		t.Fatalf("a run the Writer split counts %+v (%d tokens), the one file %+v (%d)", got, tokens(got), want, tokens(want))
	}
}
