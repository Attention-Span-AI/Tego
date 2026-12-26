// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestIntegrationASplitRunIsRecordedInSegmentsAndCountedWhole: with record.segment_bytes set, a real run's record is the
// segment files and no events.jsonl, the segments verify against the run's anchor as one chain, and
// record.max_run_bytes counts the whole run, not the segment: the 64 KiB segments are passed three times over before
// the 224 KiB ceiling ends the run as a limit.
func TestIntegrationASplitRunIsRecordedInSegmentsAndCountedWhole(t *testing.T) {
	const segment, ceiling = 64 << 10, 224 << 10
	f := newFixtureWithMachine(t, contractFor("isplitrun", []string{"/bin/sleep"}, []string{"/bin/sleep"}),
		func(m *config.Machine) {
			m.Record.SegmentBytes = config.Setting[config.ByteSize]{Value: segment}
			m.Record.MaxRunBytes = config.Ceiling[config.ByteSize]{Value: ceiling, Bounded: true}
		})
	deps := f.deps(t, nil)
	deps.Capture = []source.Source{&usageSource{every: time.Millisecond, tokens: 1}}
	res, err := Run(context.Background(), f.rt, []string{"/bin/sleep", "60"}, deps)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.Reason != record.RunEndLimit || res.ExitCode != identity.ExitLimit {
		t.Fatalf("result %+v, want limit/124: the ceiling did not count the whole run", res)
	}
	dir := runDirs(t, f.root)[0]
	if _, err := os.Stat(filepath.Join(dir, ledger.EventsFile)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a split run has events.jsonl: %v", err)
	}
	info, err := ledger.RecordStat(dir)
	if err != nil || info.Layout != ledger.LayoutSegmented || info.Segments < 4 || info.Size < ceiling {
		t.Fatalf("RecordStat = %+v, %v: want a split record of at least four segments holding the ceiling", info, err)
	}
	evs := events(t, dir)
	lim := limitEvent(t, evs)
	if lim.Which != record.LimitLedgerBytes || lim.Ceiling != ceiling || lim.Value < ceiling {
		t.Fatalf("limit payload %+v, want ledger_bytes at or over %d", lim, ceiling)
	}
	if last := evs[len(evs)-1]; last.Kind != record.KindRunEnd {
		t.Fatalf("the record ends in %s, want run_end", last.Kind)
	}
	if _, err := ledger.VerifyRunDir(context.Background(), dir,
		ledger.NewFileChainAnchor(ledger.DefaultAnchorPath(dir))); err != nil {
		t.Fatalf("the split run does not verify against its anchor: %v", err)
	}
}

// TestIntegrationAMachineWithoutSegmentBytesWritesOneFile: the default is one events.jsonl, as before.
func TestIntegrationAMachineWithoutSegmentBytesWritesOneFile(t *testing.T) {
	f := newFixtureWithMachine(t, contractFor("ionefile", []string{"/bin/sleep"}, []string{"/bin/sleep"}),
		func(m *config.Machine) {
			m.Record.MaxRunBytes = config.Ceiling[config.ByteSize]{Value: 192 << 10, Bounded: true}
		})
	deps := f.deps(t, nil)
	deps.Capture = []source.Source{&usageSource{every: time.Millisecond, tokens: 1}}
	if _, err := Run(context.Background(), f.rt, []string{"/bin/sleep", "60"}, deps); err != nil {
		t.Fatalf("Run: %v", err)
	}
	dir := runDirs(t, f.root)[0]
	if info, err := ledger.RecordStat(dir); err != nil || info.Layout != ledger.LayoutOneFile || info.Segments != 1 {
		t.Fatalf("RecordStat = %+v, %v: want one events.jsonl", info, err)
	}
}
