// SPDX-License-Identifier: AGPL-3.0-only

package measure

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const prefilterFixtures = "../../../spec/record/v1/fixtures"

func measureOpen(t *testing.T, dir string) *ledger.Reader {
	t.Helper()
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.SkipNewerVersions()
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// computeFull is ComputeAt with every line fully decoded: the reference the prefiltered fold is held to.
func computeFull(ctx context.Context, r *ledger.Reader, p Prices, now uint64) (*Report, error) {
	if r == nil {
		return nil, fmt.Errorf("measure: no ledger reader")
	}
	m := &measurer{rep: &Report{}, prices: p, prevWasGap: true}
	for e, err := range r.Iter() {
		if err != nil {
			return nil, fmt.Errorf("%s: %w", ledger.RecordDescription(r.Dir()), err)
		}
		m.rep.Events++
		if m.rep.Events%ctxEvery == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		m.take(e)
	}
	return m.report(now), nil
}

// requireSameMeasure holds the report, the read error and the count of skipped newer lines of the prefiltered fold to
// the full decode's, on two readers of the record in dir.
func requireSameMeasure(t *testing.T, name, dir string) {
	t.Helper()
	now := uint64(812_500_000_000)
	fullReader, skimReader := measureOpen(t, dir), measureOpen(t, dir)
	want, wantErr := computeFull(context.Background(), fullReader, nil, now)
	got, gotErr := ComputeAt(context.Background(), skimReader, nil, now)
	if (wantErr == nil) != (gotErr == nil) || wantErr != nil && wantErr.Error() != gotErr.Error() {
		t.Fatalf("%s: full-decode error %v; prefiltered error %v", name, wantErr, gotErr)
	}
	if wantErr == nil && !reflect.DeepEqual(want, got) {
		t.Fatalf("%s: reports differ\nfull decode: %+v\nprefilter:   %+v", name, want, got)
	}
	if fullReader.SkippedNewer() != skimReader.SkippedNewer() {
		t.Fatalf("%s: full decode skipped %d newer lines, prefilter skipped %d", name, fullReader.SkippedNewer(), skimReader.SkippedNewer())
	}
}

func requireSameMeasureContent(t *testing.T, name string, content []byte) {
	t.Helper()
	requireSameMeasure(t, name, ledgertest.WriteRecord(t, content))
}

// TestPrefilteredMeasureEqualsFullDecode holds each measure report and read error to a fold that decodes every line.
// The prefilter has no behaviour of its own to assert: it accepts a line only when the full decode would give the
// same, so equal reports are all there is to see, and that it is taken is a matter of time, which the benchmark
// reports and no test asserts.
func TestPrefilteredMeasureEqualsFullDecode(t *testing.T) {
	files, pool := ledgertest.FixtureRecords(t, prefilterFixtures)
	for path, content := range files {
		requireSameMeasureContent(t, path, content)
	}
	requireSameMeasureContent(t, "empty run", nil)
	run := files[prefilterFixtures+"/run-fixture.jsonl"]
	requireSameMeasureContent(t, "torn last line", append(bytes.Clone(run), []byte(`{"v":1,"seq":99`)...))
	requireSameMeasure(t, "segmented run", ledgertest.SegmentedRecord(t, run))
	for name, content := range payloadKindRecords(t) {
		requireSameMeasureContent(t, name, content)
	}
	ledgertest.RandomRecords(21, pool, 300, func(name string, content []byte) { requireSameMeasureContent(t, name, content) })
}

// payloadKindRecords is, for each kind in readsPayload, a small run whose report changes when that kind's payload is
// not decoded, and one run in which a skimmed line's pid ends a program search.
func payloadKindRecords(t *testing.T) map[string][]byte {
	t.Helper()
	sec := func(n uint64) uint64 { return n * uint64(time.Second) }
	tryExec := func(mono uint64, path string) event {
		return event{kind: record.KindExec, mono: mono, verdict: record.VerdictRefused,
			raw: `{"path":"` + path + `","argv":["tool"],"exec_id":"r/1/1"}`}
	}
	start, end := event{kind: record.KindRunStart, mono: sec(1)}, event{kind: record.KindRunEnd, mono: sec(9), reason: record.RunEndExit}
	run := func(body ...event) []byte {
		return ledgerBytes(t, append(append([]event{start}, body...), end))
	}
	return map[string][]byte{
		// Two refused starts of one program by one process are one search, which counts one refusal.
		"exec: one search": run(tryExec(sec(2), "/usr/bin/tool"), tryExec(sec(2)+1, "/bin/tool")),
		// Another line of the process between them ends the search: two refusals. The line is skimmed, so its pid
		// comes from the skim.
		"pid of a skimmed line": run(tryExec(sec(2), "/usr/bin/tool"),
			event{kind: record.KindFS, mono: sec(3), verdict: record.VerdictAllow}, tryExec(sec(3)+1, "/bin/tool")),
		"ssl_response": run(event{kind: record.KindSSLResponse, mono: sec(2), model: "m", usage: &record.Usage{Input: 10, Output: 5}}),
		"decision": run(event{kind: record.KindDecision, mono: sec(2), step: 3, tool: "bash", hash: "h"},
			event{kind: record.KindDecision, mono: sec(3), step: 4, tool: "bash", hash: "h"}),
		"run_end": ledgerBytes(t, []event{start, {kind: record.KindRunEnd, mono: sec(5), reason: record.RunEndLimit}}),
		"answer": run(event{kind: record.KindAnswer, mono: sec(2),
			raw: `{"ask_id":"q-1","by":"human","after_s":1,"approved":false,"alternate":"/home/u/fake"}`}),
	}
}
