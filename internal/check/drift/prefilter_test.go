// SPDX-License-Identifier: AGPL-3.0-only

package drift

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/testutil/ledgertest"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const driftPrefilterFixtures = "../../../spec/record/v1/fixtures"

func driftOpen(t *testing.T, dir string) *ledger.Reader {
	t.Helper()
	r, err := ledger.OpenReader(dir)
	if err != nil {
		t.Fatal(err)
	}
	r.SkipNewerVersions()
	t.Cleanup(func() { _ = r.Close() })
	return r
}

// computeFull is ComputeCtx with every line fully decoded: the reference the prefiltered fold is held to.
func computeFull(ctx context.Context, r *ledger.Reader, rt *agent.RuleTable) (*Report, error) {
	if r == nil {
		return nil, fmt.Errorf("drift: no reader")
	}
	tally := newRunTally(rt)
	lines := 0
	for e, err := range r.Iter() {
		if err != nil {
			return nil, fmt.Errorf("drift: %w: %w", ErrRead, err)
		}
		if lines++; lines%ctxEvery == 0 && ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if err := tally.take(e); err != nil {
			return nil, err
		}
	}
	return tally.report(rt), nil
}

// requireSameDrift holds the report, the read error and the count of skipped newer lines of the prefiltered fold to
// the full decode's, on two readers of the record in dir.
func requireSameDrift(t *testing.T, name, dir string, rt *agent.RuleTable) {
	t.Helper()
	fullReader, skimReader := driftOpen(t, dir), driftOpen(t, dir)
	want, wantErr := computeFull(context.Background(), fullReader, rt)
	got, gotErr := ComputeCtx(context.Background(), skimReader, rt)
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

func requireSameDriftContent(t *testing.T, name string, content []byte) {
	t.Helper()
	requireSameDrift(t, name, ledgertest.WriteRecord(t, content), &agent.RuleTable{})
}

// TestPrefilteredDriftEqualsFullDecode holds each drift report and read error to a fold that decodes every line.
// The prefilter has no behaviour of its own to assert: it accepts a line only when the full decode would give the
// same, so equal reports are all there is to see, and that it is taken is a matter of time, which the benchmark
// reports and no test asserts.
func TestPrefilteredDriftEqualsFullDecode(t *testing.T) {
	files, pool := ledgertest.FixtureRecords(t, driftPrefilterFixtures)
	for path, content := range files {
		requireSameDriftContent(t, path, content)
	}
	requireSameDriftContent(t, "empty run", nil)
	run := files[driftPrefilterFixtures+"/run-fixture.jsonl"]
	requireSameDriftContent(t, "torn last line", append(bytes.Clone(run), []byte(`{"v":1,"seq":99`)...))
	requireSameDrift(t, "segmented run", ledgertest.SegmentedRecord(t, run), &agent.RuleTable{})
	ledgertest.RandomRecords(22, pool, 300, func(name string, content []byte) { requireSameDriftContent(t, name, content) })
}

// writtenRun writes a run with the ledger writer, whose lines the prefilter takes: the run_start with parsers, body,
// the run_end. It returns the run directory.
func writtenRun(t *testing.T, parsers map[string]string, body ...*record.Event) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "r-00000000-000000000000a-aaaaaa")
	w, err := ledger.Open(dir, record.RunRef{ID: filepath.Base(dir), Agent: "tester"}, ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"/bin/true"}, Tier: "landlock", Parsers: parsers}); err != nil {
		t.Fatal(err)
	}
	for _, e := range body {
		if err := w.Append(e); err != nil {
			t.Fatalf("append %s: %v", e.Kind, err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// actionEvent is a line of kind from the supervisor with the given rule, verdict and payload as written.
func actionEvent(kind record.Kind, rule string, verdict record.Verdict, payload string) *record.Event {
	e := &record.Event{Kind: kind, Source: record.SourceSupervisor, PID: 1, TID: 1, Rule: rule, Verdict: verdict,
		Authority: record.AuthorityRule, Attr: record.Unattributed(), Payload: json.RawMessage(payload)}
	if verdict == record.VerdictRefused {
		e.Reason = record.ReasonExecNotAllowed
	}
	return e
}

// TestPrefilteredDriftReadsEachPayloadKind holds the prefilter to the full decode on one small run for each kind
// drift reads the payload of, and for a skimmed line's pid: each report differs from the one a fold that did not read
// that kind's payload would give. run_start is not here: SkimLine never skims one.
func TestPrefilteredDriftReadsEachPayloadKind(t *testing.T) {
	humanAlternate := actionEvent(record.KindFS, "fs.ask_read[~/.aws]", record.VerdictAllow,
		`{"op":"open","path":"/home/u/fake","alternate_for":"/home/u/.aws/credentials"}`)
	humanAlternate.Authority = record.AuthorityHuman
	modelRequest := actionEvent(record.KindSSLRequest, "", "", `{"endpoint":"anthropic","method":"POST","path":"/v1/messages","host":"127.0.0.1","size":1}`)
	modelRequest.Source, modelRequest.Authority, modelRequest.Attr = record.SourceForwarder, "", nil
	tryExec := func(path string) *record.Event {
		return actionEvent(record.KindExec, "exec[tool]", record.VerdictRefused,
			`{"path":"`+path+`","argv":["tool"],"exec_id":"r/1/1"}`)
	}
	for _, tc := range []struct {
		name    string
		rt      *agent.RuleTable
		parsers map[string]string
		body    []*record.Event
	}{
		{"mcp", mixedTable(), map[string]string{"mcp": "exec"}, []*record.Event{httpMCPEvent(t, "search", "q")}},
		{"gap", &agent.RuleTable{}, nil, []*record.Event{gapEvent(t, record.GapPayload{What: "record", Why: "channel-full", Count: 4})}},
		{"ssl_request", modelTable(anthropicAt(modelPort)), map[string]string{"anthropic": "1"}, []*record.Event{modelRequest}},
		{"exec", &agent.RuleTable{}, nil, []*record.Event{
			actionEvent(record.KindExec, "exec[x]", record.VerdictAllow, `{"path":"/tmp/x","argv":["/tmp/x"],"exec_id":"r/1/1","fileless":true}`)}},
		{"fs", &agent.RuleTable{FS: []agent.FSRule{{Path: "/home/u/.aws", Kind: agent.FSDenyRead, AskRead: true, Raw: "~/.aws"}}}, nil,
			[]*record.Event{humanAlternate}},
		{"one search", &agent.RuleTable{}, nil, []*record.Event{tryExec("/usr/bin/tool"), tryExec("/bin/tool")}},
		{"pid of a skimmed line", &agent.RuleTable{}, nil, []*record.Event{tryExec("/usr/bin/tool"),
			actionEvent(record.KindNet, "net[127.0.0.1:1]", record.VerdictAllow, `{"dst":"127.0.0.1:1","host":"127.0.0.1","proto":"tcp"}`),
			tryExec("/bin/tool")}},
	} {
		requireSameDrift(t, tc.name, writtenRun(t, tc.parsers, tc.body...), tc.rt)
	}
}
