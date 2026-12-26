// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration

package runtime

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// loopCalls is how many calls the model-agent is told to make in the budget tests: far more than any
// ceiling here allows, so a run that ends with 124 was stopped by the budget and did not simply finish, and far more
// than the record has trailed the agent by, so the agent is still calling when the gate closes and there is a request
// to turn away. A budget is counted when the record reads a response, and the record trails an agent that never pauses:
// of 200 calls, 4 at the median, 46 at the 90th centile and 125 at most reached the model before the gate closed in 400
// runs in a 4-CPU guest (2026-12-11), and once all 200 did, which left nothing to refuse and failed the tests that ask
// for a refusal. The count was 200 until then. A run is still ended by its kill, so a larger count costs a stopped run
// nothing.
const loopCalls = 2000

// limitKillLag is how long after the limit line the test binary writes the kill (EnvTestLimitKillLag): the window a loaded
// machine leaves between the two, held open on every machine, with an agent that calls without pausing for all of it.
const limitKillLag = "400ms"

// writeMachineConfigWith is writeMachineConfig plus extra top-level YAML lines.
func writeMachineConfigWith(t *testing.T, f *fixture, extra string) string {
	t.Helper()
	path := writeMachineConfig(t, f)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append(b, []byte(extra)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// runModelAgent drives the real CLI over the model-agent against the upstream, as a user would, and
// returns tego's exit code, its combined output and the run's events.
func runModelAgent(t *testing.T, f *fixture, cfg, agentBin, caFile string) (int, string, []*record.Event, string) {
	t.Helper()
	bin := tegoBinary(t)
	run := exec.Command(bin, "run", filepath.Join(f.dir, "agent.yaml"), "--", agentBin)
	run.Dir = f.dir
	run.Env = append(os.Environ(), "TEGO_CONFIG="+cfg, "SSL_CERT_FILE="+caFile,
		"MODEL_CALLS="+strconv.Itoa(loopCalls), EnvTestLimitKillLag+"="+limitKillLag)
	out, err := run.CombinedOutput()
	dirs := runDirs(t, f.root)
	if len(dirs) != 1 {
		t.Fatalf("run directories %v, want one\n%s", dirs, out)
	}
	return exitCodeOf(t, err), string(out), events(t, dirs[0]), filepath.Base(dirs[0])
}

// assertStoppedBy checks: exit 124, one limit event naming the ceiling, run_end reason=limit, and that the limit line
// follows model traffic the run captured (every budget here is counted from it). It does not bound the calls the
// agent made altogether: the stop is a kill that lands after the limit line, and a stand-in agent that answers
// instantly can make every call it was told to in that time (seen once under load, 200 of 200). That the budget
// stopped the run at the right place is each caller's assertion, from the limit payload and the lines before the
// limit line, which do not depend on how fast the agent loops.
func assertStoppedBy(t *testing.T, code int, out string, evs []*record.Event, which string) record.LimitPayload {
	t.Helper()
	if code != identity.ExitLimit {
		t.Fatalf("tego run exited %d, want %d\n%s", code, identity.ExitLimit, out)
	}
	lim := limitEvent(t, evs)
	if lim.Which != which {
		t.Fatalf("limit payload %+v, want %s", lim, which)
	}
	var end record.RunEndPayload
	if err := evs[len(evs)-1].DecodePayload(&end); err != nil {
		t.Fatal(err)
	}
	if end.Reason != record.RunEndLimit || end.ExitCode != identity.ExitLimit {
		t.Fatalf("run_end %+v, want limit/124", end)
	}
	if n := responsesBeforeLimit(evs); n < 1 {
		t.Fatalf("the limit line stands before any captured response: %v", kinds(evs))
	}
	assertNothingAdmittedAfterTheGateClosed(t, evs, which)
	return lim
}

// assertTheGateTurnedAwayTheLoop is for a run the test made lag its own kill (limitKillLag): the agent, which calls
// without pausing, was still calling when the limit line was written, so some of its requests were turned away at the door.
// Together with assertNothingAdmittedAfterTheGateClosed (none admitted after the first refusal, none arrived after the limit
// line's time) that is what the design promises. How many answers stand after the limit line is not asserted: it is the
// calls the agent made in the time the record trailed it, and a stand-in model that answers instantly makes many of them in
// a short time on a loaded host (0 to 4 on a quiet one, 30 once, 118 of 200 once, in about half a second). It is logged,
// with that time (logTheRecordTrail).
func assertTheGateTurnedAwayTheLoop(t *testing.T, evs []*record.Event) {
	t.Helper()
	if len(limitRefusals(evs)) == 0 {
		first, last := limitLineAfterRequests(evs)
		t.Fatalf("no request was turned away in the %s between the limit line and the kill; %d responses after the limit line; "+
			"the limit line stands %s after the first model request and %s after the last (after the last: the gate closed when the agent had made every call)",
			limitKillLag, responsesAfterLimit(evs), first, last)
	}
	logTheRecordTrail(t, evs)
}

// limitLineAfterRequests is how long after the run's first and after its last model request (their arrival, mono_ns) the limit
// line's time stands. A negative value means the line is earlier: the gate had the time to close before that request.
func limitLineAfterRequests(evs []*record.Event) (first, last time.Duration) {
	var limit, firstReq, lastReq uint64
	for _, e := range evs {
		switch e.Kind {
		case record.KindLimit:
			limit = e.MonoNS
		case record.KindSSLRequest:
			if firstReq == 0 {
				firstReq = e.MonoNS
			}
			lastReq = e.MonoNS
		}
	}
	return time.Duration(int64(limit) - int64(firstReq)), time.Duration(int64(limit) - int64(lastReq))
}

// recordTrail is how long the record trailed the agent: from the arrival (mono_ns of its ssl_request line) of the oldest
// exchange whose answer stands after the limit line, to the limit line's own time, and from the last request admitted to
// the limit line's time. Both are zero when no answer stands after the limit line. Nothing in the pipeline bounds the first
// by a clock (its queues are bounded in events, 4096 a lane), so it is observed, not asserted.
func recordTrail(evs []*record.Event) (trail, lastAdmittedBefore time.Duration, answers int) {
	var limit uint64
	arrival := map[uint64]uint64{}
	var lastReq uint64
	for _, e := range evs {
		switch e.Kind {
		case record.KindLimit:
			limit = e.MonoNS
		case record.KindSSLRequest:
			arrival[e.Seq] = e.MonoNS
			lastReq = max(lastReq, e.MonoNS)
		}
	}
	oldest, seen := uint64(0), false
	for _, e := range afterLimit(evs, record.KindSSLResponse) {
		answers++
		var p record.SSLResponsePayload
		if e.DecodePayload(&p) != nil || p.RequestSeq == nil {
			continue
		}
		if at, ok := arrival[*p.RequestSeq]; ok && (!seen || at < oldest) {
			oldest, seen = at, true
		}
	}
	if limit > 0 && lastReq > 0 && limit >= lastReq {
		lastAdmittedBefore = time.Duration(limit - lastReq)
	}
	if seen && limit >= oldest {
		trail = time.Duration(limit - oldest)
	}
	return trail, lastAdmittedBefore, answers
}

// afterLimit are the lines of a kind that stand after the limit line.
func afterLimit(evs []*record.Event, kind record.Kind) []*record.Event {
	var out []*record.Event
	seen := false
	for _, e := range evs {
		switch {
		case e.Kind == record.KindLimit:
			seen = true
		case seen && e.Kind == kind:
			out = append(out, e)
		}
	}
	return out
}

// logTheRecordTrail logs the count and the time the answers after the limit line stand for.
func logTheRecordTrail(t *testing.T, evs []*record.Event) {
	t.Helper()
	trail, slack, n := recordTrail(evs)
	t.Logf("%d responses recorded after the limit line: the record trailed the agent by %s (oldest such exchange's arrival to the limit line); the last request admitted arrived %s before the limit line", n, trail, slack)
}

// limitRefusals are the net lines the forwarder wrote for requests it turned away because the run's budget had been
// crossed: refused, under the rule limits.<which>.
func limitRefusals(evs []*record.Event) []*record.Event {
	var out []*record.Event
	for _, e := range evs {
		if e.Kind == record.KindNet && e.Verdict == record.VerdictRefused && strings.HasPrefix(e.Rule, "limits.") {
			out = append(out, e)
		}
	}
	return out
}

// requestsAfter counts the ssl_request lines stamped later than mono: model requests admitted after it.
func requestsAfter(evs []*record.Event, mono uint64) int {
	n := 0
	for _, e := range evs {
		if e.Kind == record.KindSSLRequest && e.MonoNS > mono {
			n++
		}
	}
	return n
}

// assertNothingAdmittedAfterTheGateClosed is the admission gate on the real CLI: the agent loops far past the ceiling,
// answered instantly, so it is still calling when the limit line is written and the kill lands. Every request of its after
// the gate closed is turned away at the forwarder, so the ledger records: refused lines naming the budget's rule and reason
// and the same limit, and no model request admitted after the first of them. The gate closes before the limit line is
// recorded, so the first refusal may stand just before the limit line in the ledger. The first-refusal check reads the whole ledger
// and the counts after the limit line count model answers, which a refusal is not, so each holds in either order. The agent here makes one call at a time, so
// the requests that finish after the limit line are the one that was in flight when the gate closed and any the pipeline had
// not yet counted; they are not bounded by how long the kill takes to land, which is what the gate is for. It does not assert
// that a request was turned away: a kill that lands before the agent's next call leaves nothing to refuse.
func assertNothingAdmittedAfterTheGateClosed(t *testing.T, evs []*record.Event, which string) {
	t.Helper()
	refusals := limitRefusals(evs)
	t.Logf("budget %s: %d requests turned away at the gate, %d responses recorded after the limit line", which, len(refusals),
		responsesAfterLimit(evs))
	// The check a reader of the record makes, and the one that holds in every run, refusals or not: no model request
	// carries an arrival time (mono_ns) later than the limit line's. The forwarder stamps a request line with the time the
	// request arrived and the pipeline stamps the limit line when it handles it, both from CLOCK_MONOTONIC (the run's
	// clock and the forwarder's default are the same ledger.SystemClock reading), and the gate closes before the limit line
	// is handed over, so a request arriving after the limit line's stamp was refused at the door. A request admitted earlier
	// can stand after the limit line by position (the limit line jumps the queue through its reserved slot) but not by time.
	if limit := limitLine(t, evs); limit.MonoNS == 0 {
		t.Fatalf("the limit line carries no mono_ns: %+v", limit)
	} else if n := requestsAfter(evs, limit.MonoNS); n != 0 {
		t.Fatalf("%d ssl_request lines carry a mono_ns later than the limit line's (%d): a request arrived after the limit was recorded", n, limit.MonoNS)
	}
	if len(refusals) == 0 {
		return
	}
	first := refusals[0].MonoNS
	for _, e := range refusals {
		var p record.NetPayload
		if err := e.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if e.Rule != "limits."+which || e.Reason == "" || !e.Reason.IsLimit() || e.Authority != record.AuthorityRule || p.Op != "http_request" || e.Attr == nil {
			t.Fatalf("refusal line %+v (payload %+v), want rule limits.%s, a limit-* reason, authority rule, op http_request", e, p, which)
		}
		first = min(first, e.MonoNS)
	}
	if n := requestsAfter(evs, first); n != 0 {
		t.Fatalf("%d model requests were admitted after the gate closed (first refusal at mono %d): they reach the model and spend past the limit", n, first)
	}
}

// limitLine is the run's one limit line.
func limitLine(t *testing.T, evs []*record.Event) *record.Event {
	t.Helper()
	for _, e := range evs {
		if e.Kind == record.KindLimit {
			return e
		}
	}
	t.Fatal("the ledger has no limit line")
	return nil
}

// responsesAfterLimit counts the ssl_response lines that stand after the limit line: model answers recorded once the run
// was known to be over.
func responsesAfterLimit(evs []*record.Event) int {
	n, seen := 0, false
	for _, e := range evs {
		switch {
		case e.Kind == record.KindLimit:
			seen = true
		case seen && e.Kind == record.KindSSLResponse:
			n++
		}
	}
	return n
}

// TestIntegrationRepeatsStopALoopingAgent is the repeat detector on real model traffic: the
// model answers every call with the same tool_use, the forwarder captures each exchange, derive turns
// each response into a decision with the tool and the hash of its input, and limits.repeats: 3 stops the
// run on the third identical decision, with exit 124 and a limit event.
//
// The tool_use ids differ call to call, as a real model's do; R5 compares the tool and the input bytes,
// never the id, so that is no escape from the detector.
func TestIntegrationRepeatsStopALoopingAgent(t *testing.T) {
	agentBin := modelAgentBinary(t)
	host, port, caFile := modelUpstreamAnswering(t,
		`[{"type":"tool_use","id":"toolu_01","name":"read_file","input":{"path":"notes.txt"}}]`, "tool_use")
	f := newFixture(t, modelContract("irepeats", agentBin, host, port, "\n  repeats: 3"))
	// A price table path that does not exist, so the run records exactly one price gap whatever the
	// invoking user has installed in ~/.tego, and the assertion below can count it.
	missing := filepath.Join(t.TempDir(), "no-prices.yaml")
	cfg := writeMachineConfigWith(t, f, "prices: "+missing+"\n")

	code, out, evs, _ := runModelAgent(t, f, cfg, agentBin, caFile)
	lim := assertStoppedBy(t, code, out, evs, record.LimitRepeats)
	assertTheGateTurnedAwayTheLoop(t, evs)
	if lim.Value != 3 || lim.Ceiling != 3 {
		t.Fatalf("limit payload %+v, want repeats 3 at a ceiling of 3", lim)
	}
	// The watcher trips on the decision that crosses and the limit line follows that decision's own line, so exactly
	// three decisions stand before it. That is the product's meaning of repeats: 3, whatever the agent does while the
	// kill lands.
	if n := decisionsBeforeLimit(evs); n != 3 {
		t.Fatalf("%d decisions before the limit line, want 3: the third identical one crossed the ceiling", n)
	}
	var decisions int
	for _, e := range evs {
		if e.Kind != record.KindDecision {
			continue
		}
		var p record.DecisionPayload
		if err := e.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if p.Tool != "read_file" || p.InputHash == "" {
			t.Fatalf("decision %+v, want the looping read_file call with its input hash", p)
		}
		decisions++
	}
	if decisions < 3 {
		t.Fatalf("%d decisions in the ledger, want at least the 3 that crossed the ceiling", decisions)
	}
	// E15 with R32: no table is one gap for the run, not one from the CLI and another from the watcher.
	if n := priceTableGaps(t, evs); n != 1 {
		t.Fatalf("%d price-table gaps, want exactly one", n)
	}
}

// TestIntegrationACostBudgetStopsTheRun: a $25 budget stops a run with exit 124
// and a limit event. The price table makes each captured response cost $14 (40 input tokens at
// $100,000/MTok, 20 output at $500,000/MTok — prices chosen so the arithmetic is exact, not realistic),
// so the second response crosses cost_usd: 25 (R2).
//
// It also checks the own log: the runtime's "budget crossed" line reaches tego.log tagged with the run id,
// which is Deps.Logger wired end to end through the CLI.
func TestIntegrationACostBudgetStopsTheRun(t *testing.T) {
	agentBin := modelAgentBinary(t)
	host, port, caFile := modelUpstream(t)
	f := newFixture(t, modelContract("icost", agentBin, host, port, "\n  cost_usd: 25"))
	pricesDir := t.TempDir()
	// The price table follows the machine config's trust rule: no group-writable directory (umask 002).
	if err := os.Chmod(pricesDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prices := filepath.Join(pricesDir, "prices.yaml")
	table := "version: 1\nmodels:\n  claude-test-1:\n    input_per_mtok: 100000\n    output_per_mtok: 500000\n"
	if err := os.WriteFile(prices, []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := writeMachineConfigWith(t, f, "prices: "+prices+"\n")

	code, out, evs, runID := runModelAgent(t, f, cfg, agentBin, caFile)
	lim := assertStoppedBy(t, code, out, evs, record.LimitCostUSD)
	assertTheGateTurnedAwayTheLoop(t, evs)
	if lim.Ceiling != 25 || lim.Value < 27.99 || lim.Value > 28.01 {
		t.Fatalf("limit payload %+v, want $28 (two responses) over a ceiling of $25", lim)
	}
	if n := priceTableGaps(t, evs); n != 0 {
		t.Fatalf("%d price-table gaps in a run whose table loaded", n)
	}
	assertOwnLogNames(t, f, runID, "run: budget crossed")
}

// priceTableGaps counts the gaps saying the run has no usable price table.
func priceTableGaps(t *testing.T, evs []*record.Event) int {
	t.Helper()
	n := 0
	for _, e := range evs {
		if e.Kind != record.KindGap {
			continue
		}
		var p record.GapPayload
		if err := e.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if p.Why == "no-price-table" || p.Why == "price-table-version-mismatch" {
			n++
		}
	}
	return n
}

// assertOwnLogNames finds a line carrying run=<runID> and msg in the own log of the binary the fixture ran,
// rotated or not: <f.logHome>/.tego/tego.log, where writeMachineConfig points the tegotesthooks build. It
// read the invoking user's real ~/.tego/tego.log once, which every run of this test appended to.
func assertOwnLogNames(t *testing.T, f *fixture, runID, msg string) {
	t.Helper()
	if f.logHome == "" {
		t.Fatal("the fixture has no own-log home: writeMachineConfig was not called")
	}
	var seen []string
	for _, suffix := range []string{"", ".1"} {
		b, err := os.ReadFile(filepath.Join(f.logHome, ".tego", "tego.log"+suffix))
		if err != nil {
			continue
		}
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, "run="+runID) {
				seen = append(seen, l)
				if strings.Contains(l, msg) {
					return
				}
			}
		}
	}
	t.Fatalf("no %q line for run %s in %s/.tego/tego.log; the run's lines there: %q", msg, runID, f.logHome, seen)
}

// TestIntegrationABudgetWindowCarriesAcrossRuns is the restart row (AO-7) on the real CLI and a real kernel: the model-agent answers 60 tokens
// a call, `tokens: 150, window: 24h`. The first run makes two calls (120 tokens, under the ceiling) and ends 0. A
// restart of the same contract, which without a window would make three calls before it crossed 150, is ended at its
// first response (120 + 60 = 180), exit 124, with the gap that says it counted an earlier run; a third start while no run
// is live reads both and is ended at its first response again.
func TestIntegrationABudgetWindowCarriesAcrossRuns(t *testing.T) {
	agentBin := modelAgentBinary(t)
	host, port, caFile := modelUpstream(t)
	f := newFixture(t, modelContract("iwindow", agentBin, host, port, "\n  tokens: 150\n  window: 24h"))
	missing := filepath.Join(t.TempDir(), "no-prices.yaml")
	cfg := writeMachineConfigWith(t, f, "prices: "+missing+"\n")
	start := func(calls int) (int, string, []*record.Event) {
		t.Helper()
		run := exec.Command(tegoBinary(t), "run", filepath.Join(f.dir, "agent.yaml"), "--", agentBin)
		run.Dir = f.dir
		run.Env = append(os.Environ(), "TEGO_CONFIG="+cfg, "SSL_CERT_FILE="+caFile, "MODEL_CALLS="+strconv.Itoa(calls),
			EnvTestLimitKillLag+"="+limitKillLag)
		out, err := run.CombinedOutput()
		dirs := runDirs(t, f.root)
		if len(dirs) == 0 {
			t.Fatalf("no run directory\n%s", out)
		}
		return exitCodeOf(t, err), string(out), events(t, dirs[len(dirs)-1])
	}
	code, out, evs := start(2)
	if code != 0 {
		t.Fatalf("the first run exited %d, want 0 (120 tokens under 150)\n%s", code, out)
	}
	if n := windowGaps(t, evs); n != 0 {
		t.Fatalf("the first run, with nothing before it, wrote %d window-carried gaps", n)
	}
	for i := 2; i <= 3; i++ {
		code, out, evs = start(loopCalls)
		lim := assertStoppedBy(t, code, out, evs, record.LimitTokens)
		assertTheGateTurnedAwayTheLoop(t, evs)
		if lim.Ceiling != 150 || lim.Value < 180 {
			t.Fatalf("run %d: limit %+v, want tokens at 180 or more over 150: the earlier runs were not counted", i, lim)
		}
		if n := responsesBeforeLimit(evs); n > 2 {
			t.Fatalf("run %d: %d responses were recorded before the limit: without the carried spend it would have taken three to cross", i, n)
		}
		if n := windowGaps(t, evs); n != 1 {
			t.Fatalf("run %d wrote %d window-carried gaps, want 1", i, n)
		}
	}
}

// responsesBeforeLimit counts the ssl_response lines that stand before the first limit line in a run's ledger. The
// limit line follows the response that crossed (the watcher trips on that response, on the pipeline's own goroutine), so
// this is the number of responses it took to cross. It is not the number of calls the agent made: the stop is a kill,
// and an agent that loops makes more calls in the time that takes, which the ledger records after the limit line. Counting
// every response would fail a run that was stopped at the right one (seen once in five on a host).
func responsesBeforeLimit(evs []*record.Event) int {
	n := 0
	for _, e := range evs {
		switch e.Kind {
		case record.KindSSLResponse:
			n++
		case record.KindLimit:
			return n
		}
	}
	return n
}

// decisionsBeforeLimit counts the decision lines that stand before the first limit line in a run's ledger.
func decisionsBeforeLimit(evs []*record.Event) int {
	n := 0
	for _, e := range evs {
		switch e.Kind {
		case record.KindDecision:
			n++
		case record.KindLimit:
			return n
		}
	}
	return n
}

// windowGaps counts the gaps what=limits why=window-carried in a run's ledger.
func windowGaps(t *testing.T, evs []*record.Event) int {
	t.Helper()
	n := 0
	for _, e := range evs {
		if e.Kind != record.KindGap {
			continue
		}
		var p record.GapPayload
		if err := e.DecodePayload(&p); err != nil {
			t.Fatal(err)
		}
		if p.What == record.GapLimits && p.Why == GapWindowCarried {
			n++
		}
	}
	return n
}

// TestResponsesBeforeLimitCountsToTheLimitLine: the responses that stand after the limit line are an agent's calls
// while the kill landed, not the ones it took to cross.
func TestResponsesBeforeLimitCountsToTheLimitLine(t *testing.T) {
	ev := func(k record.Kind) *record.Event { return &record.Event{Kind: k} }
	for _, c := range []struct {
		name string
		evs  []*record.Event
		want int
	}{
		{"crossed at the first, two more calls while the kill landed",
			[]*record.Event{ev(record.KindSSLRequest), ev(record.KindSSLResponse), ev(record.KindLimit), ev(record.KindSSLRequest),
				ev(record.KindSSLResponse), ev(record.KindSSLResponse)}, 1},
		{"crossed at the third", []*record.Event{ev(record.KindSSLResponse), ev(record.KindSSLResponse), ev(record.KindSSLResponse),
			ev(record.KindLimit)}, 3},
		{"no limit line: every response", []*record.Event{ev(record.KindSSLResponse), ev(record.KindSSLResponse)}, 2},
	} {
		if got := responsesBeforeLimit(c.evs); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
}

// TestDecisionsBeforeLimitCountsToTheLimitLine: decisions that stand after the limit line are the agent's calls while
// the kill landed.
func TestDecisionsBeforeLimitCountsToTheLimitLine(t *testing.T) {
	ev := func(k record.Kind) *record.Event { return &record.Event{Kind: k} }
	d, l := ev(record.KindDecision), ev(record.KindLimit)
	if got := decisionsBeforeLimit([]*record.Event{d, d, d, l, d, d}); got != 3 {
		t.Errorf("%d, want 3", got)
	}
	if got := decisionsBeforeLimit([]*record.Event{d, d, d, d, l}); got != 4 {
		t.Errorf("%d, want 4", got)
	}
}
