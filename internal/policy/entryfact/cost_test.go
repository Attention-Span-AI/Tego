// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"strconv"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// worstRequest is the most one preview reads: MaxEntries fs.ask entries of maxPlaces places each (rows spelled alike),
// in a table that holds its reads, so that every asked write reaches the advisory tables and the held-read index.
func worstRequest(t *testing.T, w *world) (rt *agent.RuleTable, entries []agentdiff.Entry) {
	t.Helper()
	rt = w.compile(t, "landlock", head+"  ask: [./askme/]\n  reads: held\n")
	for e := 0; e < MaxEntries; e++ {
		raw := "./askme/e" + strconv.Itoa(e) + "/"
		for p := 0; p < maxPlaces; p++ {
			rt.FSAsk = append(rt.FSAsk, agent.FSRule{Kind: agent.FSAsk, Path: w.at("askme") + "/e" + strconv.Itoa(e) + "/p" + strconv.Itoa(p), Raw: raw})
		}
		entries = append(entries, agentdiff.Entry{Key: "fs.ask", Spelling: raw})
	}
	return rt, entries
}

// The cost of a request is held by counts: what a table is read from is built once for the table, and the core is
// asked once for each place and side, never more.
func TestTheWorstRequestBuildsWhatItReadsOncePerTableAndAsksTheCoreOncePerPlace(t *testing.T) {
	w := newWorld(t)
	oldRT, entries := worstRequest(t, w)
	newRT, _ := worstRequest(t, w)
	old, now := newReader(oldRT, true), newReader(newRT, true)
	facts := readFacts(old, now, entries)
	if want := MaxEntries * maxPlaces; len(facts) != want {
		t.Fatalf("%d facts, want %d: the request did not take the worst shape", len(facts), want)
	}
	for _, f := range facts {
		if f.After.Verdict != agentdiff.Unknown || f.After.Why == "" || f.After.Why == tierUnknown {
			t.Fatalf("a fact that does not reach the held-read index: %+v", f)
		}
	}
	for name, r := range map[string]*reader{"before": old, "after": now} {
		if r.evaluators != 1 || r.advisories != 1 || r.helds != 1 {
			t.Errorf("%s: evaluators %d, advisory tables %d, held-read indexes %d, want one of each", name, r.evaluators, r.advisories, r.helds)
		}
		if limit := MaxEntries * maxPlaces; r.evaluations != limit {
			t.Errorf("%s: %d core evaluations, want at most entries x places = %d (once for each place)", name, r.evaluations, limit)
		}
	}
}
