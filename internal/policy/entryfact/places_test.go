// SPDX-License-Identifier: AGPL-3.0-only

package entryfact

import (
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// A caller that does not say the table is compiled at the run's own tier gets Unknown for every place, whatever the
// rows say: the verdict is the core's at one level, and the run may have another.
func TestAPlaceIsReadOnlyWhereTheCallerSaysTheTierIsTheRuns(t *testing.T) {
	w := newWorld(t)
	rt := w.compile(t, "landlock", head)
	for _, p := range []struct {
		op agentdiff.Op
		at string
	}{{agentdiff.OpWrite, w.at("out/f")}, {agentdiff.OpRead, w.at("out/f")}, {agentdiff.OpConnect, "192.0.2.1:443"}} {
		own := SideAt(rt, p.op, p.at, true)
		if own.Verdict == agentdiff.Unknown {
			t.Fatalf("%s %s at the run's own tier reads Unknown (%s), so this test proves nothing", p.op, p.at, own.Why)
		}
		got := SideAt(rt, p.op, p.at, false)
		if got.Verdict != agentdiff.Unknown || got.Why != agentdiff.TierUnknownWhy {
			t.Errorf("%s %s with a tier that is not the run's: %+v, want Unknown %q", p.op, p.at, got, agentdiff.TierUnknownWhy)
		}
	}
}

// Places answers each probe in both tables, with the tier flag of each side, and a nil table is Unknown on its side.
func TestPlacesAreReadInBothTablesWithTheTierOfEachSide(t *testing.T) {
	w := newWorld(t)
	before, after := w.compile(t, "landlock", ""), w.compile(t, "landlock", head)
	at := w.at("out/f")
	got := Places(before, after, []agentdiff.Place{{Op: agentdiff.OpWrite, At: at}}, both)
	if len(got) != 1 || got[0].At != at || got[0].Op != agentdiff.OpWrite || got[0].Entry != (agentdiff.Entry{}) ||
		got[0].Before.Verdict != agentdiff.Refuses || got[0].After.Verdict != agentdiff.Allows {
		t.Fatalf("a probe: %+v, want refuses -> allows at %s", got, at)
	}
	got = Places(before, after, []agentdiff.Place{{Op: agentdiff.OpWrite, At: at}}, OwnTier{Before: true})
	if got[0].Before.Verdict != agentdiff.Refuses || got[0].After.Verdict != agentdiff.Unknown || got[0].After.Why != agentdiff.TierUnknownWhy {
		t.Fatalf("the after table is not the run's own tier: %+v", got[0])
	}
	got = Places(nil, after, []agentdiff.Place{{Op: agentdiff.OpWrite, At: at}}, both)
	if got[0].Before.Verdict != agentdiff.Unknown || got[0].After.Verdict != agentdiff.Allows {
		t.Fatalf("a text before that did not compile: %+v", got[0])
	}
}
