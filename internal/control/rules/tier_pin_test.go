// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"strings"
	"testing"
)

// A live block is dropped as "the new rules refuse it anyway" only on facts read at the tier the live run runs at. A free
// edit that pins another tier than the run's compiles the text at that tier, so its facts are another tier's: the block
// is offered, though the same edit at the run's own tier drops it.
func TestAFactReadAtTheTierTheTextPinsDropsNoBlockOfARunAtAnotherTier(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.live[runA2] = true
	const head = "version: 0\nname: tester\ncommand: [sh]\n"
	writeFile(t, f.contract, head+"tier: landlock\nexec:\n  allow: [sh, ls, /usr/bin/ls]\n")
	c := f.ref(t, f.contract)
	for _, tc := range []struct {
		pin     string
		dropped bool
	}{{"landlock", true}, {"cgroup", false}} {
		t.Run("pin "+tc.pin, func(t *testing.T) {
			p, err := f.s.PlanRaw(t.Context(), RawReq{Ref: c.Ref, Base: c.Base,
				Text: []byte(head + "tier: " + tc.pin + "\nexec:\n  allow: [sh, /usr/bin/ls]\n"), AlsoNow: []string{runA2}})
			if err != nil || p.Err != "" || !p.compared {
				t.Fatalf("plan: err %v %q compared %v", err, p.Err, p.compared)
			}
			if len(p.facts) == 0 {
				t.Fatal("no facts were read: the case proves nothing")
			}
			var why string
			offered := false
			for _, o := range p.Now {
				offered = offered || o.Block != ""
				why += o.Why
			}
			if offered == tc.dropped || tc.dropped && !strings.Contains(why, "still allows that program") {
				t.Errorf("pin %s: block offered %v, want dropped %v; options %+v", tc.pin, offered, tc.dropped, p.Now)
			}
		})
	}
}
