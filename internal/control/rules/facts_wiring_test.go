// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/draftcompile"
)

// A helper that has no time to read the facts (FactsWithin below zero) leaves a plan that is neither blank nor blocked: the
// comparison, its direction and its acknowledgement are the same as with the facts, every sentence is the file's words
// and says why, and "Always allow" is still offered with the line that says it rests on the file's reading alone. This
// joins the two halves of the stated limit: the helper that gives no facts, and the page that is made from its answer.
func TestAHelperThatHasNoTimeToReadTheFactsLeavesAPlanTheComparisonsOwn(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.live[runA2] = true
	c := f.ref(t, f.contract)
	edit := ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []Edit{{"remove", "exec.allow", "ls"}, {"add", "exec.allow", "git"}}}
	timely, err := f.s.PlanChange(t.Context(), edit)
	if err != nil || timely.Err != "" || !timely.compared || len(timely.facts) == 0 || timely.factsUnread != "" {
		t.Fatalf("with time: %v %q compared %v facts %d unread %q", err, timely.Err, timely.compared, len(timely.facts), timely.factsUnread)
	}
	f.s.factsWithin = -1
	late, err := f.s.PlanChange(t.Context(), edit)
	if err != nil || late.Err != "" || !late.compared {
		t.Fatalf("without time: %v %q compared %v", err, late.Err, late.compared)
	}
	if late.Direction != timely.Direction || late.NeedsAck != timely.NeedsAck || !late.NeedsAck || len(late.facts) != 0 || late.factsUnread != draftcompile.FactsUnreadWhy {
		t.Errorf("the plan is not the comparison's: direction %q (%q), ack %v (%v), %d facts, unread %q",
			late.Direction, timely.Direction, late.NeedsAck, timely.NeedsAck, len(late.facts), late.factsUnread)
	}
	if len(late.Sentences) != len(timely.Sentences) || len(late.Sentences) == 0 {
		t.Fatalf("the page is blank or short: %+v", late.Sentences)
	}
	for i, s := range late.Sentences {
		if s.Note != unreadNote+draftcompile.FactsUnreadWhy || timely.Sentences[i].Note != "" {
			t.Errorf("sentence %d: note %q (with time: %q)", i, s.Note, timely.Sentences[i].Note)
		}
	}

	raw, err := f.s.PlanRaw(t.Context(), RawReq{Ref: c.Ref, Base: c.Base, Text: []byte(strings.Replace(string(f.text(t)), "ls]", "ls, git]", 1))})
	if err != nil || raw.Err != "" || !raw.compared || !raw.NeedsAck || raw.factsUnread != draftcompile.FactsUnreadWhy {
		t.Errorf("a free edit: %v %q compared %v ack %v unread %q", err, raw.Err, raw.compared, raw.NeedsAck, raw.factsUnread)
	}
}

// The Review line that tells a person an "Always allow" rests on the file's reading: present where the rows could not be
// read, and absent (with the allow still offered) where they could.
func TestAnAlwaysAllowSaysItRestsOnTheFilesReadingWhereTheRowsCouldNotBeRead(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	writeFile(t, f.contract, directionHead+"fs:\n  ask_read: [./docs/]\n")
	f.ref(t, f.contract)
	allow := func() *ActPlan {
		p, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1, Action: "allow", Scope: Scope{Level: 1}})
		if err != nil || p.PickErr != "" || p.Diff == "" || p.Ack == "" {
			t.Fatalf("the allow was not offered: %v %+v", err, p)
		}
		return p
	}
	line := func(p *ActPlan) string {
		for _, r := range p.Review {
			if strings.Contains(r, "could not read the compiled rules for this read") {
				return r
			}
		}
		return ""
	}
	if got := line(allow()); got != "" {
		t.Errorf("a read the rows could say carries the line: %q", got)
	}
	f.s.factsWithin = -1
	got := line(allow())
	if !strings.Contains(got, draftcompile.FactsUnreadWhy) || !strings.Contains(got, "the file's own reading") {
		t.Errorf("the line is %q, want it to give the reason and say the allow rests on the file's reading", got)
	}
}

// Through the production wiring (the plan of a structured edit, of a free edit and of a saved change that is applied
// later): where the file names a covering entry but the rows refuse the removed folder, the live block is offered.
func TestTheWiringOffersABlockWhereTheRowsRefuseTheRemovedFolderTheCoveringEntryStillCovers(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.live[runA2] = true
	if err := os.MkdirAll(filepath.Join(f.proj, "out", "sub", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	const head = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\nexec:\n  allow: [sh]\n"
	block := "write:" + filepath.Join(f.proj, "out", "sub", "x")
	for _, tc := range []struct {
		name, body string
		offered    bool
	}{
		{"the deny that stays beneath refuses the folder", "fs:\n  write: [./out/, ./out/sub/x/]\n  deny_write: [./out/sub/]\n", true},
		{"nothing refuses it: the covering entry allows it", "fs:\n  write: [./out/, ./out/sub/x/]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, f.contract, head+tc.body)
			c := f.ref(t, f.contract)
			offered := func(opts []NowOption) bool {
				return slices.ContainsFunc(opts, func(o NowOption) bool { return o.Block == block })
			}
			structured := ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []Edit{{"remove", "fs.write", "./out/sub/x/"}}, AlsoNow: []string{runA2}}
			p, err := f.s.PlanChange(t.Context(), structured)
			if err != nil || p.Err != "" || offered(p.Now) != tc.offered {
				t.Errorf("a structured edit: %v %q offered %v want %v: %+v", err, p.Err, offered(p.Now), tc.offered, p.Now)
			}
			raw, err := f.s.PlanRaw(t.Context(), RawReq{Ref: c.Ref, Base: c.Base, AlsoNow: []string{runA2},
				Text: []byte(head + strings.Replace(tc.body, "./out/, ./out/sub/x/", "./out/", 1))})
			if err != nil || raw.Err != "" || offered(raw.Now) != tc.offered {
				t.Errorf("a free edit: %v %q offered %v want %v: %+v", err, raw.Err, offered(raw.Now), tc.offered, raw.Now)
			}
			later := structured
			later.AlsoNow = nil // saved without placing the block: it is offered when the change is applied later
			a, err := f.applyReviewed(t, t.Context(), later)
			if err != nil || a.ID == "" {
				t.Fatalf("apply: %+v %v", a, err)
			}
			pend := f.s.PendingOn(t.Context(), runA2, []string{a.ID})[a.ID]
			if offered(pend.Options) != tc.offered {
				t.Errorf("a saved change applied later: offered %v want %v: %+v", offered(pend.Options), tc.offered, pend.Options)
			}
		})
	}
}
