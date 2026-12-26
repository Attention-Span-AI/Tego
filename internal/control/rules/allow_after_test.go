// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// "Always allow" of a read is offered only where the file's own reading and the compiled rules both say the read goes
// ahead once the entry is gone. A refusal the compiled rules keep (a profile's entry the file does not spell) stops it,
// where the file's own reading, which cannot see the profile, would have offered it.
func TestAlwaysAllowIsNotOfferedWhereTheCompiledRulesStillRefuseTheRead(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	profiles := filepath.Join(f.dir, "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	f.s.Machine.Profiles.Value = profiles
	token := filepath.Join(f.proj, "docs", "token")
	writeFile(t, token, "x")
	writeFile(t, filepath.Join(profiles, "vault.yaml"), "version: 0\nname: vault\nfs:\n  deny_read: ["+token+"]\n")
	allow := func(t *testing.T, body string) *ActPlan {
		t.Helper()
		writeFile(t, f.contract, directionHead+body)
		f.ref(t, f.contract)
		p, err := f.s.ActOn(t.Context(), ActReq{Run: runA, Seq: 1, Action: "allow", Scope: Scope{Level: 1}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	t.Run("a profile's refusal beneath the entry stays", func(t *testing.T) {
		p := allow(t, "extends: vault\nfs:\n  ask_read: [./docs/]\n")
		if p.PickErr == "" || p.Diff != "" || p.Ack != "" || p.Direction != "" {
			t.Fatalf("an allow the compiled rules do not make was proposed: err %q, diff %q, ack %q, direction %q", p.PickErr, p.Diff, p.Ack, p.Direction)
		}
		for _, want := range []string{"still refuse", token, "fs.deny_read[" + token + "]"} {
			if !strings.Contains(p.PickErr, want) {
				t.Errorf("the plan says %q, missing %q", p.PickErr, want)
			}
		}
	})

	t.Run("nothing else stands in the way", func(t *testing.T) {
		p := allow(t, "fs:\n  ask_read: [./docs/]\n")
		if p.PickErr != "" || p.Diff == "" || p.Ack == "" {
			t.Fatalf("the allow the compiled rules make was not proposed: err %q, diff %q, ack %q", p.PickErr, p.Diff, p.Ack)
		}
		for _, r := range p.Review {
			if strings.Contains(r, "not read") {
				t.Errorf("a read the rows could say says it was not read: %q", r)
			}
		}
	})
}

// How the compiled answer at the places an allow must open is read: only Allows at every place lets it through, a refusal
// or a question stops it, and a side that is not known leaves the file's reading and says so.
func TestTheCompiledAnswerAtTheEventsPlacesDecidesAnAlwaysAllow(t *testing.T) {
	read := func(before, after agentdiff.Side, at string) agentdiff.EntryFact {
		return agentdiff.EntryFact{Op: agentdiff.OpRead, At: at, Before: before, After: after}
	}
	allows := agentdiff.Side{Verdict: agentdiff.Allows}
	for _, c := range []struct {
		name   string
		facts  []agentdiff.EntryFact
		stop   string
		unread string
	}{
		{"every place allowed", []agentdiff.EntryFact{read(allows, allows, "/p/a"), read(allows, allows, "/p/a/b")}, "", ""},
		{"the event's file still refused", []agentdiff.EntryFact{read(allows, allows, "/p/a"), read(allows, agentdiff.Side{Verdict: agentdiff.Refuses, By: "fs.deny_read[./a/b]"}, "/p/a/b")}, "still refuse reading /p/a/b", ""},
		{"a question stays", []agentdiff.EntryFact{read(allows, agentdiff.Side{Verdict: agentdiff.Asks, By: "fs.ask_read[./a/]"}, "/p/a")}, "still ask before reading /p/a", ""},
		{"a place not known", []agentdiff.EntryFact{read(allows, allows, "/p/a"), read(allows, agentdiff.Side{Verdict: agentdiff.Unknown, Why: agentdiff.TierUnknownWhy}, "/p/a/b")}, "", agentdiff.TierUnknownWhy},
		{"a refusal beside a place not known stops it", []agentdiff.EntryFact{read(allows, agentdiff.Side{Verdict: agentdiff.Unknown, Why: "x"}, "/p/a"), read(allows, agentdiff.Side{Verdict: agentdiff.Refuses}, "/p/a/b")}, "still refuse reading /p/a/b", ""},
		{"no answer", nil, "", "the compiled rules were not asked"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stop, unread := allowAfter(c.facts, []agentdiff.Place{{Op: agentdiff.OpRead, At: "/p/a"}, {Op: agentdiff.OpRead, At: "/p/a/b"}}, "the compiled rules were not asked")
			if !strings.Contains(stop, c.stop) || (c.stop == "") != (stop == "") || !strings.Contains(unread, c.unread) || (c.unread == "") != (unread == "") {
				t.Fatalf("stop %q, unread %q, want stop %q, unread %q", stop, unread, c.stop, c.unread)
			}
		})
	}
}
