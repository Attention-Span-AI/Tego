// SPDX-License-Identifier: AGPL-3.0-only

package draftcompile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// factsRequest is a comparison of two texts in a project folder, asking about the entries.
func factsRequest(t *testing.T, tier, before, after string, entries ...agentdiff.Entry) Request {
	t.Helper()
	root := t.TempDir()
	project := filepath.Join(root, "project")
	for _, d := range []string{"out", "secret"} {
		if err := os.MkdirAll(filepath.Join(project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	m := config.Builtin()
	m.Home = root
	return Request{
		Machine: m, Compare: true, Entries: entries, FactsWithin: testutil.TimeLeft(t), Before: []byte(before), Text: []byte(after),
		Context: nextrun.Context{Contract: filepath.Join(project, "agent.yaml"), Cwd: project, Home: root, PATH: "/usr/bin:/bin", Tier: tier},
	}
}

const (
	factsHead   = "version: 0\nname: t\ncommand: [sh]\n"
	factsPinned = factsHead + "tier: landlock\nfs:\n  write: [./out/]\n"
	factsAuto   = factsHead + "fs:\n  write: [./out/]\n"
)

var factsEntry = agentdiff.Entry{Key: "fs.deny_read", Spelling: "./secret/"}

func TestFactsAreGivenOnlyAtTheTierTheRunWillHave(t *testing.T) {
	for _, c := range []struct {
		name, tier, before, after string
		known                     bool
	}{
		{"an auto contract that never ran", "", factsAuto, factsAuto + "  deny_read: [./secret/]\n", false},
		{"an auto contract of a run at landlock", "landlock", factsAuto, factsAuto + "  deny_read: [./secret/]\n", true},
		{"a text that pins landlock, no run", "", factsPinned, factsPinned + "  deny_read: [./secret/]\n", true},
		{"a text that pins another tier than the run's: the next run gets the one it pins", "landlock", factsHead + "tier: cgroup\nfs:\n  write: [./out/]\n", factsHead + "tier: cgroup\nfs:\n  write: [./out/]\n  deny_read: [./secret/]\n", true},
		{"an edit that drops the pin of the run's own tier keeps the run's tier", "cgroup", factsHead + "tier: cgroup\nfs:\n  write: [./out/]\n", factsAuto + "  deny_read: [./secret/]\n", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := compile(factsRequest(t, c.tier, c.before, c.after, factsEntry))
			if r.Error != "" {
				t.Fatal(r.Error)
			}
			if len(r.Facts) != 1 {
				t.Fatalf("facts: %+v", r.Facts)
			}
			for side, s := range map[string]agentdiff.Side{"before": r.Facts[0].Before, "after": r.Facts[0].After} {
				if got := s.Verdict != agentdiff.Unknown; got != c.known {
					t.Errorf("%s: %+v, known = %v, want %v", side, s, got, c.known)
				}
				if !c.known && !strings.Contains(s.Why, "level of the next run") {
					t.Errorf("%s says %q, not that the level of the next run is not known", side, s.Why)
				}
			}
		})
	}
}

func TestARequestForMoreEntriesThanAPreviewReadsIsRefusedNotCut(t *testing.T) {
	entries := make([]agentdiff.Entry, 0, MaxEntries+1)
	for len(entries) < MaxEntries {
		entries = append(entries, factsEntry)
	}
	if r := compile(factsRequest(t, "landlock", factsPinned, factsPinned, entries...)); r.Error != "" || len(r.Facts) != MaxEntries {
		t.Fatalf("the most a preview reads: error %q, %d facts", r.Error, len(r.Facts))
	}
	r := compile(factsRequest(t, "landlock", factsPinned, factsPinned, append(entries, factsEntry)...))
	if !strings.Contains(r.Error, "more than the 64") || len(r.Facts) != 0 {
		t.Errorf("one entry over: error %q, %d facts", r.Error, len(r.Facts))
	}
}

func TestTheParentKeepsNoMoreOfTheChildsAnswerThanAResultHolds(t *testing.T) {
	o := &childOutput{ready: make(chan struct{})}
	chunk := make([]byte, 1<<20)
	var err error
	for i := 0; i <= maxChildOutput>>20 && err == nil; i++ {
		_, err = o.Write(chunk)
	}
	if err == nil {
		t.Fatalf("the child wrote %d bytes and the parent kept them all", len(o.bytes()))
	}
	if len(o.bytes()) > maxChildOutput {
		t.Errorf("the parent holds %d bytes, over the %d it keeps", len(o.bytes()), maxChildOutput)
	}
}

// A place is asked as an entry is: in both tables, at the tier the run will have, and a request for too many is
// refused, not cut.
func TestAPlaceIsProbedInBothTablesAtTheTierTheRunWillHave(t *testing.T) {
	probe := func(r Request, at string) Request {
		r.Places = []agentdiff.Place{{Op: agentdiff.OpRead, At: at}}
		return r
	}
	for _, c := range []struct {
		name, tier string
		known      bool
	}{{"a run at landlock", "landlock", true}, {"no run, no pin", "", false}} {
		t.Run(c.name, func(t *testing.T) {
			req := factsRequest(t, c.tier, factsAuto, factsAuto+"  deny_read: [./secret/]\n")
			r := compile(probe(req, filepath.Join(filepath.Dir(req.Context.Contract), "secret", "f")))
			if r.Error != "" || len(r.PlaceFacts) != 1 {
				t.Fatalf("error %q, place facts %+v", r.Error, r.PlaceFacts)
			}
			f := r.PlaceFacts[0]
			if f.Entry != (agentdiff.Entry{}) || f.Op != agentdiff.OpRead {
				t.Errorf("a probe names no entry: %+v", f)
			}
			if c.known && (f.Before.Verdict != agentdiff.Allows || f.After.Verdict != agentdiff.Refuses) {
				t.Errorf("the place: %+v, want allows -> refuses", f)
			}
			if !c.known && (f.Before.Verdict != agentdiff.Unknown || f.After.Verdict != agentdiff.Unknown || f.After.Why != agentdiff.TierUnknownWhy) {
				t.Errorf("the place at a tier the run may not have: %+v", f)
			}
		})
	}
	req := factsRequest(t, "landlock", factsPinned, factsPinned)
	req.Places = make([]agentdiff.Place, MaxEntries+1)
	if r := compile(req); !strings.Contains(r.Error, "more than the 64") || len(r.PlaceFacts) != 0 {
		t.Errorf("one place over: error %q, %d facts", r.Error, len(r.PlaceFacts))
	}
}
