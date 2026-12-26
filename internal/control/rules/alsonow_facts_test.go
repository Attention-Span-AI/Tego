// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// A live block is dropped as "refused by the new rules anyway" only where the file's own reading names another entry
// that still allows it AND the compiled rules say that entry's place is allowed once the change is made: each of the
// three tests has the four cells of that pair, and a fact never takes a block away the file's reading offers (C1).
func TestALiveBlockIsDroppedOnlyWhereTheFileAndTheCompiledRulesBothSayAnotherEntryAllowsIt(t *testing.T) {
	cases := []struct {
		name       string
		change     rule.Change
		covered    map[string][]string // the file's reading names another entry
		notCovered map[string][]string // it does not
		askedKey   string              // the list of the entry the text names
		askedEntry string
		block      string
	}{
		{"a program", rule.Change{Remove: true, Key: "exec.allow", Entry: "python3"},
			map[string][]string{"exec.allow": {"/usr/bin/python3"}}, map[string][]string{"exec.allow": {"ruby"}}, "exec.allow", "/usr/bin/python3", "exec:python3"},
		{"a destination an allow entry admits", rule.Change{Remove: true, Key: "net.allow", Entry: "img.cdn.example.net:443"},
			map[string][]string{"net.allow": {"*.cdn.example.net"}}, map[string][]string{"net.allow": {"other.example.net"}}, "net.allow", "*.cdn.example.net", "net:img.cdn.example.net:443"},
		{"a destination an ask entry admits", rule.Change{Remove: true, Key: "net.allow", Entry: "pypi.org:443"},
			map[string][]string{"net.ask": {"pypi.org"}}, map[string][]string{"net.ask": {"other.org"}}, "net.ask", "pypi.org", "net:pypi.org:443"},
		{"a folder a write entry covers", rule.Change{Remove: true, Key: "fs.write", Entry: "./tmp/"},
			map[string][]string{"fs.write": {"./"}}, map[string][]string{"fs.write": {"./src/"}}, "fs.write", "./", "write:/p/proj/tmp"},
		{"a folder an ask scope covers", rule.Change{Remove: true, Key: "fs.ask", Entry: "./held/"},
			map[string][]string{"fs.ask": {"./held/sub/"}}, map[string][]string{"fs.ask": {"./other/"}}, "fs.ask", "./held/sub/", "write:/p/proj/held"},
	}
	for _, c := range cases {
		for _, textCovers := range []bool{true, false} {
			for _, factAllows := range []bool{true, false} {
				name := c.name + map[bool]string{true: ", the file names another entry", false: ", the file names none"}[textCovers] +
					map[bool]string{true: ", the rules allow it", false: ", the rules do not (or cannot say)"}[factAllows]
				t.Run(name, func(t *testing.T) {
					rest := c.notCovered
					if textCovers {
						rest = c.covered
					}
					var asked []string
					still := func(key, entry string) bool { asked = append(asked, key+"["+entry+"]"); return factAllows }
					k, v, why := blockOf(c.change, "/p/proj", "/h", rest, still)
					dropped := textCovers && factAllows
					if got := string(k) + ":" + v; dropped == (k != "") || (k != "" && got != c.block) {
						t.Fatalf("block %q (%q): dropped = %v, want %v (the file's reading names another entry: %v, the compiled rules allow: %v)",
							got, why, k == "", dropped, textCovers, factAllows)
					}
					// The covering entry first, and where the rules allow it the removed entry's own place too.
					want := []string{c.askedKey + "[" + c.askedEntry + "]"}
					if factAllows {
						want = append(want, c.change.Key+"["+c.change.Entry+"]")
					}
					if !textCovers {
						want = nil
					}
					if !slices.Equal(asked, want) {
						t.Errorf("the compiled rules were asked about %v, want %v", asked, want)
					}
				})
			}
		}
	}
}

// A command entry (an exec.allow entry with words) is decided by its arguments, which the compiled rows give no place
// for: no fact can say it allows what the removed program did, so the block is offered whatever the rows are asked.
func TestACommandEntryNeverDropsALiveBlock(t *testing.T) {
	yes := func(string, string) bool { return true }
	k, _, why := blockOf(rule.Change{Remove: true, Key: "exec.allow", Entry: "git"}, "/p/proj", "/h", map[string][]string{"exec.allow": {"git push"}}, yes)
	if k == "" || why != "" {
		t.Fatalf("block %q (%q): want it offered, the entry with words allowing only part of what the program did", k, why)
	}
}

// The block of a removed entry is dropped only where the rows also allow the removed entry's own place: the entry the file
// names as covering it may be allowed while a refusal that stays beneath it refuses the removed place.
func TestABlockIsDroppedOnlyWhereTheRemovedEntrysOwnPlaceIsAllowedToo(t *testing.T) {
	rest := map[string][]string{"exec.allow": {"/usr/bin/ls"}}
	for _, tc := range []struct {
		name         string
		removedAllow bool
		dropped      bool
	}{{"the removed entry's place is allowed after", true, true}, {"the removed entry's place is refused after", false, false}} {
		t.Run(tc.name, func(t *testing.T) {
			still := func(key, entry string) bool { return entry == "/usr/bin/ls" || tc.removedAllow }
			k, _, why := blockOf(rule.Change{Remove: true, Key: "exec.allow", Entry: "ls"}, "/p/proj", "/h", rest, still)
			if (k == "") != tc.dropped || (why != "") != tc.dropped {
				t.Errorf("block %q (%q), want dropped %v", k, why, tc.dropped)
			}
		})
	}
}

// Through a real compile: a covering write entry is allowed after, but a deny_write that stays beneath it refuses the
// removed folder, so the live block of the removed folder is offered; without the deny it is dropped.
func TestAWriteBlockIsOfferedWhereADenyBeneathACoveringEntryStillRefusesTheRemovedFolder(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.live[runA2] = true
	if err := os.MkdirAll(filepath.Join(f.proj, "out", "sub", "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	const head = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\nexec:\n  allow: [sh]\n"
	for _, tc := range []struct {
		name, body string
		offered    bool
	}{
		{"a deny beneath the covering entry stays", "fs:\n  write: [./out/, ./out/sub/x/]\n  deny_write: [./out/sub/]\n", true},
		{"nothing beneath it", "fs:\n  write: [./out/, ./out/sub/x/]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFile(t, f.contract, head+tc.body)
			c := f.ref(t, f.contract)
			p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []Edit{{"remove", "fs.write", "./out/sub/x/"}}, AlsoNow: []string{runA2}})
			if err != nil || p.Err != "" || len(p.Now) != 1 {
				t.Fatalf("plan: %v %q %+v", err, p.Err, p.Now)
			}
			if got := p.Now[0].Block != ""; got != tc.offered {
				t.Errorf("block offered %v, want %v: %+v", got, tc.offered, p.Now[0])
			}
		})
	}
}

// Through a real compile: the entry the file names as still allowing the program is read in the table after the change,
// and the live block is dropped where that table allows it.
func TestThePreviewReadsTheEntryThatStillAllowsAProgramInTheTableAfter(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.live[runA2] = true
	plan := func(execAllow string) *ChangePlan {
		t.Helper()
		writeFile(t, f.contract, "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\nexec:\n  allow: "+execAllow+"\n")
		ref := f.ref(t, f.contract)
		p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: ref.Ref, Base: ref.Base, Edits: []Edit{{"remove", "exec.allow", "ls"}}})
		if err != nil || p.Err != "" {
			t.Fatalf("%v %q", err, p.Err)
		}
		return p
	}
	// "ls" and "/usr/bin/ls" are one grant: the program is still allowed after, so no block is offered.
	p := plan("[sh, ls, /usr/bin/ls]")
	if len(p.Now) != 1 || p.Now[0].OK || p.Now[0].Block != "" || p.Now[0].Why != "another exec.allow entry (/usr/bin/ls) still allows that program" {
		t.Fatalf("the option: %+v", p.Now)
	}
	// Nothing else names it: the block is offered. env stays, so where the core tools are one program file (Ubuntu 25.10
	// and later) that file keeps its name rule and the change only narrows; taking the file's last tool away drops the
	// rule too, which the comparison cannot order, and no block is offered for a change it cannot order.
	p = plan("[sh, env, ls]")
	if len(p.Now) != 1 || !p.Now[0].OK || p.Now[0].Block != "exec:ls" {
		t.Fatalf("the option: %+v", p.Now)
	}
}

// A fact is read at the level the run will have: a live run at another level than the one the preview compiled at gets
// no answer, so no block of it is dropped by one (C3).
func TestAFactDropsNoBlockOfARunAtAnotherLevel(t *testing.T) {
	t.Parallel()
	f := newFixture(t) // runA2 started at landlock
	entry := agentdiff.Entry{Key: "exec.allow", Spelling: "/usr/bin/ls"}
	facts := []agentdiff.EntryFact{{Entry: entry, Op: agentdiff.OpRun, At: "/usr/bin/ls",
		Before: agentdiff.Side{Verdict: agentdiff.Allows}, After: agentdiff.Side{Verdict: agentdiff.Allows}}}
	for _, c := range []struct {
		name     string
		compared bool
		tier     string
		facts    []agentdiff.EntryFact
		want     bool
	}{
		{"the run's own level, the rows allow", true, "landlock", facts, true},
		{"another level", true, "cgroup", facts, false},
		{"no level compiled at", true, "", facts, false},
		{"nothing compared", false, "landlock", facts, false},
		{"no fact for the entry", true, "landlock", nil, false},
		{"a place the rows refuse", true, "landlock", []agentdiff.EntryFact{{Entry: entry, Op: agentdiff.OpRun, At: "/usr/bin/ls",
			After: agentdiff.Side{Verdict: agentdiff.Refuses}}}, false},
		{"a place the rows cannot say", true, "landlock", []agentdiff.EntryFact{{Entry: entry, Op: agentdiff.OpRun, At: "/usr/bin/ls",
			After: agentdiff.Side{Verdict: agentdiff.Unknown, Why: agentdiff.TierUnknownWhy}}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &ChangePlan{compared: c.compared, facts: c.facts, afterTier: c.tier}
			allowed := p.allowedAfterFor(f.s)
			if got := allowed != nil && allowed(runA2, "exec.allow", "/usr/bin/ls"); got != c.want {
				t.Errorf("allowed = %v, want %v", got, c.want)
			}
		})
	}
}
