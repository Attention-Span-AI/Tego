// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestHeldReadOfAMissingFileBesideAnAbsentRowIsNotRefused is the same open in a run that holds its reads (ADR 0069),
// which decides the copied name as spelled and answers with the errno of the deputy's walk: it never reaches decideFS.
// A ".." spelling is decided on this loop's walk before the hold, and keeps that verdict where its lexical clean lies
// beside the row and the walk lands under it.
func TestHeldReadOfAMissingFileBesideAnAbsentRowIsNotRefused(t *testing.T) {
	for _, mode := range []agent.RecordMode{agent.RecordSummary, agent.RecordFull} {
		for _, tc := range []struct {
			name, path string // path is beneath the folder the ruleset leaves out
			make       bool   // the file exists by the time of the read
			linkInto   bool   // lnk, beside the row, leads to a folder beneath the row
			refused    bool
		}{
			{name: "beside the row, not there", path: "curlrc"},
			{name: "the row itself, not there", path: "gh/hosts.yml", refused: true},
			{name: "beside the row, made during the run", path: "made", make: true, refused: true},
			{name: "a .. spelling that lands under the row, not there", path: "lnk/../nothing", linkInto: true, refused: true},
		} {
			t.Run(string(mode)+"/"+tc.name, func(t *testing.T) {
				x, _ := heldReadsFixture(t, mode)
				x.f.realWalks = true
				home, err := filepath.EvalSymlinks(t.TempDir())
				if err != nil {
					t.Fatal(err)
				}
				config := filepath.Join(home, ".config")
				row := filepath.Join(config, "gh")
				x.pol.Rules.AbsentDenyRead = []agent.AbsentRow{{Path: row, Resolved: row, At: config}}
				path := config + "/" + tc.path // not filepath.Join, which would clean the ".." away
				if tc.make {
					if err := os.MkdirAll(config, 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
						t.Fatal(err)
					}
				}
				if tc.linkInto {
					if err := os.MkdirAll(filepath.Join(row, "sub"), 0o700); err != nil {
						t.Fatal(err)
					}
					if err := os.Symlink("gh/sub", filepath.Join(config, "lnk")); err != nil {
						t.Fatal(err)
					}
				}
				l, sink, _ := x.loop(t, nil)
				x.openAs(t, l, path, unix.O_RDONLY, 0)
				if x.dep.pins != 1 {
					t.Fatalf("%d pins, want the open held", x.dep.pins)
				}
				lines := sink.all()
				if !tc.refused && mode == agent.RecordSummary {
					if len(lines) != 0 {
						t.Fatalf("%d lines, want none: rule %s %s", len(lines), lines[0].Rule, lines[0].Payload)
					}
					return
				}
				if len(lines) != 1 || lines[0].Kind != record.KindFS {
					t.Fatalf("lines %+v, want one fs line", lines)
				}
				verdict, rule := record.VerdictAllow, ruleUnmatched
				if tc.refused {
					verdict, rule = record.VerdictRefused, "fs.deny_read["+row+"]"
				}
				if got := lines[0]; got.Verdict != verdict || got.Rule != rule {
					t.Errorf("open %s = %s %s, want %s %s", path, got.Verdict, got.Rule, verdict, rule)
				}
				if !tc.make {
					if got := decodeHeldOutcome(t, lines[0]).SyscallRet; got == nil || *got != -int64(unix.ENOENT) {
						t.Errorf("syscall_ret %v, want %d", got, -int64(unix.ENOENT))
					}
				}
			})
		}
	}
}

// TestHeldReadKeepsTheRuleOfWhereItsWalkLanded holds missingHeld to the absent row's own refusal. Under an fs.ask entry
// this loop walks the name before the hold. Here ~/.config was made during the run as a link into a folder with a
// deny_read entry of its own, and the file there is gone by the deputy's walk: the line keeps that folder's refusal,
// though the name as spelled lies beside the absent row and under no other rule.
func TestHeldReadKeepsTheRuleOfWhereItsWalkLanded(t *testing.T) {
	x, _ := heldReadsFixture(t, agent.RecordFull)
	x.f.realWalks = true
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(home, ".config")
	row := filepath.Join(config, "gh")
	x.pol.Rules.AbsentDenyRead = []agent.AbsentRow{{Path: row, Resolved: row, At: config}}
	elsewhere := filepath.Join(x.dir, "asked")
	x.pol.Rules.FSAsk = []agent.FSRule{{Path: elsewhere, Resolved: elsewhere, Kind: agent.FSAsk, Raw: elsewhere}}
	if err := os.Symlink(x.denied, config); err != nil {
		t.Fatal(err)
	}
	x.dep.pinErr = unix.ENOENT
	l, sink, _ := x.loop(t, nil)
	x.openAs(t, l, filepath.Join(config, "key"), unix.O_RDONLY, 0)
	if x.dep.pins != 1 {
		t.Fatalf("%d pins, want the open held", x.dep.pins)
	}
	lines := sink.all()
	if len(lines) != 1 || lines[0].Kind != record.KindFS {
		t.Fatalf("lines %+v, want one fs line", lines)
	}
	if got, rule := lines[0], "fs.deny_read["+x.denied+"]"; got.Verdict != record.VerdictRefused || got.Rule != rule {
		t.Errorf("open %s = %s %s, want refused %s", filepath.Join(config, "key"), got.Verdict, got.Rule, rule)
	}
}

// TestReadOfAMissingFileBesideAnAbsentRowIsNotRefused: with ~/.config missing, the Landlock ruleset leaves that whole
// folder out for the absent row ~/.config/gh, and a plain curl opens ~/.config/curlrc, which is not there. The lookup
// fails with ENOENT, so nothing is refused: the line said "refused by fs.deny_read[~/.config/gh]", and the receipt and
// the dashboard then counted a secret read. A missing file at the row itself keeps its refusal (the agent asked for the
// secret), and a file made beside it is refused by the ruleset and stays so.
func TestReadOfAMissingFileBesideAnAbsentRowIsNotRefused(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	config := filepath.Join(home, ".config")
	row := filepath.Join(config, "gh")
	rule := "fs.deny_read[" + row + "]"
	const pathAddr = 0x10000
	for _, tc := range []struct {
		name, path string
		make       bool // the file exists by the time of the read
		observe    bool
		verdict    record.Verdict
		rule       string
	}{
		{name: "beside the row, not there", path: filepath.Join(config, "curlrc"), verdict: record.VerdictAllow, rule: ruleUnmatched},
		{name: "beside the row, not there, observed", path: filepath.Join(config, "curlrc"), observe: true, verdict: record.VerdictObserved, rule: ruleUnmatched},
		{name: "the row itself, not there", path: filepath.Join(row, "hosts.yml"), verdict: record.VerdictRefused, rule: rule},
		{name: "beside the row, made during the run", path: filepath.Join(config, "made"), make: true, verdict: record.VerdictRefused, rule: rule},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.make {
				if err := os.MkdirAll(config, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(tc.path, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			f := newFake()
			f.realWalks = true
			f.put(pathAddr, cstr(tc.path))
			pol := testPolicy(nil, nil, nil)
			pol.Rules = &agent.RuleTable{
				Tier: backend.TierLandlock, Contract: &agent.Contract{}, Record: agent.RecordFull,
				AbsentDenyRead: []agent.AbsentRow{{Path: row, Resolved: row, At: config}},
			}
			pol.Observe = tc.observe
			l, sink := newTestLoop(t, f, pol)
			l.handle(notifFor(nrFor(t, "openat"), os.Getpid(), argCWD, pathAddr, uint64(unix.O_RDONLY)))
			var got *record.Event
			for _, ev := range sink.all() {
				if ev.Kind == record.KindRefused && tc.verdict != record.VerdictRefused {
					t.Errorf("a refused line for %s: rule %s", tc.path, ev.Rule)
				}
				if ev.Kind == record.KindFS {
					got = ev
				}
			}
			if got == nil {
				t.Fatalf("no fs line for %s: %+v", tc.path, sink.all())
			}
			if got.Verdict != tc.verdict || got.Rule != tc.rule {
				t.Errorf("open %s = %s %s, want %s %s", tc.path, got.Verdict, got.Rule, tc.verdict, tc.rule)
			}
		})
	}
}
