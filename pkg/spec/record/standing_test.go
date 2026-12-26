// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestValidateStandingEntry: each rule of an entry, one row each, so a rule dropped from the validator is a failing row.
func TestValidateStandingEntry(t *testing.T) {
	good := StandingEntry{AskID: "q-00112233445566778899aabbccddeeff", Run: "r-0123abcd-0123456789abc-abc123", At: time.Date(2026, 12, 18, 3, 0, 0, 0, time.UTC),
		Approved: true, Op: "open", Rule: "fs.ask[0]", Target: "/srv/a.md"}
	if err := ValidateStandingEntry(good); err != nil {
		t.Fatalf("a good entry: %v", err)
	}
	covers := good
	covers.Op, covers.CoversCreate = FSUnlink, true
	if err := ValidateStandingEntry(covers); err != nil {
		t.Fatalf("a yes to a removal that covers the create: %v", err)
	}
	long := strings.Repeat("a", MaxStandingTarget+1)
	for _, c := range []struct {
		name string
		edit func(*StandingEntry)
	}{
		{"no ask id", func(e *StandingEntry) { e.AskID = "" }},
		{"an ask id with a space", func(e *StandingEntry) { e.AskID = "q- 1" }},
		{"an ask id too long", func(e *StandingEntry) { e.AskID = strings.Repeat("q", MaxAskID+1) }},
		{"a run that is no run id", func(e *StandingEntry) { e.Run = "not-a-run" }},
		{"no time", func(e *StandingEntry) { e.At = time.Time{} }},
		{"no operation", func(e *StandingEntry) { e.Op = "" }},
		{"an operation too long", func(e *StandingEntry) { e.Op = strings.Repeat("o", 65) }},
		{"a rule not UTF-8", func(e *StandingEntry) { e.Rule = "\xff" }},
		{"no target", func(e *StandingEntry) { e.Target = "" }},
		{"a target too long", func(e *StandingEntry) { e.Target = long }},
		{"a target not UTF-8", func(e *StandingEntry) { e.Target = "\xff" }},
		{"a second target too long", func(e *StandingEntry) { e.Target2 = long }},
		{"an open that covers a create", func(e *StandingEntry) { e.CoversCreate = true }},
		{"a no that covers a create", func(e *StandingEntry) { e.Op, e.Approved, e.CoversCreate = FSUnlink, false, true }},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := good
			c.edit(&e)
			if ValidateStandingEntry(e) == nil {
				t.Fatalf("%+v was accepted", e)
			}
		})
	}
}

// TestStandingSummaryRefusesEachFact: the binding facts are each required, named, and a run's after members hold
// together.
func TestStandingSummaryRefusesEachFact(t *testing.T) {
	good := StandingSummary{KeyV: StandingKeyVersion, Identity: "name:user:bot", Contract: strings.Repeat("a", 64), Effective: strings.Repeat("b", 64),
		Commit: "5330a30", Tier: "landlock", UID: 1000, Host: "box", CommandSHA256: strings.Repeat("c", 64), Cwd: "/p", AfterFirst: true, Entries: []StandingEntry{}}
	if err := validateStandingValue("run_end.standing", good); err != nil {
		t.Fatalf("a good summary: %v", err)
	}
	for _, c := range []struct {
		name string
		edit func(*StandingSummary)
		code string
	}{
		{"no key version", func(s *StandingSummary) { s.KeyV = 0 }, "key_v"},
		{"no identity", func(s *StandingSummary) { s.Identity = "" }, "identity"},
		{"a malformed hash", func(s *StandingSummary) { s.Contract = "zz" }, "hash"},
		{"no build", func(s *StandingSummary) { s.Commit = "" }, "commit"},
		{"no tier", func(s *StandingSummary) { s.Tier = "" }, "tier"},
		{"a host with a control character", func(s *StandingSummary) { s.Host = "bo\x01x" }, "host"},
		{"a grant with a control character", func(s *StandingSummary) { s.RunCommandGrant = "a\nb" }, "run_command_grant"},
		{"a folder with a control character", func(s *StandingSummary) { s.Cwd = "/a\tb" }, "cwd"},
		{"a run after, without its head", func(s *StandingSummary) { s.AfterFirst, s.AfterRun = false, "r-0123abcd-0123456789abc-abc123" }, "after_run"},
		{"a run after and first", func(s *StandingSummary) {
			s.AfterRun, s.AfterHead = "r-0123abcd-0123456789abc-abc123", strings.Repeat("d", 64)
		}, "after_run"},
		{"no entries", func(s *StandingSummary) { s.Entries = nil }, "entries"},
		{"a negative count", func(s *StandingSummary) { s.LeftOut.Blocked = -1 }, "left_out"},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := good
			c.edit(&s)
			err := validateStandingValue("run_end.standing", s)
			if err == nil || !strings.Contains(err.Error(), c.code) {
				t.Fatalf("validateStandingValue = %v, want a refusal naming %s", err, c.code)
			}
		})
	}
}

// TestStandingMembersAreValidatedAtTheirRevision: each member the standing answers add to a line is accepted at revision 43,
// refused below it, and refused with the code "standing" when it is malformed. It builds its lines itself, so it also runs in
// a tree that holds none of the fixture files.
func TestStandingMembersAreValidatedAtTheirRevision(t *testing.T) {
	const run, head = "r-0123abcd-0123456789abc-abc123", "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	entry := `{"ask_id":"q-00112233445566778899aabbccddeeff","run":"` + run + `","at":"2026-12-18T03:00:00Z","approved":true,"op":"open","rule":"fs.ask[0]","target":"/srv/a.md"}`
	summary := func(extra string) string {
		return `{"reason":"exit","supervisor":{},"standing":{"key_v":1,"identity":"name:user:bot","commit":"5330a30","tier":"landlock","uid":1000,"host":"box",` +
			`"command_sha256":"` + strings.Repeat("c", 64) + `","cwd":"/p","contract":"` + strings.Repeat("a", 64) + `","effective":"` + strings.Repeat("b", 64) + `",` +
			extra + `"entries":[` + entry + `],"left_out":{}}}`
	}
	for _, c := range []struct {
		name    string
		kind    Kind
		payload string
		minor   int
		ok      bool
	}{
		{"ask_remember", KindRunStart, `{"record_minor":43,"tier":"landlock","ask_remember":"168h0m0s"}`, 43, true},
		{"ask_remember below its revision", KindRunStart, `{"record_minor":42,"tier":"landlock","ask_remember":"168h0m0s"}`, 42, false},
		{"ask_remember of zero", KindRunStart, `{"record_minor":43,"tier":"landlock","ask_remember":"0s"}`, 43, false},
		{"standing_run", KindAnswer, `{"ask_id":"q-ffeeddccbbaa99887766554433221100","by":"standing:q-1","after_s":0,"standing_run":"` + run + `"}`, 43, true},
		{"standing_run that is no run", KindAnswer, `{"ask_id":"q-ffeeddccbbaa99887766554433221100","by":"standing:q-1","after_s":0,"standing_run":"nope"}`, 43, false},
		{"a carried gap", KindGap, `{"what":"enforce","why":"standing-carried","standing":{"run":"` + run + `","head":"` + head + `","count":2}}`, 43, true},
		{"a carried gap without its block", KindGap, `{"what":"enforce","why":"standing-carried"}`, 43, false},
		{"a not-carried gap", KindGap, `{"what":"enforce","why":"standing-not-carried","standing":{"detail":"contract changed"}}`, 43, true},
		{"a forgotten gap", KindGap, `{"what":"enforce","why":"standing-forgotten","standing":{"entry":` + entry + `,"by":"uid:1000 pid:42"}}`, 43, true},
		{"a forgotten gap without who", KindGap, `{"what":"enforce","why":"standing-forgotten","standing":{"entry":` + entry + `}}`, 43, false},
		{"a summary", KindRunEnd, summary(`"after_first":true,`), 43, true},
		{"a summary after a run", KindRunEnd, summary(`"after_run":"` + run + `","after_head":"` + head + `",`), 43, true},
		{"a summary below its revision", KindRunEnd, summary(`"after_first":true,`), 42, false},
		{"a summary without the run it followed", KindRunEnd, summary(`"after_run":"` + run + `",`), 43, false},
		{"a summary without its effective hash", KindRunEnd, strings.Replace(summary(`"after_first":true,`), strings.Repeat("b", 64), "", 1), 43, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := &Event{V: Version, Kind: c.kind, Source: SourceSupervisor, Run: "r-00000000-000000000000a-aaaaaa", Agent: "retriever",
				TS: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), Payload: []byte(c.payload)}
			if c.kind == KindRunEnd {
				e.Reason = RunEndExit
			}
			if err := e.Validate(); err != nil {
				t.Fatalf("the envelope is not valid: %v", err)
			}
			err := e.ValidateAt(c.minor)
			if c.ok {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			var fe *FieldError
			if err == nil || !errors.As(err, &fe) {
				t.Fatalf("ValidateAt = %v, want a field error", err)
			}
		})
	}
}
