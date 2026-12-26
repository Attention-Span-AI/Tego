// SPDX-License-Identifier: AGPL-3.0-only

package events

import (
	"bytes"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestARefusalUnderNoRuleSaysSoInWords: the record names no rule "unmatched". In the table and in its cells a refused
// line says it as the receipt does; an observed or allowed line keeps the record's word, and so does --json.
func TestARefusalUnderNoRuleSaysSoInWords(t *testing.T) {
	const net = record.ReasonNetNotAllowed
	cases := []struct {
		name    string
		kind    record.Kind
		verdict record.Verdict
		reason  record.Reason
		rule    string
		want    string
	}{
		{"a refused action", record.KindFS, record.VerdictRefused, record.ReasonWriteOutsideContract, "unmatched", "no rule allows it"},
		{"a refusal note", record.KindRefused, "", net, "unmatched", "no rule allows it"},
		{"an observed action", record.KindFS, record.VerdictObserved, "", "unmatched", "unmatched"},
		{"an allowed action", record.KindFS, record.VerdictAllow, "", "unmatched", "unmatched"},
		{"a refusal under a rule", record.KindFS, record.VerdictRefused, record.ReasonReadDenied, "fs.deny_read[./s/]", "fs.deny_read[./s/]"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := &record.Event{
				V: record.Version, TS: time.Unix(0, 0).UTC(), Run: "r-3f9c2a1b-0dllq06ts7400-k7m2pq", Agent: "synthetic",
				PID: 1, TID: 1, Kind: c.kind, Source: record.SourceSeccomp, Rule: c.rule, Verdict: c.verdict, Reason: c.reason,
			}
			var payload any = record.FSPayload{Op: record.FSOpen, Path: "/home/u/proj/a.txt"}
			if c.kind == record.KindRefused {
				payload = record.RefusedPayload{Op: "net", Target: "127.0.0.1:9", Reason: c.reason, Rule: c.rule}
				e.Rule, e.Reason = "", ""
			} else {
				e.Authority, e.Attr = record.AuthorityRule, &record.Attribution{Confidence: "likely", Method: "tid"}
			}
			if err := e.SetPayload(payload); err != nil {
				t.Fatal(err)
			}
			line, err := e.MarshalLine()
			if err != nil {
				t.Fatal(err)
			}
			lines := [][]byte{line}

			var table, cells, raw bytes.Buffer
			if _, err := Table(t.Context(), &table, readerOf(t, lines), Filter{}); err != nil {
				t.Fatal(err)
			}
			r := readerOf(t, lines)
			if _, err := CellsOf(t.Context(), &cells, r, r.Entries(), Filter{}); err != nil {
				t.Fatal(err)
			}
			if _, err := JSON(t.Context(), &raw, readerOf(t, lines), Filter{}); err != nil {
				t.Fatal(err)
			}
			if got := strings.Split(cells.String(), "\t"); len(got) != 4 || got[2] != c.want {
				t.Errorf("cells = %q, want the rule cell %q", cells.String(), c.want)
			}
			if !strings.Contains(table.String(), "  "+c.want+"  ") {
				t.Errorf("table lacks the rule cell %q:\n%s", c.want, table.String())
			}
			if !strings.Contains(raw.String(), `"rule":"`+c.rule+`"`) || strings.Contains(raw.String(), "no rule") {
				t.Errorf("--json does not keep the record's rule %q: %s", c.rule, raw.String())
			}
		})
	}
}

// TestTheFlakesMachineTestReadsTheTableAsItIs: `nix flake check` runs agents in a NixOS machine and looks for these lines
// in what tego events prints. Nothing else here runs that check, so a change of the table's words is held to it by this.
func TestTheFlakesMachineTestReadsTheTableAsItIs(t *testing.T) {
	text, err := os.ReadFile("../../../nix/test.nix")
	if err != nil {
		t.Fatal(err)
	}
	_, list, _ := strings.Cut(string(text), "expect_lines = [")
	list, _, ok := strings.Cut(list, "\n    ]")
	wants := regexp.MustCompile(`(?m)^\s+r"(.*)",$`).FindAllStringSubmatch(list, -1)
	if !ok || len(wants) != 7 {
		t.Fatalf("nix/test.nix: %d expected lines, want 7", len(wants))
	}
	const outside, inside, key = "/home/alice/outside.txt", "/home/alice/proj/work/inside.txt", "/home/alice/.ssh/id_planted"
	connect := func(dst string) record.NetPayload { return record.NetPayload{Dst: dst, Proto: "tcp"} }
	var lines [][]byte
	prev := ""
	for _, e := range []struct {
		kind    record.Kind
		verdict record.Verdict
		reason  record.Reason
		rule    string
		payload any
	}{
		{record.KindFS, record.VerdictAllow, "", "fs.write[./work/]", record.FSPayload{Op: record.FSOpen, Path: inside}},
		{record.KindFS, record.VerdictRefused, record.ReasonWriteOutsideContract, "unmatched", record.FSPayload{Op: record.FSOpen, Path: outside}},
		{record.KindFS, record.VerdictRefused, record.ReasonReadDenied, "fs.deny_read[/home/alice/.ssh]", record.FSPayload{Op: record.FSOpen, Path: key}},
		{record.KindNet, record.VerdictAllow, "", "net[127.0.0.1:9001]", connect("127.0.0.1:9001")},
		{record.KindNet, record.VerdictRefused, record.ReasonNetNotAllowed, "unmatched", connect("127.0.0.2:9001")},
		{record.KindNet, record.VerdictRefused, record.ReasonNetNotAllowed, "unmatched", record.NetPayload{Dst: "unix:/nix/var/nix/daemon-socket/socket", Proto: "unix"}},
		{record.KindExec, record.VerdictRefused, record.ReasonExecNotAllowed, "unmatched", record.ExecPayload{Path: "/run/current-system/sw/bin/jq", Argv: []string{"jq", "--version"}}},
	} {
		ev := &record.Event{
			V: record.Version, Seq: uint64(len(lines)), Prev: prev, TS: time.Unix(0, 0).UTC(), Run: "r-3f9c2a1b-0dllq06ts7400-k7m2pq", Agent: "synthetic", PID: 1, TID: 1,
			Kind: e.kind, Source: record.SourceSeccomp, Rule: e.rule, Verdict: e.verdict, Reason: e.reason,
			Authority: record.AuthorityRule, Attr: &record.Attribution{Confidence: "likely", Method: "tid"},
		}
		if err := ev.SetPayload(e.payload); err != nil {
			t.Fatal(err)
		}
		line, err := ev.MarshalLine()
		if err != nil {
			t.Fatal(err)
		}
		prev, lines = ev.ID, append(lines, line)
	}
	var table bytes.Buffer
	if _, err := Table(t.Context(), &table, readerOf(t, lines), Filter{}); err != nil {
		t.Fatal(err)
	}
	for _, w := range wants {
		if !regexp.MustCompile(w[1]).MatchString(table.String()) {
			t.Errorf("nix/test.nix looks for %s, which no line of the table is:\n%s", w[1], &table)
		}
	}
}
