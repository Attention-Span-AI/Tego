// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"strings"
	"testing"
)

// NixOS row, round twelve (A): the line that says a store wrapper WAS followed is information, and the one writer
// printed it as "warning:". A note prints "note:"; its severity, its code and everything that counts or filters
// warnings are a warning's. A warning that asks for something (a wrapper NOT followed) still prints "warning:".
func TestWrapperFollowedPrintsAsANoteAndNotFollowedAsAWarning(t *testing.T) {
	h := newNixHost(t)
	_, _ = h.gh()
	plainBash := h.file("9999aaaa9999aaaa9999aaaa9999aaaa-bash-5.3p20/bin/bash", string(elf64("w", 2)))
	tool := h.file("cccc0000cccc0000cccc0000cccc0000-w4/bin/.w4-wrapped", string(elf64("", 2)))
	h.scriptIn("dddd0000dddd0000dddd0000dddd0000-w4", "w4", plainBash, "  "+tool+" \\\n  \"$@\"\n")
	_, ds := h.compile(t, contractAllow("bash", "gh", "w4"))
	var followed, notFollowed []Diagnostic
	for _, d := range ds {
		if d.Code != CodeWrapper {
			continue
		}
		if d.Informational() {
			followed = append(followed, d)
		} else {
			notFollowed = append(notFollowed, d)
		}
	}
	if len(followed) == 0 || len(notFollowed) == 0 {
		t.Fatalf("need both kinds of wrapper finding, got %d followed, %d not:\n%s", len(followed), len(notFollowed), render(ds))
	}
	got := render(followed)
	if !strings.HasPrefix(got, "note: ") || strings.Contains(got, "warning:") {
		t.Errorf("the followed-wrapper line:\n%s\nwant it to start with note:", got)
	}
	for _, d := range followed {
		if d.Severity != SeverityWarning || d.IsError() || d.Class() != ClassNote {
			t.Errorf("a note's severity must stay a warning's: %+v", d)
		}
	}
	if got := render(notFollowed); !strings.HasPrefix(got, "warning: ") || strings.Contains(got, "note:") {
		t.Errorf("the not-followed line:\n%s\nwant it to start with warning:", got)
	}
}

// Which findings are notes is a decision made at the place that raises them, one by one. Informational (hidden from a quiet
// run start) is wider than that: a multi-call program or live: adjustable asks the person to weigh something, so
// the line stays a warning; so does an error.
func TestOnlyPlainNotesPrintAsNotes(t *testing.T) {
	var ds diags
	ds.warnf(Pos{File: "c.yaml", Line: 1}, CodeMountWarning, "a plain note").plainNote()
	ds.warnf(Pos{File: "c.yaml", Line: 2}, CodeExecMulticall, "an informational finding that asks the person to weigh").info()
	ds.warnf(Pos{File: "c.yaml", Line: 3}, CodeUnenforced, "an ordinary warning")
	ds.errorf(Pos{File: "c.yaml", Line: 4}, CodeSchema, "an error")
	want := []string{"note: c.yaml:1: a plain note [mount]", "warning: c.yaml:2: an informational finding that asks the person to weigh [exec-multicall]",
		"warning: c.yaml:3: an ordinary warning [unenforced]", "error: c.yaml:4: an error [schema]"}
	lines := strings.Split(strings.TrimSpace(render(ds.list)), "\n")
	if len(lines) != len(want) {
		t.Fatalf("lines %q", lines)
	}
	for i, w := range want {
		if lines[i] != w {
			t.Errorf("line %d = %q, want %q", i, lines[i], w)
		}
	}
	for _, d := range ds.list[:3] {
		if d.IsError() || d.Severity != SeverityWarning {
			t.Errorf("%+v: a note and a warning share a severity", d)
		}
	}
	if !ds.list[0].Informational() || !ds.list[1].Informational() || ds.list[2].Informational() || ds.list[3].Informational() {
		t.Error("Informational changed for a diagnostic the class does not touch")
	}
}

// A contract's limits.wall with no stall_after is stated as a fact about what the author wrote: a note.
func TestWallHardCapPrintsAsANote(t *testing.T) {
	f := newFixture(t)
	_, ds := f.compile(f.load("version: 0\nname: wallcap\ncommand: [\"/bin/sh\"]\ntier: landlock\nlimits: {wall: 30m}\n"))
	for _, d := range ds {
		if d.Code == CodeWallHardCap {
			if got := render([]Diagnostic{d}); !strings.HasPrefix(got, "note: ") {
				t.Fatalf("wall-hard-cap printed as %q", got)
			}
			return
		}
	}
	t.Fatalf("no wall-hard-cap finding:\n%s", render(ds))
}
