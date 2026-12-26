// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRunStartLinkExemptions: run_start.link_exemptions (ADR 0174 D5) is an optional field: a line without it is
// valid as before, a line with it is valid at the revision this build writes, and a malformed item is refused
// [link-exemptions]. NewLinkExemptions keeps only what validates, so the field can never stop a run_start.
func TestRunStartLinkExemptions(t *testing.T) {
	ok := LinkExemption{Site: LinkSiteLoader, Path: "/nix/store/fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79/lib/ld-linux-x86-64.so.2",
		Dev: "0:31", Ino: 4242, Nlink: 2, UID: 0, Mode: "0555", Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1"}
	if err := (&RunStartPayload{RecordMinor: Minor}).ValidateFields(); err != nil {
		t.Fatalf("a run_start without the field: %v", err)
	}
	if err := (&RunStartPayload{RecordMinor: Minor, LinkExemptions: []LinkExemption{ok}}).ValidateFields(); err != nil {
		t.Fatalf("a valid field: %v", err)
	}
	bad := func(edit func(*LinkExemption)) LinkExemption { e := ok; edit(&e); return e }
	many := make([]LinkExemption, MaxLinkExemptions+1)
	for i := range many {
		many[i] = ok
	}
	for name, items := range map[string][]LinkExemption{
		"unknown site":      {bad(func(e *LinkExemption) { e.Site = "ask_alternate" })},
		"relative path":     {bad(func(e *LinkExemption) { e.Path = "nix/store/x" })},
		"control character": {bad(func(e *LinkExemption) { e.Path = "/nix/store/\x1b[2J" })},
		"one link":          {bad(func(e *LinkExemption) { e.Nlink = 1 })},
		"too many":          many,
	} {
		err := (&RunStartPayload{RecordMinor: Minor, LinkExemptions: items}).ValidateFields()
		if FieldCode(err) != "link-exemptions" {
			t.Errorf("%s: %v, want [link-exemptions]", name, err)
		}
	}
	kept, omitted := NewLinkExemptions(append([]LinkExemption{bad(func(e *LinkExemption) { e.Nlink = 1 })}, many...))
	if len(kept) != MaxLinkExemptions || omitted != 2 || (&RunStartPayload{RecordMinor: Minor, LinkExemptions: kept}).ValidateFields() != nil {
		t.Errorf("NewLinkExemptions kept %d, want the %d that validate", len(kept), MaxLinkExemptions)
	}
	if got, n := NewLinkExemptions(nil); got != nil || n != 0 {
		t.Error("no exemption must write no field")
	}
	b, err := json.Marshal(RunStartPayload{RecordMinor: Minor, LinkExemptions: []LinkExemption{ok}})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"link_exemptions":[{"site":"loader"`, `"dev":"0:31"`, `"nlink":2`, `"mode":"0555"`, `"mount":"/nix/store"`, `"fs_type":"ext4"`, `"protected_hardlinks":"1"`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("the line %s lacks %s", b, key)
		}
	}
}

// TestRunStartDerivedExecs: run_start.derived_execs (ADR 0174 D3) is optional, valid as the writer makes it, and a
// malformed item is refused [derived-execs].
func TestRunStartDerivedExecs(t *testing.T) {
	const bash, gh = "/nix/store/0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash", "/nix/store/nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/gh"
	ok := DerivedExec{Entry: "gh", Level: DerivedInterpreter, Path: bash, Chain: []string{gh, bash}}
	if err := (&RunStartPayload{RecordMinor: Minor, DerivedExecs: []DerivedExec{ok}}).ValidateFields(); err != nil {
		t.Fatal(err)
	}
	bad := func(edit func(*DerivedExec)) DerivedExec {
		d := ok
		d.Chain = append([]string(nil), ok.Chain...)
		edit(&d)
		return d
	}
	for name, d := range map[string]DerivedExec{
		"entry is a path":       bad(func(d *DerivedExec) { d.Entry = "/run/current-system/sw/bin/gh" }),
		"unknown level":         bad(func(d *DerivedExec) { d.Level = "env argument" }),
		"chain ends elsewhere":  bad(func(d *DerivedExec) { d.Chain = []string{bash, gh} }),
		"chain of one":          bad(func(d *DerivedExec) { d.Chain = []string{bash} }),
		"control in chain path": bad(func(d *DerivedExec) { d.Chain[0] = "/nix/store/\x07" }),
	} {
		if err := (&RunStartPayload{RecordMinor: Minor, DerivedExecs: []DerivedExec{d}}).ValidateFields(); FieldCode(err) != "derived-execs" {
			t.Errorf("%s: %v, want [derived-execs]", name, err)
		}
	}
	if got, n := NewDerivedExecs([]DerivedExec{bad(func(d *DerivedExec) { d.Level = "" }), ok}); len(got) != 1 || got[0].Path != bash || n != 1 {
		t.Errorf("NewDerivedExecs kept %+v, omitted %d, want one kept and one counted", got, n)
	}
}

// TestNewRunStartFieldsReadByEveryReader: a run_start line of an earlier build (no new field) and one of this build
// (both new fields) each pass the exact reading a ledger's Writer and Verify apply (ValidateAt), and decode; both
// fields stay on their line (IsMVPField), never in a blob a reader would not open.
func TestNewRunStartFieldsReadByEveryReader(t *testing.T) {
	old, _ := baselineStartFixture(t)
	if err := old.ValidateAt(MinorBaseline); err != nil {
		t.Fatalf("an earlier build's run_start: %v", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(old.Payload, &m); err != nil {
		t.Fatal(err)
	}
	m["link_exemptions"] = json.RawMessage(`[{"site":"loader","path":"/nix/store/x-glibc-2.44-79/lib/ld-linux-x86-64.so.2","dev":"253:1","ino":42,"nlink":2,"uid":0,"mode":"0555","mount":"/nix/store","fs_type":"ext4","protected_hardlinks":"1"}]`)
	m["derived_execs"] = json.RawMessage(`[{"entry":"gh","level":"interpreter","path":"/nix/store/y-bash-5.3p20/bin/bash","chain":["/nix/store/z-gh-2.106.1/bin/gh","/nix/store/y-bash-5.3p20/bin/bash"]}]`)
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	e := *old
	e.Payload = b
	if err := e.ValidateAt(MinorBaseline); err != nil {
		t.Fatalf("this build's run_start: %v", err)
	}
	var p RunStartPayload
	if err := e.DecodePayload(&p); err != nil || len(p.LinkExemptions) != 1 || len(p.DerivedExecs) != 1 || p.DerivedExecs[0].Entry != "gh" {
		t.Fatalf("decoded %+v %+v, %v", p.LinkExemptions, p.DerivedExecs, err)
	}
	m["link_exemptions"] = json.RawMessage(`null`)
	if b, err = json.Marshal(m); err != nil {
		t.Fatal(err)
	}
	e.Payload = b
	if err := e.ValidateAt(MinorBaseline); err == nil {
		t.Error("a null link_exemptions was read")
	}
	for _, k := range []string{"link_exemptions", "derived_execs"} {
		if !IsMVPField(KindRunStart, k) {
			t.Errorf("%s may be moved to a blob", k)
		}
	}
}
