// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRecordLinkExemptions: the run's exemptions (ADR 0174 D5) reach run_start.link_exemptions in the record's form,
// the device as major:minor and the mode in octal, and the field always validates.
func TestRecordLinkExemptions(t *testing.T) {
	if got, n := recordLinkExemptions(nil); got != nil || n != 0 {
		t.Fatal("no exemption must write no field")
	}
	got, omitted := recordLinkExemptions([]agent.LinkExemption{{
		Site: agent.LinkSiteLoader, Path: "/nix/store/x-glibc/lib/ld-linux-x86-64.so.2", Dev: unix.Mkdev(253, 1), Ino: 7, Nlink: 2,
		UID: 0, Mode: 0o555, Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1",
	}, {Site: agent.LinkSiteHarnessHook, Path: "relative", Nlink: 2}})
	want := record.LinkExemption{Site: record.LinkSiteLoader, Path: "/nix/store/x-glibc/lib/ld-linux-x86-64.so.2", Dev: "253:1", Ino: 7, Nlink: 2,
		UID: 0, Mode: "0555", Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1"}
	if len(got) != 1 || got[0] != want || omitted != 1 {
		t.Fatalf("got %+v (%d omitted), want only %+v and the relative path counted", got, omitted, want)
	}
	if err := (&record.RunStartPayload{RecordMinor: record.Minor, LinkExemptions: got}).ValidateFields(); err != nil {
		t.Fatal(err)
	}
}

// TestDerivedExecsRecorded: each rule compile derived from a store wrapper (ADR 0174 D3) reaches run_start.derived_execs
// with its entry, level and chain; other rules do not.
func TestDerivedExecsRecorded(t *testing.T) {
	const gh, bash = "/nix/store/z-gh-2.106.1/bin/gh", "/nix/store/y-bash-5.3p20/bin/bash"
	got, _ := derivedExecs([]agent.ExecRule{{Path: "/run/current-system/sw/bin/gh", Raw: "gh"},
		{Path: bash, Derived: &agent.ExecDerived{Entry: "gh", Level: agent.DerivedInterpreter, Chain: []string{gh, bash}}}})
	if len(got) != 1 || got[0].Entry != "gh" || got[0].Level != record.DerivedInterpreter || got[0].Path != bash || len(got[0].Chain) != 2 || got[0].Chain[0] != gh {
		t.Fatalf("got %+v", got)
	}
	if agent.DerivedInterpreter != record.DerivedInterpreter || agent.DerivedMakeWrapper != record.DerivedMakeWrapper || agent.DerivedMakeCWrapper != record.DerivedMakeCWrapper {
		t.Error("the compiler's and the record's level names differ")
	}
}

// TestResolveCommandSkipsDerivedRules (F7 of the review of ADR 0174 D3): a bare run command is matched against the
// rules the author wrote, never one compile derived from a wrapper, which names no file the author chose by that name.
func TestResolveCommandSkipsDerivedRules(t *testing.T) {
	rt := &agent.RuleTable{Exec: []agent.ExecRule{{Path: "/nix/store/y-bash-5.3p20/bin/bash", Basename: "bash",
		Derived: &agent.ExecDerived{Entry: "gh", Level: agent.DerivedInterpreter}}}}
	if got := resolveCommand(rt, []string{"bash", "-c", "true"}); got[0] == "/nix/store/y-bash-5.3p20/bin/bash" {
		t.Fatalf("tego run bash resolved to the derived file %q", got[0])
	}
}
