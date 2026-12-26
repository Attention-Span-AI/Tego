// SPDX-License-Identifier: AGPL-3.0-only

package viewtest

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/drift"
	"github.com/attention-span-ai/tego/internal/check/events"
	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/internal/check/measure"
	"github.com/attention-span-ai/tego/internal/check/receipt"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const (
	nixLoader = "/nix/store/fnbham638axrrfpkmkhrmkhs50d76cyh-glibc-2.44-79/lib/ld-linux-x86-64.so.2"
	nixGh     = "/nix/store/nkflbpqryrj4x4pwsns5lcb1cwf15rsx-gh-2.106.1/bin/gh"
	nixBash   = "/nix/store/0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash"
	// ADR 0174 D12: gcc's wrapper and the package its nix-support/orig-cc names.
	nixGccWrapper = "/nix/store/2kc8y3acq22x2s36q52haxkagvvkj8ag-gcc-wrapper-16.2.0/bin/gcc"
	nixGccPkg     = "/nix/store/vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0"
	nixCc1        = nixGccPkg + "/libexec/gcc/x86_64-unknown-linux-gnu/16.2.0/cc1"
)

// writeNixRun writes, through the real Writer (which reads each line exactly as Verify does), a run whose run_start
// carries ADR 0174's two fields, link_exemptions and derived_execs, and an exec of gh's build bash that the derived
// rule admitted under the entry's rule, exec[gh].
func writeNixRun(t *testing.T) (dir, anchorPath string) {
	t.Helper()
	return writeNixRunWith(t, false)
}

// writeNixRunWith is writeNixRun, with pkgExec an exec of gcc's cc1 that a package: entry admitted, exec[package:gcc],
// after the bash's (learn reads the run's first exec as the agent's own; what it writes for a package: line is D15's).
func writeNixRunWith(t *testing.T, pkgExec bool) (dir, anchorPath string) {
	t.Helper()
	root := filepath.Join(t.TempDir(), "runs")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	dir = filepath.Join(root, runID)
	w, err := ledger.Open(dir, record.RunRef{ID: runID, Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	otherUser := uint32(1001)
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"gh", "--version"}, RecordMinor: record.Minor,
		LinkExemptions: []record.LinkExemption{{Site: record.LinkSiteLoader, Path: nixLoader, Dev: "253:1", Ino: 42, Nlink: 2, UID: 0,
			Mode: "0555", Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1"}},
		DerivedExecs: []record.DerivedExec{{Entry: "gh", Level: record.DerivedInterpreter, Path: nixBash, Chain: []string{nixGh, nixBash}}},
		RootOnlyPlaces: []record.RootOnlyPlace{{Path: "/run/credentials/systemd-journald.service/sysroot/nix/.ro-store",
			Dir: "/run/credentials/systemd-journald.service", Mode: "0500", Mount: "/run/credentials/systemd-journald.service", FSType: "tmpfs"},
			{Path: "/run/user/1001/sysroot/nix/.ro-store", Dir: "/run/user/1001", Mode: "0700", Mount: "/run/user/1001", FSType: "tmpfs", OwnerUID: &otherUser}},
		Packages: []record.PackageUse{{Entry: "package:gcc", Name: "gcc", Resolved: nixGccWrapper, Packages: []record.PackageSource{{Dir: nixGccPkg, Via: "orig-cc"}},
			Files: 25, FilesSHA256: strings.Repeat("ab", 32), NotGranted: []record.PackageLeftOut{{Path: nixGccPkg + "/libexec/gcc/liblto_plugin.so", Why: "a shared object, not a program"}}}}}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	e := &record.Event{Kind: record.KindExec, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: 2, Rule: "exec[gh].interpreter",
		Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
	if err := e.SetPayload(record.ExecPayload{Path: nixBash, Argv: []string{"bash", nixGh, "--version"}, ExecID: runID + "/9/1"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(e); err != nil {
		t.Fatal(err)
	}
	if pkgExec {
		pe := &record.Event{Kind: record.KindExec, Source: record.SourceSupervisor, PID: 9, TID: 9, MonoNS: 3, Rule: "exec[package:gcc]",
			Verdict: record.VerdictAllow, Authority: record.AuthorityRule, Attr: record.Unattributed()}
		if err := pe.SetPayload(record.ExecPayload{Path: nixCc1, Argv: []string{nixCc1, "-quiet"}, ExecID: runID + "/9/2"}); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(pe); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	return dir, filepath.Join(root, "chain.log")
}

// TestViewsReadNixOSRunStartFields: every reader of ours reads a run_start with the new fields (D3, D5, and D12's
// packages and D16's root_only_places) as it reads one without:
// the ledger's own verification, status, drift, measure, the receipt, learn and `tego events` (whose JSON keeps the
// stored bytes). learn proposes the entry's name, never the store path of the derived bash.
func TestViewsReadNixOSRunStartFields(t *testing.T) {
	dir, _ := writeNixRun(t)
	if _, err := ledger.VerifyRunDir(t.Context(), dir, nil); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if _, err := statusDerive(reader(t, dir), 0); err != nil {
		t.Fatalf("status: %v", err)
	}
	rep, err := drift.ComputeCtx(t.Context(), reader(t, dir), &agent.RuleTable{})
	if err != nil {
		t.Fatalf("drift: %v", err)
	}
	m, err := measure.ComputeAt(t.Context(), reader(t, dir), nil, 0)
	if err != nil || m.Refused != 0 {
		t.Fatalf("measure: %+v, %v", m, err)
	}
	rc, err := receipt.Compute(t.Context(), reader(t, dir), receipt.Options{})
	if err != nil || rc.Refusals.Total != 0 {
		t.Fatalf("receipt: %v", err)
	}
	l := learn.New(learn.Options{})
	for e, err := range reader(t, dir).Iter() {
		if err == nil {
			err = l.Add(e)
		}
		if err != nil {
			t.Fatalf("learn: %v", err)
		}
	}
	p, err := l.Proposal()
	if err != nil {
		t.Fatalf("learn: %v", err)
	}
	_ = gapsLine(rep)
	var js, table bytes.Buffer
	if _, err := eventsJSON(t, &js, dir, events.Filter{}); err != nil || !strings.Contains(js.String(), `"link_exemptions":[{`) ||
		!strings.Contains(js.String(), `"derived_execs":[{"chain":`) && !strings.Contains(js.String(), `"derived_execs":[{`) {
		t.Fatalf("events --json: %v\n%s", err, js.String())
	}
	if !strings.Contains(js.String(), `"root_only_places":[{`) || !strings.Contains(js.String(), `"packages":[{`) || !strings.Contains(js.String(), `"owner_uid":1001`) {
		t.Fatalf("events --json lost a member:\n%s", js.String())
	}
	pdir, _ := writeNixRunWith(t, true)
	if _, err := ledger.VerifyRunDir(t.Context(), pdir, nil); err != nil {
		t.Fatalf("verify with a package: exec: %v", err)
	}
	if _, err := receipt.Compute(t.Context(), reader(t, pdir), receipt.Options{}); err != nil {
		t.Fatalf("receipt with a package: exec: %v", err)
	}
	var ptable bytes.Buffer
	if _, err := eventsTable(t, &ptable, pdir, events.Filter{}); err != nil || !strings.Contains(ptable.String(), "exec[package:gcc]") {
		t.Fatalf("events table with a package: exec: %v\n%s", err, ptable.String())
	}
	if _, err := eventsTable(t, &table, dir, events.Filter{}); err != nil || !strings.Contains(table.String(), "exec[gh].interpreter") {
		t.Fatalf("events table: %v\n%s", err, table.String())
	}
	if c := textOf(t, p); strings.Contains(c, "/nix/store/") {
		t.Errorf("learn proposes a store path, which names one build:\n%s", c)
	}
}
