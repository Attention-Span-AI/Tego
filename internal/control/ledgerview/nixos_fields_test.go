// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/linewords"
	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestDashboardReadsNixOSRunStartFields: the dashboard's run page, its receipt and its run list read a run whose
// run_start carries ADR 0174's link_exemptions, derived_execs, root_only_places and packages, written through the real
// Writer, as any run.
func TestDashboardReadsNixOSRunStartFields(t *testing.T) {
	root := t.TempDir()
	const id = "r-3f9c2a1b-0dllq06ts7400-k7m2pq"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	const bash = "/nix/store/0pyz2yqh3dicxn8sgiqgbvp052rxm42h-bash-5.3p20/bin/bash"
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"gh"}, RecordMinor: record.Minor,
		LinkExemptions: []record.LinkExemption{{Site: record.LinkSiteLoader, Path: "/nix/store/x-glibc-2.44-79/lib/ld-linux-x86-64.so.2",
			Dev: "253:1", Ino: 42, Nlink: 2, Mode: "0555", Mount: "/nix/store", FSType: "ext4", ProtectedHardlinks: "1"}},
		DerivedExecs: []record.DerivedExec{{Entry: "gh", Level: record.DerivedInterpreter, Path: bash,
			Chain: []string{"/nix/store/z-gh-2.106.1/bin/gh", bash}}},
		RootOnlyPlaces: []record.RootOnlyPlace{{Path: "/run/credentials/systemd-journald.service/sysroot/nix/.ro-store",
			Dir: "/run/credentials/systemd-journald.service", Mode: "0500", Mount: "/run/credentials/systemd-journald.service", FSType: "tmpfs"}},
		Packages: []record.PackageUse{{Entry: "package:go", Name: "go", Resolved: "/nix/store/92zssd8lndv5r3p3yils8iyl19wy51vy-go-1.27.4/share/go/bin/go",
			Packages: []record.PackageSource{{Dir: "/nix/store/92zssd8lndv5r3p3yils8iyl19wy51vy-go-1.27.4", Via: "name"}}, Files: 10,
			FilesSHA256: "0000000000000000000000000000000000000000000000000000000000000000"}}}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRun(root, id); err != nil {
		t.Fatalf("run page: %v", err)
	}
	if _, err := LoadReceipt(t.Context(), root, id); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	snap, err := Load(root)
	if err != nil || len(snap.Runs) != 1 {
		t.Fatalf("run list: %v", err)
	}
}

// TestDashboardReadsTheRustCoreToolsFactsOfRunStart: a run whose run_start carries ADR 0174 D17's fact of the machine
// (core_tools_protected_hardlinks), written through the real Writer, is read by the run page, the receipt and the run list as
// any run, and the page has words for the member.
func TestDashboardReadsTheRustCoreToolsFactsOfRunStart(t *testing.T) {
	root := t.TempDir()
	const id = "r-3f9c2a1b-0dllq06ts7400-k7m2pr"
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "a"})
	if err != nil {
		t.Fatal(err)
	}
	start := record.RunStartPayload{Tier: "landlock", Capture: "off", Command: []string{"ls"}, RecordMinor: record.Minor,
		CoreToolsProtectedHardlinks: record.CoreToolsHardlinks0}
	if err := w.WriteRunStart(start); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(record.RunEndPayload{Reason: "exit"}); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRun(root, id); err != nil {
		t.Fatalf("run page: %v", err)
	}
	if _, err := LoadReceipt(t.Context(), root, id); err != nil {
		t.Fatalf("receipt: %v", err)
	}
	if snap, err := Load(root); err != nil || len(snap.Runs) != 1 {
		t.Fatalf("run list: %v", err)
	}
	if label, ok := linewords.Label("core_tools_protected_hardlinks"); !ok || label == "" {
		t.Error("the page has no words for core_tools_protected_hardlinks")
	}
}
