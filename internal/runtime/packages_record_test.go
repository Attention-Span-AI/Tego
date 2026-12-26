// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestPackagesAndRootOnlyOnRunStart: run_start.packages carries each package: entry's count and digest and its first
// left-out files (the rest counted), never its files one by one; derived_execs leaves the package rules out (they are
// in packages); root_only_places carries D16's places with an octal mode; the line validates as the writer makes it.
func TestPackagesAndRootOnlyOnRunStart(t *testing.T) {
	const pkg = "/nix/store/vcl03wprz13z197xl5bjsyi575bglqxg-gcc-16.2.0"
	files := []string{pkg + "/bin/gcc", pkg + "/libexec/gcc/cc1"}
	var left []agent.PackageRefusal
	for range record.MaxPackageNotGranted + 3 {
		left = append(left, agent.PackageRefusal{Path: pkg + "/libexec/x.so", Why: strings.Repeat("a shared object ", 50)})
	}
	g := agent.PackageGrant{Entry: "package:gcc", Name: "gcc", Resolved: "/nix/store/2kc8y3acq22x2s36q52haxkagvvkj8ag-gcc-wrapper-16.2.0/bin/gcc",
		Packages: []agent.PackageDir{{Dir: pkg, Via: "orig-cc"}}, Files: files, FilesSHA256: agent.FilesDigest(files), NotGranted: left}
	uses, omitted := packageUses([]agent.PackageGrant{g})
	if omitted != 0 || len(uses) != 1 || uses[0].Files != 2 || uses[0].FilesSHA256 != agent.FilesDigest(files) || len(uses[0].NotGranted) != record.MaxPackageNotGranted ||
		uses[0].NotGrantedMore != 3 || len(uses[0].NotGranted[0].Why) > 512 {
		t.Fatalf("packages %+v", uses)
	}
	// A left-out file whose name holds a newline or an escape byte (a package author's choice) is counted, never listed,
	// so the run_start line is always written (the review's finding 5).
	bad := g
	bad.NotGranted = []agent.PackageRefusal{{Path: pkg + "/libexec/a\nb", Why: "a shared object"}, {Path: pkg + "/libexec/a\x1bb", Why: "a shared object"},
		{Path: pkg + "/libexec/ok", Why: "why\x07"}, {Path: pkg + "/libexec/fine", Why: "a shared object"}}
	buses, bomitted := packageUses([]agent.PackageGrant{bad})
	if bomitted != 0 || len(buses) != 1 || len(buses[0].NotGranted) != 1 || buses[0].NotGrantedMore != 3 ||
		(&record.RunStartPayload{RecordMinor: record.Minor, Packages: buses}).ValidateFields() != nil {
		t.Fatalf("bad names: %+v (%d omitted)", buses, bomitted)
	}
	worse := g
	worse.Resolved = "/nix/store/x\n/bin/gcc"
	if wuses, womitted := packageUses([]agent.PackageGrant{worse, g}); womitted != 1 || len(wuses) != 1 {
		t.Fatalf("an item that cannot be written: %+v (%d omitted)", wuses, womitted)
	}
	rules := []agent.ExecRule{{Path: files[1], Derived: &agent.ExecDerived{Entry: "package:gcc", Level: agent.LevelPackage, Chain: []string{g.Resolved, pkg, files[1]}}}}
	if d, omitted := derivedExecs(rules); len(d) != 0 || omitted != 0 {
		t.Errorf("derived_execs %+v (%d omitted), want the package rule left to packages", d, omitted)
	}
	keys := uint32(996)
	alice := uint32(1001)
	table := []agent.RootOnlyPlace{{Path: "/run/credentials/j/sysroot/nix/.ro-store", Dir: "/run/credentials/j", Mode: 0o500, Mount: "/run/credentials/j", FSType: "tmpfs"},
		{Path: "/run/keys/sysroot/nix/.ro-store", Dir: "/run/keys", Mode: 0o750, Mount: "/run/keys", FSType: "ramfs", GID: &keys},
		{Path: "/run/user/1001/sysroot/nix/.ro-store", Dir: "/run/user/1001", Mode: 0o700, Mount: "/run/user/1001", FSType: "tmpfs", OwnerUID: &alice}}
	places := rootOnlyPlaces(table, record.Minor)
	if places[1].GID == nil || *places[1].GID != keys || places[0].GID != nil || places[0].OwnerUID != nil || places[1].OwnerUID != nil {
		t.Errorf("gid %+v", places)
	}
	if len(places) != 3 || places[2].OwnerUID == nil || *places[2].OwnerUID != alice || places[2].Mode != "0700" {
		t.Errorf("owner_uid %+v", places)
	}
	// A ledger below the revision that added owner_uid cannot hold another user's place, so the writer leaves it out.
	if old := rootOnlyPlaces(table, record.MinorAskResolverPath-1); len(old) != 2 {
		t.Errorf("at the revision before owner_uid: %+v", old)
	}
	start := record.RunStartPayload{RecordMinor: record.Minor, Packages: uses, RootOnlyPlaces: places}
	if err := start.ValidateFields(); err != nil || places[0].Mode != "0500" {
		t.Fatalf("the writer's line does not validate: %v (%+v)", err, places)
	}
}
