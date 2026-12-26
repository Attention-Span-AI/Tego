// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// TestTableAdmissionReadsOnlyWhatAnEntryGrants: learn's self-check asks the compiled table whether a file is admitted, and
// the check's stand-in command, an interpreter it needs or a file nothing names is not.
func TestTableAdmissionReadsOnlyWhatAnEntryGrants(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	if err := os.WriteFile(real, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	rt := &agent.RuleTable{Exec: []agent.ExecRule{
		{Path: "/usr/bin/env", Resolved: "/usr/bin/env", Source: "command", Verdict: agent.VerdictAllow},
		{Path: "/bin/sh", Resolved: "/bin/sh", Source: "interpreter:/x", Verdict: agent.VerdictAllow},
		{Path: link, Resolved: real, Source: "exec.allow", Verdict: agent.VerdictAllow},
		{Path: "/nix/store/d-derived", Resolved: "/nix/store/d-derived", Source: "derived:gh", Verdict: agent.VerdictAllow, Derived: &agent.ExecDerived{Entry: "gh"}},
		{Path: "/opt/tools", Resolved: "/opt/tools", Source: "exec.allow", IsDir: true, Verdict: agent.VerdictAllow},
	}, Packages: []agent.PackageGrant{{Entry: "package:gcc", Files: []string{"a", "b", "c"}}}}
	a := tableAdmission{rt}
	for file, want := range map[string]bool{real: true, link: true, "/nix/store/d-derived": true, "/opt/tools/x": true,
		"/usr/bin/env": false, "/bin/sh": false, "/usr/bin/other": false} {
		if got := a.Admits(file); got != want {
			t.Errorf("Admits(%s) = %t, want %t", file, got, want)
		}
	}
	if a.PackageFiles("package:gcc") != 3 || a.PackageFiles("package:go") != 0 {
		t.Errorf("package files: %d, %d", a.PackageFiles("package:gcc"), a.PackageFiles("package:go"))
	}
	if got := quote(`a"b\c`); got != `"a\"b\\c"` {
		t.Errorf("quote = %s", got)
	}
}
