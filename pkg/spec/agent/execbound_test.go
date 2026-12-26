// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"reflect"
	"testing"
)

// TestStoreBindings: only a bare exec.allow name whose file lies in a /nix/store folder that PATH names directly is
// listed; a profile link, a project folder, a path entry, a derived file and a command are not, and the answer is
// sorted with one item per name.
func TestStoreBindings(t *testing.T) {
	rt := &RuleTable{
		PATH: "/nix/store/aaa-jq-1.8/bin:/run/current-system/sw/bin:/nix/store/bbb-git/bin:rel/bin::/nix/store/ccc-x/bin",
		Exec: []ExecRule{
			{Raw: "jq", Path: "/nix/store/aaa-jq-1.8/bin/jq", ByName: true, Source: "exec.allow"},
			{Raw: "git", Path: "/nix/store/bbb-git/bin/git", ByName: true, Source: "exec.allow,command"},
			{Raw: "ls", Path: "/run/current-system/sw/bin/ls", ByName: true, Source: "exec.allow"},
			{Raw: "tool", Path: "/nix/store/zzz-tool/bin/tool", ByName: true, Source: "exec.allow"}, // its folder is not on PATH
			{Raw: "/nix/store/aaa-jq-1.8/bin/jq", Path: "/nix/store/aaa-jq-1.8/bin/jq", Source: "exec.allow"},
			{Raw: "x", Path: "/nix/store/ccc-x/bin/x", ByName: true, Source: "command"},
			{Raw: "y", Path: "/nix/store/ccc-x/bin/y", ByName: true, Source: "exec.allow", Derived: &ExecDerived{}},
			{Raw: "z", Path: "/nix/store/ccc-x/bin/z", ByName: true, Source: "exec.allow", Fence: true},
			{Raw: "jq", Path: "/nix/store/aaa-jq-1.8/bin/jq", ByName: true, Source: "exec.allow"},
			{Raw: "node", Path: "/nix/store/ccc-x/bin/node", ByName: true, Source: "exec.allow"},
			{Raw: "dirs", Path: "/nix/store/ccc-x/bin", ByName: true, Source: "exec.allow", IsDir: true},
		},
	}
	want := []BoundName{
		{"git", "/nix/store/bbb-git/bin/git"},
		{"jq", "/nix/store/aaa-jq-1.8/bin/jq"},
		{"node", "/nix/store/ccc-x/bin/node"},
	}
	if got := rt.StoreBindings(); !reflect.DeepEqual(got, want) {
		t.Errorf("StoreBindings = %v, want %v", got, want)
	}
	if got := rt.BareBindings(); len(got) != 5 {
		t.Errorf("BareBindings listed %d names, want 5 (git jq ls node tool): %v", len(got), got)
	}
	if got := (&RuleTable{Exec: rt.Exec}).StoreBindings(); got != nil {
		t.Errorf("a run with no PATH lists %v", got)
	}
}
