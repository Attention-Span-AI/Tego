// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// nixStore describes a machine with or without a /nix/store, and every file's class as class says, for the rest of the test.
func nixStore(t *testing.T, present bool, class func(string) string) {
	t.Helper()
	oldStore, oldClass := agent.NixStorePresent, execFileClass
	t.Cleanup(func() { agent.NixStorePresent, execFileClass = oldStore, oldClass })
	agent.NixStorePresent = func() bool { return present }
	execFileClass = class
}

func classByFolder(f string) string {
	switch {
	case strings.HasPrefix(f, "/home/"):
		return record.ExecClassYours
	case strings.HasPrefix(f, "/run/"):
		return record.ExecClassSystem
	}
	return record.ExecClassOther
}

// TestRunStartNamesElsewhereOutsideAShellOnAMachineWithAStore (record revision 43, ADR 0174 D20): on a machine with a
// /nix/store every run's start lists, sorted by name, the class of the place each bare exec.allow name was found in when
// that is not a store folder of the PATH, whether or not the PATH holds a store folder, so the next run inside a dev shell can
// say that a name it supplies was elsewhere before. It never lists a path, a name found in a store folder, a path entry
// or the command; a list past the bound keeps the first names and counts the rest; with no store it writes none.
func TestRunStartNamesElsewhereOutsideAShellOnAMachineWithAStore(t *testing.T) {
	rule := func(name, file string) agent.ExecRule {
		return agent.ExecRule{Raw: name, Path: file, ByName: true, Source: agent.ExecSourceAllow}
	}
	edit := func(rt *agent.RuleTable) {
		rt.Exec = append(rt.Exec, rule("ls", "/run/current-system/sw/bin/ls"), rule("git", "/home/u/.nix-profile/bin/git"), rule("jq", "/nix/store/aaa-jq/bin/jq"),
			agent.ExecRule{Raw: "/run/current-system/sw/bin/sed", Path: "/run/current-system/sw/bin/sed", Source: agent.ExecSourceAllow})
	}
	const outside = "/home/u/.nix-profile/bin:/run/current-system/sw/bin"
	nixStore(t, true, classByFolder)
	data, p := writtenRunStartWith(t, "", outside, nil, edit)
	want := []record.ExecElsewhere{{Name: "git", Class: record.ExecClassYours}, {Name: "jq", Class: record.ExecClassOther}, {Name: "ls", Class: record.ExecClassSystem}}
	if !reflect.DeepEqual(p.ExecBoundElsewhere, want) || p.ExecBoundElsewhereOmitted != 0 || len(p.ExecBound) != 0 ||
		!strings.Contains(data, `"exec_bound_elsewhere":[{"name":"git","class":"yours"},{"name":"jq","class":"other"},{"name":"ls","class":"system"}]`) ||
		strings.Contains(data, "/run/current-system/sw/bin/ls") {
		t.Fatalf("outside a dev shell: exec_bound_elsewhere %v, exec_bound %v: %s", p.ExecBoundElsewhere, p.ExecBound, data)
	}
	// Inside a dev shell the names in its folders are exec_bound's and the rest are listed here, with no name in both.
	_, p = writtenRunStartWith(t, "", "/nix/store/aaa-jq/bin:"+outside, nil, edit)
	want = []record.ExecElsewhere{{Name: "git", Class: record.ExecClassYours}, {Name: "ls", Class: record.ExecClassSystem}}
	if !reflect.DeepEqual(p.ExecBoundElsewhere, want) || len(p.ExecBound) != 1 || p.ExecBound[0].Name != "jq" {
		t.Fatalf("inside a dev shell: exec_bound_elsewhere %v, exec_bound %v", p.ExecBoundElsewhere, p.ExecBound)
	}
	// Past the bound: the first names, sorted, and the count of the rest; a name the record cannot hold is counted as left out.
	rt := &agent.RuleTable{PATH: "/run/current-system/sw/bin"}
	for i := 0; i < record.MaxExecBound+5; i++ {
		name := "n" + string(rune('a'+i/26)) + string(rune('a'+i%26))
		rt.Exec = append(rt.Exec, rule(name, "/run/current-system/sw/bin/"+name))
	}
	rt.Exec = append(rt.Exec, rule("bad\x1b", "/run/current-system/sw/bin/bad\x1b"))
	got, omitted := execElsewhereOf(rt)
	if len(got) != record.MaxExecBound || omitted != 6 || got[0].Name != "naa" {
		t.Fatalf("%d names, omitted %d, first %v", len(got), omitted, got[0])
	}
	if err := (&record.RunStartPayload{RecordMinor: record.MinorAskResolverPath, ExecBoundElsewhere: got, ExecBoundElsewhereOmitted: omitted}).ValidateFields(); err != nil {
		t.Fatalf("what the writer makes does not validate: %v", err)
	}
	// Every name the record cannot hold: no list and a count, which the run's own record accepts.
	all := &agent.RuleTable{PATH: "/run/current-system/sw/bin", Exec: []agent.ExecRule{rule("bad\x1b", "/run/current-system/sw/bin/bad\x1b")}}
	got, omitted = execElsewhereOf(all)
	if len(got) != 0 || omitted != 1 {
		t.Fatalf("every name left out: %v, omitted %d", got, omitted)
	}
	if err := (&record.RunStartPayload{RecordMinor: record.MinorAskResolverPath, ExecBoundElsewhere: got, ExecBoundElsewhereOmitted: omitted}).ValidateFields(); err != nil {
		t.Fatalf("a run whose every other name was left out does not validate: %v", err)
	}
}

// TestRunStartNamesNoElsewhereOnAMachineWithNoStore: the same table on a machine with no /nix/store writes no member, so a
// Debian run's start is what it was.
func TestRunStartNamesNoElsewhereOnAMachineWithNoStore(t *testing.T) {
	nixStore(t, false, classByFolder)
	data, p := writtenRunStartWith(t, "", "/run/current-system/sw/bin", nil, func(rt *agent.RuleTable) {
		rt.Exec = append(rt.Exec, agent.ExecRule{Raw: "ls", Path: "/run/current-system/sw/bin/ls", ByName: true, Source: agent.ExecSourceAllow})
	})
	if strings.Contains(data, "exec_bound") || len(p.ExecBoundElsewhere) != 0 {
		t.Fatalf("a machine with no store writes a member: %s", data)
	}
}
