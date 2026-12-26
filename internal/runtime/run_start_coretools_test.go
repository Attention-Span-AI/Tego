// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/supervisor"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunStartNamesTheMachineFactsTheRuleRead (record revision 43, ADR 0174 D17): a run whose contract has command rules and
// whose rules recognised a Rust core tools file writes the fact of the machine as the supervisor's table read it when it was
// compiled (not a second reading), and no other run's run_start carries the member, so its bytes are as they were.
func TestRunStartNamesTheMachineFactsTheRuleRead(t *testing.T) {
	const deny = "exec:\n  deny: [rm]\n"
	recognised := func(rt *agent.RuleTable) {
		if rt.ExecCommands == nil {
			t.Fatal("the contract compiled no command rules")
		}
		rt.ExecCommands.Uutils = map[execmatch.ID]execmatch.UutilsFile{{Dev: 1, Ino: 2}: {Names: []string{"ls", "rm"}}}
	}
	// The table read "0": the record says exactly that, whatever this machine holds.
	prev := coreToolsHardlinksOf
	t.Cleanup(func() { coreToolsHardlinksOf = prev })
	reads := 0
	coreToolsHardlinksOf = func(*supervisor.Loop) (string, bool) {
		reads++
		return record.CoreToolsHardlinks0, true
	}
	data, p := writtenRunStartWith(t, deny, "/usr/bin", nil, recognised)
	if p.CoreToolsProtectedHardlinks != record.CoreToolsHardlinks0 || reads != 1 {
		t.Fatalf("the run wrote %q after %d readings, the table read %q", p.CoreToolsProtectedHardlinks, reads, record.CoreToolsHardlinks0)
	}
	if strings.Contains(data, "core_tools_proc_self_exe") {
		t.Fatalf("the run wrote a member no rule reads: %s", data)
	}

	// A rule that names no core tool, so no machine's Rust core tools are recognised (a deny of rm would recognise this
	// machine's own packaged file, as it should).
	for name, c := range map[string]struct {
		contract string
		edit     func(*agent.RuleTable)
	}{
		"rules but no recognised file": {"exec:\n  deny: [\"git push\"]\n", nil},
		"a recognised file, no rules": {"", func(rt *agent.RuleTable) {
			rt.ExecCommands = &agent.ExecCommands{Uutils: map[execmatch.ID]execmatch.UutilsFile{{Dev: 1, Ino: 2}: {}}}
		}},
		"neither rules nor a file": {"", nil},
	} {
		data, p := writtenRunStartWith(t, c.contract, "/usr/bin", nil, c.edit)
		if strings.Contains(data, "core_tools") || p.CoreToolsProtectedHardlinks != "" {
			t.Errorf("%s: the run's start names the fact of a rule it does not have: %s", name, data)
		}
	}

	// A run whose table read nothing (no contract, so no supervisor fact) writes no member, though its rules and file match.
	coreToolsHardlinksOf = func(*supervisor.Loop) (string, bool) { return "", false }
	data, _ = writtenRunStartWith(t, deny, "/usr/bin", nil, recognised)
	if strings.Contains(data, "core_tools") {
		t.Errorf("a table that read no fact: the start names it: %s", data)
	}
}
