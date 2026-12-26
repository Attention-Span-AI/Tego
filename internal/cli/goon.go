// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"slices"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
)

// goOnCommand is the command that goes on with the session the run just ended under the same rules, "" where it would
// not be true. An agent's own last lines name a command that starts it with no rules.
//
// It is true where a person at a terminal ran tego run with nothing that changes what is enforced; the program, alone,
// is what the contract names or what they typed; Tego knows its words for going on; and the record shows that the run
// saved a session outside its own runtime folder, where the next run finds it.
func goOnCommand(o runOptions, rt *agent.RuleTable, sum *endSummary) string {
	if sum == nil || sum.rc == nil || o.cmd != "" || o.watched || o.observe || o.service || o.tier != "" ||
		!stderrIsTerminal() || !stdinIsTerminal() {
		return ""
	}
	if len(o.command) != 1 || len(o.given) > 1 || rt == nil || rt.Contract == nil ||
		len(rt.Contract.Command) > 0 && !slices.Equal(rt.Contract.Command, o.command) {
		return ""
	}
	a := agentknow.ByProgram(filepath.Base(o.command[0]))
	if a == nil || a.GoOn == "" || !slices.ContainsFunc(sum.rc.Files.Written, a.SavedSession) {
		return ""
	}
	return "tego run " + shellword.Quote(o.contract) + " -- " + shellword.Quote(o.command[0]) + " " + a.GoOn
}
