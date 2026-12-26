// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRunEndSaysHowToGoOnUnderTheSameRules: an agent's own last lines name a command that would start it with no rules.
// The closing lines name the one that keeps them, only where it is true: at a terminal, for an agent Tego knows that
// saved its session where the next run finds it, and a contract whose command is that program alone.
func TestRunEndSaysHowToGoOnUnderTheSameRules(t *testing.T) {
	oldOut, oldIn := stderrIsTerminal, stdinIsTerminal
	t.Cleanup(func() { stderrIsTerminal, stdinIsTerminal = oldOut, oldIn })
	type run struct {
		o        runOptions
		command  []string // the contract's
		wrote    string
		terminal bool
		stdin    bool
		noSum    bool
		recErr   error
		exit     int
	}
	pi := "/w/.tego/pi/sessions/--w--/s.jsonl"
	base := run{o: runOptions{contract: "tego-sample", command: []string{"pi"}}, command: []string{"pi"}, wrote: pi, terminal: true, stdin: true}
	const says = "To go on under the same rules: "
	for name, tc := range map[string]struct {
		change func(*run)
		want   string // "" for no line
	}{
		"Pi by its name":              {func(*run) {}, "tego run tego-sample -- pi --continue"},
		"a run that did not end well": {func(r *run) { r.exit = 1 }, "tego run tego-sample -- pi --continue"},
		"a file, the program typed": {func(r *run) {
			r.o = runOptions{contract: "my rules.yaml", command: []string{"/opt/pi"}, given: []string{"/opt/pi"}}
			r.command = nil
		}, "tego run 'my rules.yaml' -- /opt/pi --continue"},
		"Claude Code": {func(r *run) {
			r.o.command, r.command, r.wrote = []string{"claude"}, []string{"claude"}, "/w/.tego/claude/projects/-w/s.jsonl"
		}, "tego run tego-sample -- claude --continue"},
		"Codex": {func(r *run) {
			r.o.command, r.command, r.wrote = []string{"codex"}, []string{"codex"}, "/w/.tego/codex/sessions/2026/12/23/rollout.jsonl"
		}, "tego run tego-sample -- codex resume --last"},
		"Codex's home of this run alone": {func(r *run) {
			r.o.command, r.command, r.wrote = []string{"codex"}, []string{"codex"}, "/run/user/1000/tego/r-1/codex/sessions/2026/12/23/rollout.jsonl"
		}, ""},
		"no session saved":           {func(r *run) { r.wrote = "/w/.tego/pi/models-store.json" }, ""},
		"fixed arguments":            {func(r *run) { r.command = []string{"pi", "-p", "a task"}; r.o.command = r.command }, ""},
		"another command than named": {func(r *run) { r.command, r.o.given = []string{"node"}, []string{"pi"} }, ""},
		"arguments typed": {func(r *run) {
			r.command = nil
			r.o.command, r.o.given = []string{"pi", "-p", "x"}, []string{"pi", "-p", "x"}
		}, ""},
		"an agent Tego does not know": {func(r *run) { r.o.command, r.command = []string{"aider"}, []string{"aider"} }, ""},
		"output into a pipe":          {func(r *run) { r.terminal = false }, ""},
		"input from a pipe":           {func(r *run) { r.stdin = false }, ""},
		"a service":                   {func(r *run) { r.o.service = true }, ""},
		"--observe":                   {func(r *run) { r.o.observe = true }, ""},
		"--tier":                      {func(r *run) { r.o.tier = "landlock" }, ""},
		"--no-summary":                {func(r *run) { r.noSum = true }, ""},
		"a watch":                     {func(r *run) { r.o.cmd, r.o.watched = "tego watch", true }, ""},
		"a record not completed":      {func(r *run) { r.recErr = errors.New("short write") }, ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := base
			tc.change(&r)
			stderrIsTerminal, stdinIsTerminal = func() bool { return r.terminal }, func() bool { return r.stdin }
			rc := &receipt.Receipt{Receipt: receiptspec.Receipt{Ended: true, EndReason: record.RunEndExit, ExitCode: &r.exit,
				Files: receiptspec.Files{Recorded: true, Written: []string{r.wrote}}}}
			sum := &endSummary{run: "r-1", rc: rc, chain: "chain verified"}
			if r.noSum {
				sum = nil
			}
			var b strings.Builder
			rt := &agent.RuleTable{Contract: &agent.Contract{Name: "tego-sample", Command: r.command}}
			printRunEnd(r.o, rt, tegoruntime.Result{RunID: "r-1", Reason: record.RunEndExit, RecordErr: r.recErr}, sum, &runTerminal{}, &b)
			got := b.String()
			switch {
			case tc.want == "" && strings.Contains(got, says):
				t.Errorf("a line where none is true:\n%s", got)
			case tc.want != "" && !strings.Contains(got, says+tc.want+"\n"):
				t.Errorf("want %q:\n%s", tc.want, got)
			}
		})
	}
}
