// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"sort"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
)

// readSavedLogins reads data only: the shell file is never evaluated as a program.
func readSavedLogins(home string, out io.Writer) map[string]string {
	values := make(map[string]string)
	b, err := readGuideFile(home, agentEnvRel)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && out != nil {
			fmt.Fprintf(out, "Ignored saved logins: %v\n", err)
		}
		return values
	}
	for _, line := range strings.Split(string(b), "\n") {
		name, value, ok := strings.Cut(line, "=")
		if !ok || len(value) < 2 || value[0] != '\'' || value[len(value)-1] != '\'' {
			continue
		}
		value = value[1 : len(value)-1]
		if validToken(value) != nil {
			continue
		}
		for _, a := range guideAgents {
			for _, login := range a.logins {
				if name == login.envVar {
					values[name] = value
				}
			}
		}
	}
	return values
}

// loadRunSavedLogins makes the first session independent of whether the parent shell loaded bashrc, for the agent the
// run starts and no other: a saved sign-in is put in the run's environment only when it is a sign-in of the agent h
// (the run's harness, ownLogins), or when the contract's own env.pass names that variable (pass): naming it there is
// the author's explicit rule that this run may hold it (ADR 0067). Another agent's saved sign-in, and every one when
// the run starts neither Claude Code nor Codex and names none, stays out of the environment, so a contract with no
// env: section does not hand it on, and one line on the run's first lines says which were not passed and how to pass
// one on purpose. A variable the person exported themselves is theirs and is never touched or named.
func loadRunSavedLogins(o runOptions, home string, h harness.Name, pass []string, out io.Writer) {
	if o.adopted || o.generated {
		return
	}
	own := ownLogins(h)
	var withheld []string
	for name, value := range readSavedLogins(home, out) {
		if _, set := os.LookupEnv(name); set {
			continue
		}
		if !own[name] && !slices.Contains(pass, name) {
			withheld = append(withheld, name)
			continue
		}
		_ = os.Setenv(name, value)
	}
	if len(withheld) == 0 || out == nil {
		return
	}
	sort.Strings(withheld)
	why := "this run starts neither Claude Code nor Codex"
	for _, a := range guideAgents {
		if a.harness != "" && a.harness == string(h) {
			why = "this run starts " + a.label
		}
	}
	fmt.Fprintf(out, "Saved sign-ins not passed to this run: %s (%s). To pass one on purpose, name it in the contract's env.pass, or export it in your own shell before the run.\n",
		strings.Join(withheld, ", "), why)
}

// ownLogins is the environment variables of the agent whose harness is h, as the guide's table names them: the
// sign-ins `tego setup` saves for that agent. A harness the table does not list (generic, none, auto when the command
// is neither agent's) has none. The harness is the one compile resolves (runHarness), not the program's name here.
func ownLogins(h harness.Name) map[string]bool {
	own := make(map[string]bool)
	for _, a := range guideAgents {
		if a.harness == "" || a.harness != string(h) {
			continue
		}
		for _, l := range a.logins {
			own[l.envVar] = true
		}
	}
	return own
}

// runHarness is the harness of a run of contract c with the command given after -- (nil for none), resolved as
// compile resolves it (agent's harness step): a named harness is itself, and auto is the one the command the run
// executes names, the given command before the contract's own.
func runHarness(c *agent.Contract, command []string) harness.Name {
	n := c.Harness
	if n == "" {
		n = harness.Auto
	}
	switch {
	case n != harness.Auto:
	case len(command) > 0:
		n = n.Resolve(command[0])
	case len(c.Command) > 0:
		n = n.Resolve(c.Command[0])
	}
	return n
}
