// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/policy/credshape"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/harness"
)

// readSavedLogins reads data only: the shell file is never evaluated as a program. A line that holds no sign-in in the
// form NAME='value' is skipped; when out is not nil one sentence says which lines (their numbers, never their text).
func readSavedLogins(home string, out io.Writer) map[string]string {
	values, note := readSavedLoginsNote(home, out)
	if note != "" && out != nil {
		fmt.Fprintln(out, note)
	}
	return values
}

// readSavedLoginsNote is readSavedLogins that returns the skipped-lines sentence instead of printing it, for a caller
// that shows it in its own place (the guide's first question). out only receives the "Ignored saved logins" line for a
// file that could not be read.
func readSavedLoginsNote(home string, out io.Writer) (values map[string]string, note string) {
	values = make(map[string]string)
	b, err := readAgentEnv(home)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) && out != nil {
			fmt.Fprintf(out, "Ignored saved logins: %v\n", err)
		}
		return values, ""
	}
	var skipped []string
	for i, line := range strings.Split(string(b), "\n") {
		if t := strings.TrimSpace(line); t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		name, value, ok := strings.Cut(line, "=")
		if !ok || len(value) < 2 || value[0] != '\'' || value[len(value)-1] != '\'' {
			skipped = append(skipped, strconv.Itoa(i+1))
			continue
		}
		value = value[1 : len(value)-1]
		if validToken(value) != nil {
			skipped = append(skipped, strconv.Itoa(i+1))
			continue
		}
		for _, a := range guideAgents {
			if slices.Contains(a.savedNames(), name) {
				values[name] = value
			}
		}
	}
	if len(skipped) > 0 {
		lines := "line " + skipped[0]
		if len(skipped) > 1 {
			lines = "lines " + strings.Join(skipped, ", ")
		}
		// Only the number: a skipped line may be a sign-in that is written wrongly, and its text is never shown.
		note = "Skipped " + lines + " of " + filepath.Join(home, agentEnvRel) + ": a saved sign-in is one line of the form NAME='value' " +
			"(the name, =, then the value in single quotes), so no sign-in was read from it. tego setup writes the file in that form."
	}
	return values, note
}

// loadRunSavedLogins makes the first session independent of whether the parent shell loaded bashrc, for the agent the
// run starts and no other: a saved sign-in is put in the run's environment only when it is a sign-in of the agent h
// (the run's harness, ownLogins), or when the contract's own env.pass or env.keep names that variable: naming it there
// is the author's explicit rule that this run may hold it (ADR 0067). Another agent's saved sign-in, and every one when
// the run starts none of the guide's agents and names none, stays out of the environment. So does the agent's own when
// the contract has no env.pass and its env.keep does not name it, since the run would leave it out as a credential
// anyway (SEMANTICS §9). One line on the run's first lines says which were not passed and how to pass one
// on purpose. A variable the person exported themselves is theirs and is never touched or named.
func loadRunSavedLogins(o runOptions, home string, h harness.Name, env agent.EnvSection, out io.Writer) {
	if o.adopted || o.generated {
		return
	}
	own := ownLogins(h)
	saved := savedLoginsOf(home, out)
	var withheld, unkept []string
	for name, value := range saved {
		if _, set := os.LookupEnv(name); set {
			continue
		}
		named := slices.Contains(env.Pass, name) || slices.Contains(env.Keep, name)
		switch {
		case !own[name] && !named:
			withheld = append(withheld, name)
		case !named && env.Pass == nil && (credshape.Name(name) || credshape.Value(value)):
			unkept = append(unkept, name)
		default:
			_ = os.Setenv(name, value)
		}
	}
	if out == nil {
		return
	}
	label := ""
	for _, a := range guideAgents {
		if a.harness != "" && a.harness == string(h) {
			label = a.label
		}
	}
	// A plain script at a terminal seldom has a use for a sign-in: there the line waits for a run that fails
	// (signInsLeftHint). -v and piped output keep it.
	if len(withheld) > 0 && !quietSignIns(o, h) {
		sort.Strings(withheld)
		why := "this run starts no agent they were saved for"
		if label != "" {
			why = "this run starts " + label
		}
		fmt.Fprintf(out, "Saved sign-ins not passed to this run: %s (%s). To pass one on purpose, name it in the contract's env.keep.\n",
			strings.Join(withheld, ", "), why)
	}
	if len(unkept) > 0 {
		sort.Strings(unkept)
		fmt.Fprintf(out, "Saved sign-ins not passed to this run: %s (the contract's env.keep does not name it, and a run leaves out what looks like a credential). To pass it to %s, add it to the contract's env.keep.\n",
			strings.Join(unkept, ", "), label)
	}
}

// savedLoginsOf reads the sign-ins saved under home as the person who started the run; out hears why none could be read.
func savedLoginsOf(home string, out io.Writer) (saved map[string]string) {
	if err := asInvokingUser(func() { saved = readSavedLogins(home, out) }); err != nil && out != nil {
		fmt.Fprintf(out, "Ignored saved logins: %v\n", err)
	}
	return saved
}

// quietSignIns reports whether the start of a run says nothing of the sign-ins it leaves out: at a terminal, without
// -v, for a program that is none of the guide's agents, when the run's end can say it.
func quietSignIns(o runOptions, h harness.Name) bool {
	return len(ownLogins(h)) == 0 && !o.verbose && !o.noSummary && stderrIsTerminal()
}

// signInsLeftHint is what a person at a terminal is told when such a program ended with an error: the saved sign-ins
// it did not get, since a script may start an agent that Tego does not see. "" when it got all it could use.
func signInsLeftHint(o runOptions, rt *agent.RuleTable, sum *endSummary) string {
	if sum == nil || sum.agentFailed == 0 || sum.machine == nil || rt.Contract == nil || o.generated {
		return ""
	}
	if !quietSignIns(o, runHarness(rt.Contract, o.command)) {
		return "" // the start of the run said it
	}
	env := rt.Contract.Env
	var left []string
	for name := range savedLoginsOf(sum.machine.Home, nil) {
		_, had := os.LookupEnv(name)
		_, given := env.Set[name]
		if !had && !given && !slices.Contains(slices.Concat(env.Pass, env.Keep, env.Deny), name) {
			left = append(left, name)
		}
	}
	if len(left) == 0 {
		return ""
	}
	sort.Strings(left)
	return "Your saved sign-ins were not passed to this run: " + strings.Join(left, ", ") + ". If it needs one, name it under env.keep in its rules."
}

// asInvokingUser calls fn as the person who started this root process through sudo, whose home the run works in and
// whom its agent is dropped to: fn reads there what that person could read and nothing else, and a file of theirs
// passes fn's owner check, which it does not when root reads it. Any other process calls fn as itself. The error says
// why fn was not called. A person whose group is not known gets no saved sign-in and no line: the run is refused for
// that.
func asInvokingUser(fn func()) error {
	uid, viaSudo := invokingUID()
	if procEUID() != 0 || !viaSudo {
		fn()
		return nil
	}
	as, ok := credsOf(uid)
	if !ok {
		return nil
	}
	return runAs(as, fn)
}

// ownLogins is the environment variables of the agent whose harness is h, as the guide's table names them: the
// sign-ins `tego setup` saves for that agent. A harness the table does not list (generic, none, auto when the command
// is none of the agents') has none. The harness is the one compile resolves (runHarness), not the program's name here.
func ownLogins(h harness.Name) map[string]bool {
	own := make(map[string]bool)
	for _, a := range guideAgents {
		if a.harness == "" || a.harness != string(h) {
			continue
		}
		for _, name := range a.savedNames() {
			own[name] = true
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
