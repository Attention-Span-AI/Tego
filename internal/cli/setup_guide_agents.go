// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// guideLogin is one way an agent signs in: the variable its token goes in, and whether Tego starts the agent's own
// browser sign-in first (claude setup-token).
type guideLogin struct {
	label, desc, envVar string
	example             string // the gray example in the field its key is pasted into
	setupToken          bool
}

// guideAgent is one answer to "Which agent do you want to supervise?".
type guideAgent struct {
	label   string // what the person picks
	harness string // setup.Options.Agent; "" for another program
	command string // the program on PATH
	host    string // the model host its rules reach
	install string // the line that installs it
	logins  []guideLogin
	blurb   string // what the choice says about the agent, before what is on this machine
	demo    bool   // Tego's own demonstration agent: no program on PATH, no login, no network
}

var guideAgents = []guideAgent{
	{label: "Claude Code", harness: "claude-code", command: "claude", host: "Claude's API", blurb: "Anthropic's agent",
		install: "curl -fsSL https://claude.ai/install.sh | bash",
		logins: []guideLogin{
			{label: "Claude subscription", desc: "Log in with your Claude account in a browser", envVar: "CLAUDE_CODE_OAUTH_TOKEN", setupToken: true},
			{label: "Anthropic API key", desc: "A key from console.anthropic.com", envVar: "ANTHROPIC_API_KEY", example: "sk-ant-api03-…"},
		}},
	{label: "Codex", harness: "codex", command: "codex", host: "OpenAI's API", blurb: "OpenAI's agent",
		install: "mkdir -p ~/.local/bin && curl -fsSL https://github.com/openai/codex/releases/latest/download/codex-$(uname -m)-unknown-linux-musl.tar.gz | tar -xzO > ~/.local/bin/codex && chmod 0755 ~/.local/bin/codex",
		logins:  []guideLogin{{label: "OpenAI API key", envVar: "CODEX_API_KEY", example: "sk-…"}}},
	{label: "Another program", blurb: "Any command, such as a script or a bot"},
}

// guideDemo is the demonstration agent: a short script Tego writes into the agent's rules (the command tego init writes
// when it is given none), run on the test project. It needs no account, no program on PATH and no network, tries one
// action its rules allow and one they refuse, so a first run shows a rule working and leaves a record.
var guideDemo = guideAgent{label: "Demonstration agent", blurb: "Tego's own short script", demo: true}

// guideDemoName is the demonstration agent's name in the registry; guideDemoOut is the one folder its rules let it write.
const (
	guideDemoName = "tego-demo"
	guideDemoOut  = "demo-out"
)

// guideState is what this machine has for one agent, as far as it can be told without running the agent's own login:
// its program is on PATH, and a login Tego can pass to it is set in this shell or saved by tego start.
type guideState struct{ installed, signedIn bool }

func (s guideState) ready() bool { return s.installed && s.signedIn }

func (s guideState) words() string {
	switch {
	case !s.installed:
		return "not installed"
	case s.signedIn:
		return "installed, signed in"
	}
	return "installed, not signed in"
}

// agentState looks at one agent. It reads the environment and the saved logins (readSavedLogins) and looks for the
// program; it starts nothing and contacts nothing.
func agentState(a guideAgent, saved map[string]string) guideState {
	var s guideState
	if _, err := guideLookPath(a.command); err == nil {
		s.installed = true
	}
	for _, l := range a.logins {
		if os.Getenv(l.envVar) != "" || saved[l.envVar] != "" {
			s.signedIn = true
		}
	}
	return s
}

// agentChoices is the first question's items and, in the same order, the agents they stand for. An agent that is
// installed and signed in comes first. When there is none, the demonstration agent comes first, and why says so in
// one line; otherwise it comes last, after the choices that existed before it.
func agentChoices(home string) (items []choice, agents []guideAgent, why string) {
	saved := readSavedLogins(home, nil)
	var ready, other []guideAgent
	desc := map[string]string{}
	for _, a := range guideAgents {
		if a.harness == "" {
			continue
		}
		st := agentState(a, saved)
		desc[a.label] = a.blurb + " · " + st.words()
		if st.ready() {
			ready = append(ready, a)
		} else {
			other = append(other, a)
		}
	}
	another := guideAgents[len(guideAgents)-1]
	desc[another.label], desc[guideDemo.label] = another.blurb, guideDemo.blurb+" · needs no account and no network"
	if len(ready) > 0 {
		agents = append(append(append(ready, other...), another), guideDemo)
	} else {
		agents = append(append([]guideAgent{guideDemo}, other...), another)
		why = "No agent here is installed and signed in, so the demonstration agent is first: it needs no account and no network."
	}
	for i, a := range agents {
		items = append(items, choice{name: a.label, desc: desc[a.label], recommended: i == 0})
	}
	return items, agents, why
}

// guideShell names the shell the next steps will be typed in: the guide's parent when that is a shell, otherwise the
// login shell. A variable so a test chooses.
var guideShell = func() string {
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid())); err == nil {
		switch name := strings.TrimSpace(string(b)); name {
		case "bash", "zsh", "fish", "sh", "dash", "ksh":
			return name
		}
	}
	return filepath.Base(os.Getenv("SHELL"))
}

// unsetLine removes exported variables in that shell. fish has no unset, and erases one variable per command in
// every version.
func unsetLine(shell string, names []string) string {
	if shell == "fish" {
		return "set -e " + strings.Join(names, "; set -e ")
	}
	return "unset " + strings.Join(names, " ")
}

// Relative program paths cannot be checked before the project is chosen: the run starts in that project,
// which may differ from the guide's current folder.
var errGuideRelativeProgram = errors.New("use the program's name or its full path; relative paths would run from the project folder chosen later")

// guideLookPath checks an absolute program path directly, or finds a bare name on PATH; a variable so a test
// can say what is installed. Relative paths with a slash are refused until the person gives an unambiguous program.
var guideLookPath = func(name string) (string, error) {
	if strings.Contains(name, "/") {
		if !filepath.IsAbs(name) {
			return "", errGuideRelativeProgram
		}
		fi, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("%s is not a program that can be run", name)
		}
		return name, nil
	}
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); dir != "" && err == nil && !fi.IsDir() && fi.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New(name + " is not on PATH")
}
