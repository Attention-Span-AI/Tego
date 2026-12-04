// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/guide"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// tego setup's guide: four steps (agent, login, project, rules), then a recap with the dashboard and what to type next.
// This file is the flow. The pieces are beside it: setup_guide_agents.go (the agents it knows), _screen.go and
// _questions.go (what it prints and asks), _install.go and _signin.go (steps 1 and 2), _project.go and _rules.go
// (steps 3 and 4), _dashboard.go (the Ready panel), _process.go (every program it starts) and _files.go (how it reads
// and writes the person's files).

// Links the guide shows for reading more.
const (
	presetsDocURL = "https://github.com/Attention-Span-AI/Tego/blob/main/docs/user/presets.md"
	sampleURL     = "https://github.com/Attention-Span-AI/Tego/tree/main/internal/setup/sample"
)

// guideInteractive reports whether tego setup talks to a person: both its input and its output are a terminal.
func guideInteractive(stdout io.Writer) bool {
	if o, ok := stdout.(*outputWriter); ok {
		stdout = o.dst
	}
	f, ok := stdout.(*os.File)
	return ok && isTerminalFile(os.Stdin) && isTerminalFile(f)
}

// guideTestCommand is a command that works on the test project the guide creates: its own tests, which read the fake
// secret and fail to send it (measured in the Windows guest: the run is refused twice and the test passes).
const guideTestCommand = "python3 -m unittest -v"

// guideSignals is the process-long subscription holdSignalsToExit makes. Nothing reads it: a full channel drops the
// signal, and a subscription is all the runtime asks about.
var (
	guideSignals     = make(chan os.Signal, 1)
	guideSignalsOnce sync.Once
)

// holdSignalsToExit subscribes to INT, TERM and HUP for the rest of the process. The guide's own subscription ends
// with the guide, which is before the process does: Main has already released its first-signal handler, and Go's
// default action for a signal nobody subscribed to ends the process with that signal. A second signal in that gap
// (an interrupt and a terminate sent together, a hang-up as the window closes) turned the exit the guide chose, 1 for
// "Stopped", into 130 or 143 after the terminal was already back. The guide is the last thing its command does, so
// nothing is left that a signal could stop.
func holdSignalsToExit() {
	guideSignalsOnce.Do(func() { signal.Notify(guideSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP) })
}

// runSetupGuideCommand is how tego setup and tego setup run the guide: the guide, then the process's exit with its own
// status whatever signal comes between them.
func runSetupGuideCommand(ctx context.Context, stdout, stderr io.Writer) int {
	holdSignalsToExit()
	return runSetupGuide(ctx, os.Stdin, stdout, stderr, true)
}

// runSetupGuide is tego setup: it connects the agent the person wants to supervise, logs it in, picks its project and
// its rules, saves it as an agent, opens the dashboard, and shows how to start the first session. It asks before it
// changes anything and never starts the agent itself.
func runSetupGuide(ctx context.Context, in io.Reader, stdout, stderr io.Writer, tty bool) int {
	g := newWalk(in, stdout, tty)
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	// Hold the signal subscription until the terminal is restored, even if
	// Main releases its first-signal handler while a question is unwinding.
	ctx, releaseSignals := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer releaseSignals()
	g.ctx = ctx
	term, err := openGuideTerminal(in, stop)
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: "+err.Error(), codeIO)
		return identity.ExitError
	}
	g.terminal = term
	if term != nil {
		defer func() { _ = term.close() }()
	}
	code, err := g.guide(ctx, stderr)
	if ctx.Err() != nil {
		err = errStopped
	}
	switch {
	case errors.Is(err, errStopped):
		g.line("")
		g.line("%s%s✗%s Stopped. Run tego setup to pick up again.", colTop, g.red, g.offEsc)
		return identity.ExitFinding
	case err != nil:
		message(stderr, "", 0, 0, "tego setup: "+err.Error(), codeIO)
		return identity.ExitError
	}
	return code
}

// guide is the four steps of tego setup: the agent, its login, its project and its rules. Each step asks before it
// changes anything. A step the person leaves is errStopped; a finding or an error ends with its exit code.
func (g *walk) guide(ctx context.Context, stderr io.Writer) (int, error) {
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: machine config: "+err.Error(), config.CodeUntrusted)
		return identity.ExitError, nil
	}
	home := m.Home
	host := setupHost()
	if code, err := g.welcome(ctx, m, home); code != identity.ExitOK || err != nil {
		return code, err
	}
	// 1/4 and 2/4: the agent and its login.
	c, code, err := g.chooseAgent(ctx, m, home, host, stderr)
	if c == nil {
		return code, err
	}

	// 3/4: its project.
	g.step(3, "Project")
	abs, test, err := g.project(c.name, home, host)
	if err != nil {
		return 0, err
	}

	// 4/4: its rules.
	g.step(4, "Rules")
	agentName := agentNameFor(abs)
	if test {
		agentName = guideSample
	}
	rc, err := g.rules(ctx, m, c.name, c.agent, abs)
	if err != nil {
		return 0, err
	}
	if rc.file != "" {
		if n := rulesFileName(rc.file); n != "" {
			agentName = n
		}
	}
	abs, err = g.projectFor(m, agentName, abs)
	if err != nil {
		return 0, err
	}
	if code, err := g.saveAgent(ctx, m, c.agent, c.command, agentName, abs, &rc, test, stderr); code != identity.ExitOK || err != nil {
		return code, err
	}
	g.linkProject(m, agentName, abs)
	rememberProject(home, abs)
	recordSampleGenerated(home, abs)
	return g.guideRecap(ctx, home, host, guideOutcome{name: c.name, agentName: agentName, abs: abs, rc: rc, home: home,
		rulesFile: savedRulesFile(m, agentName)})
}

// projectFor is the project the agent is set up in: abs, or, when the agent is already linked to another folder and
// the person answers No to moving it, that folder, so the rules, the link and the recap all name the same one.
func (g *walk) projectFor(m *config.Machine, name, abs string) (string, error) {
	uid, _ := config.InvokingUID()
	places := registry.Places{User: m.Registry.Value, UID: uid}
	old, err := places.ProjectOf(name)
	if err != nil || old == "" || sameDir(old, abs) {
		return abs, nil
	}
	yes, err := g.overwrite(name + "'s project is already " + tildeHome(old, m.Home))
	if err != nil {
		return "", err
	}
	if !yes {
		g.ok("Kept " + name + " in " + tildeHome(old, m.Home))
		return old, nil
	}
	return abs, nil
}

// linkProject links the agent to the project it was set up with, so tego run, tego rules check and tego rules edit by
// its name work in that project from any folder (registry.ProjectOf). A link that cannot be written is said in one
// line, and the agent still works from its project.
func (g *walk) linkProject(m *config.Machine, name, abs string) {
	if err := registry.WriteProject(m.Registry.Value, name, abs); err != nil {
		g.bad("Couldn't link " + name + " to " + tildeHome(abs, m.Home) + ": " + err.Error() + ". Run it from that folder.")
	}
}

// welcome greets, then checks that this machine can supervise an agent started from this shell. Anything but
// ExitOK ends the guide.
func (g *walk) welcome(ctx context.Context, m *config.Machine, home string) (int, error) {
	g.line("")
	g.top(g.bold + "Welcome to Tego" + g.offEsc)
	g.top("Four steps to supervise your first agent.")
	adoptInstallNoteNextToSelf(home)
	g.startRemovesOldLoginLine(home)
	pa, err := setupProbe(ctx, m)
	mark := func(color, sign, s string) { g.line("%s%s%s%s %s", colTop, color, sign, g.offEsc, s) }
	switch {
	case err != nil:
		return 0, err
	case pa.tier == "" && pa.outside:
		mark(g.red, "✗", "Tego can't supervise agents started from this shell.")
		if pa.scopeError != "" {
			g.line("%s  It is outside your user manager's cgroup, and tego could not open a user scope from it: %s",
				colTop, record.Printable(pa.scopeError))
		}
		if o := scopeOpener(); o.Command != "" {
			g.line("%s  Open one where it can, then run tego setup again: %s%s%s", colTop, g.bold, o.Command, g.offEsc)
		}
		return identity.ExitFinding, nil
	case pa.tier == "":
		mark(g.red, "✗", "This machine can't run supervised agents yet. tego machine check shows why.")
		return identity.ExitFinding, nil
	}
	mark(g.green, "✓", fmt.Sprintf("This machine can run Tego · %s protection, no root needed", backend.LevelName(pa.tier)))
	if pa.throughScope {
		// Outside the user manager's cgroup, with entry rehearsed and working: no blocker (ADR 0142).
		g.line("%s  %s", colTop, upperFirst(guide.ThroughScopeFact)+".")
	}
	return identity.ExitOK, nil
}

// chosenAgent is what the agent and login steps settled on: the agent, the command that starts it and the name the
// guide calls it by.
type chosenAgent struct {
	agent         guideAgent
	command, name string
}

// chooseAgent asks which agent to supervise, makes sure it is installed, and makes sure it has a login. Leaving an
// installer or a sign-in, or choosing "another agent" at the login, comes back to the first question. A nil choice
// ends the guide with the returned code and error; the demonstration agent ends it there too, as it has its own three
// steps (demonstration).
func (g *walk) chooseAgent(ctx context.Context, m *config.Machine, home string, host guideHost, stderr io.Writer) (*chosenAgent, int, error) {
	for {
		g.step(1, "Agent")
		items, agents, why := agentChoices(home)
		if why != "" {
			g.detail(why)
		}
		pick, err := g.chooseOne("Which agent do you want to supervise?", items)
		if err != nil {
			return nil, 0, err
		}
		c := &chosenAgent{agent: agents[pick], command: agents[pick].command}
		if c.agent.demo {
			code, err := g.demonstration(ctx, m, home, host, stderr)
			return nil, code, err
		}
		if c.agent.harness == "" {
			if c.command, err = g.askCommand(); err != nil {
				return nil, 0, err
			}
		}
		c.name = c.agent.label
		program := strings.Fields(c.command)[0]
		if c.agent.harness == "" {
			c.name = program
			c.agent.command = program
		}
		if code, err := g.installed(ctx, c.agent, c.name, program, home); errors.Is(err, errGuideBack) {
			continue
		} else if code != identity.ExitOK || err != nil {
			return nil, code, err
		}

		// 2/4: its login.
		g.step(2, "Login")
		if len(c.agent.logins) == 0 {
			g.ok("Nothing to log in to: " + c.name + " brings its own")
		} else if code, err := g.signIn(ctx, c.agent, home); errors.Is(err, errGuideBack) {
			continue
		} else if code != identity.ExitOK || err != nil {
			return nil, code, err
		}
		return c, identity.ExitOK, nil
	}
}

// askCommand asks for the command that starts an agent Tego does not know.
func (g *walk) askCommand() (string, error) {
	// The placeholder below is only an example: the test project has no bot.py, and a person without an agent account
	// who takes the placeholder reads it as the way to try Tego.
	g.detail("python3 bot.py is only an example. To try Tego on its test project, type: " + guideTestCommand)
	return g.typeText("What command starts it?", "python3 bot.py", false, func(s string) error {
		if strings.TrimSpace(s) == "" {
			return errors.New("type the command, for example python3 bot.py")
		}
		program := strings.Fields(s)[0]
		if strings.Contains(program, "/") && !filepath.IsAbs(program) {
			return errGuideRelativeProgram
		}
		return nil
	})
}

// guideOutcome is what the four steps decided, for the recap and the next steps.
type guideOutcome struct {
	name, agentName, abs string
	rc                   rulesChoice
	demo                 bool   // the demonstration agent: the guide runs it once, as the first governed run
	home                 string // the person's home, for the list of what Tego made
	rulesFile            string // where the saved rules are, for the person to read and edit; "" when unknown
}

// savedRulesFile is where saveAgent put the agent's rules, or "" when that cannot be said.
func savedRulesFile(m *config.Machine, name string) string {
	file, err := agentFile(m, name)
	if err != nil {
		return ""
	}
	if _, err := os.Stat(file); err != nil {
		return ""
	}
	return file
}

// demonstration is the three steps after the demonstration agent is picked: nothing to log in to, the test project, and
// rules Tego fixes (the demonstration's refused action is part of what it shows, so there is no rules question). The
// first run follows in guideRecap.
func (g *walk) demonstration(ctx context.Context, m *config.Machine, home string, host guideHost, stderr io.Writer) (int, error) {
	g.step(2, "Login")
	g.ok("Nothing to log in to: the demonstration agent runs on this machine, with no account and no network")

	g.step(3, "Project")
	dir, err := g.sampleProject(home)
	if err != nil {
		return 0, err
	}

	g.step(4, "Rules")
	rc := rulesChoice{label: "Demonstration rules", presets: []string{"no-secrets", "no-prod", "repo-only-writes"}, writeProject: true, demo: true,
		summary: "Writes only in " + guideDemoOut + "/ · never reads secrets · reaches no host"}
	if code, err := g.saveAgent(ctx, m, guideDemo, "", guideDemoName, dir, &rc, true, stderr); code != identity.ExitOK || err != nil {
		return code, err
	}
	rememberProject(home, dir)
	recordSampleGenerated(home, dir)
	return g.guideRecap(ctx, home, host, guideOutcome{name: guideDemo.label, agentName: guideDemoName, abs: dir, rc: rc, demo: true, home: home,
		rulesFile: savedRulesFile(m, guideDemoName)})
}

// guideRecap is the recap, the dashboard and what to type next. The person starts the session: Tego never starts the agent
// of the person's choice. The demonstration agent is Tego's own script, so the guide runs it once, after the recap, and
// the first run is then over when the guide ends.
func (g *walk) guideRecap(ctx context.Context, home string, host guideHost, o guideOutcome) (int, error) {
	if ctx.Err() != nil {
		return 0, errStopped
	}
	url, busProblem := g.dashboardStep(ctx, home)
	if ctx.Err() != nil {
		return 0, errStopped
	}
	if busProblem.found() {
		g.line("")
		writeUserBusProblem(g, busProblem, false)
	}
	g.readyPanel(home, host, o, url, busProblem)
	code := identity.ExitOK
	if o.demo {
		var err error
		if code, err = g.firstRun(ctx, o); err != nil {
			return 0, err
		}
	}
	g.nextSteps(host, o)
	return code, nil
}

// readyPanel prints what was set up: the agent, the project, the rules, where the dashboard is, and for a person on
// another system which shell the next commands are typed in.
func (g *walk) readyPanel(home string, host guideHost, o guideOutcome, url string, busProblem userBusProblem) {
	g.line("")
	g.line("%s%s%s%s", colTop, g.dim, strings.Repeat("─", 62), g.offEsc)
	g.line("")
	g.top(g.bold + "Ready" + g.offEsc)
	row := func(k, v string) { g.line("%s  %-12s%s", colTop, k, v) }
	row("Agent", o.agentName+" · "+o.name)
	row("Project", tildeHome(o.abs, home))
	row("Rules", o.rc.label)
	if o.rulesFile != "" {
		row("Rules file", tildeHome(o.rulesFile, home))
	}
	for i, v := range dashboardRows(host, url, busProblem, windowsNative(), g.dim, g.offEsc) {
		k := ""
		if i == 0 {
			k = "Dashboard"
		}
		row(k, v)
	}
	if host == hostWindows {
		row("Shell", "Tego's Linux, inside Windows · type exit to return to Windows")
	} else if host != hostLinux {
		row("Shell", "Tego's Linux VM · type exit to return to "+host.returnTo())
	}
}

// nextSteps prints the commands to type next: what the shell still needs, then the demonstration's or the agent's own.
func (g *walk) nextSteps(host guideHost, o guideOutcome) {
	g.line("")
	g.top(g.bold + "Next steps" + g.offEsc)
	next := func(what, c string) { g.line("%s  %-32s%s%s%s", colTop, what, g.bold, c, g.offEsc) }
	if g.pathExport != "" {
		next("Add the agent to this shell", "export PATH="+shellword.Quote(g.pathExport)+":\"$PATH\"")
	}
	if len(g.unsetLogins) > 0 {
		next("Use the saved login", unsetLine(guideShell(), g.unsetLogins))
	}
	if o.demo {
		next("Show what the run did", "tego receipt")
		next("Run it again", "cd "+shellword.Quote(o.abs)+" && tego run "+o.agentName)
		next("Edit the rules", "tego rules edit "+o.agentName)
		next("Supervise an agent of your own", "tego setup")
		g.line("")
		return
	}
	next("Run "+o.name+" under Tego", "cd "+shellword.Quote(o.abs)+" && tego run "+o.agentName)
	if host == hostWindows {
		g.detail("To start, copy the line above that begins with cd and press Enter.")
	}
	next("List your runs", "tego session list")
	next("Show the last run", "tego receipt")
	next("Edit the rules", "tego rules edit "+o.agentName)
	g.line("")
}

// firstRun runs the demonstration agent under its rules, once: the terminal is handed to the run as it is to a sign-in,
// and comes back when the run ends. A run that fails or is stopped with Ctrl-C ends in a line saying how to run it
// again; the guide's next steps still follow.
func (g *walk) firstRun(ctx context.Context, o guideOutcome) (int, error) {
	g.line("")
	g.top(g.bold + "First run" + g.offEsc)
	g.detail("Tego runs the demonstration agent now, under the rules above. It tries one action they allow and one they refuse.")
	g.detail(`Look for two lines below, "allowed" and "refused". A "Permission denied" message beside "refused" is the refusal working: it is not an error.`)
	if g.tty {
		g.detail("Press Ctrl-C to stop it and come back here.")
	}
	g.line("")
	began := time.Now()
	err := g.handoff(func() error { return guideDemoRun(ctx, o.abs, o.agentName) })
	if ctx.Err() != nil {
		return 0, errStopped
	}
	if err != nil {
		g.line("")
		g.bad("The demonstration run did not finish: " + err.Error())
		g.detail("Run it again with the command under Next steps.")
		return identity.ExitFinding, nil
	}
	g.line("")
	// The sentence is built from the run's own record: the same refused count the run's closing line shows.
	out, known := guideDemoOutcome(ctx, o.agentName, began)
	g.ok(demoFinishedSentence(out, known))
	recordSampleGenerated(o.home, o.abs) // what the demonstration agent wrote in the sample is Tego's too
	return identity.ExitOK, nil
}
