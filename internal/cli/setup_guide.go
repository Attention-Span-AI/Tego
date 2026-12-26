// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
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

// tego setup's guide: it finds the agent and the project, shows them with their rules on one screen (setup_screen.go,
// which tego claude shows too), and starts the agent. Then the dashboard and what to type next. This file is the flow.
// The pieces are beside it: setup_guide_agents.go (the agents it knows), _screen.go and _questions.go (what it prints
// and asks), _install.go and _signin.go (the program and the login), _project.go and _rules.go, _dashboard.go,
// _process.go (every program it starts) and _files.go (how it reads and writes the person's files).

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

// runSetupGuide is tego setup: it asks before it changes anything and before it starts the agent.
func runSetupGuide(ctx context.Context, in io.Reader, stdout, stderr io.Writer, tty bool) int {
	return runWalk(ctx, in, stdout, stderr, tty, "tego setup", (*walk).guide)
}

// runWalk talks to the person through steps, for the command named self, and gives the terminal back as it found it.
func runWalk(ctx context.Context, in io.Reader, stdout, stderr io.Writer, tty bool, self string,
	steps func(*walk, context.Context, io.Writer) (int, error)) int {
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
		message(stderr, "", 0, 0, self+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	g.terminal = term
	if term != nil {
		defer func() { _ = term.close() }()
	}
	code, err := steps(g, ctx, stderr)
	if ctx.Err() != nil {
		err = errStopped
	}
	switch {
	case errors.Is(err, errGuideOver):
		return code
	case errors.Is(err, errStopped):
		g.line("")
		g.line("%s%s✗%s Stopped. Run %s to pick up again.", colTop, g.red, g.offEsc, self)
		return identity.ExitFinding
	case err != nil:
		message(stderr, "", 0, 0, self+": "+err.Error(), codeIO)
		return identity.ExitError
	}
	return code
}

// guide is tego setup: the agent and the project, found or asked for, the start screen, and what comes after it. A
// question the person leaves is errStopped; a finding or an error ends with its exit code.
func (g *walk) guide(ctx context.Context, stderr io.Writer) (int, error) {
	m, cds, err := loadMachine(config.TrustWarn)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: machine config: "+err.Error(), config.CodeUntrusted)
		return identity.ExitError, nil
	}
	defer recordConfigDirMade(m.Home, configDirExists(m.Home))
	host := setupHost()
	g.line("")
	g.top(g.bold + "Welcome to Tego" + g.offEsc)
	adoptInstallNoteNextToSelf(m.Home)
	g.startRemovesOldLoginLine(m.Home)
	if code, err := g.machine(ctx, m, "tego setup"); code != identity.ExitOK || err != nil {
		return code, err
	}
	g.machineReady()
	c, code, err := g.findAgent(ctx, m, stderr)
	if c == nil {
		return code, err
	}
	project, err := g.projectHere(c.name, m.Home, host)
	if err != nil {
		return 0, err
	}
	p, err := g.planFor(m, c, project)
	if err != nil {
		return 0, err
	}
	start, code, err := g.startScreen(ctx, m, host, p, stderr)
	if code != identity.ExitOK || err != nil {
		return code, err
	}
	return g.guideRecap(ctx, m.Home, host, guideOutcome{name: p.name, agentName: p.rulesName, abs: p.project, home: m.Home,
		first: p.agent.first, start: start, again: againLine(m, p)})
}

// findAgent is the one agent that is installed and signed in here; with none or several, it asks.
func (g *walk) findAgent(ctx context.Context, m *config.Machine, stderr io.Writer) (*chosenAgent, int, error) {
	saved := readSavedLogins(m.Home, nil)
	var found []guideAgent
	for _, a := range guideAgents {
		if a.harness != "" && agentState(a, m.Home, saved).ready() {
			found = append(found, a)
		}
	}
	if len(found) != 1 {
		return g.pickAgent(ctx, m, stderr)
	}
	c := &chosenAgent{agent: found[0], command: found[0].command, name: found[0].label}
	if code, err := g.ready(ctx, c, m.Home); code != identity.ExitOK || err != nil {
		return nil, code, err
	}
	return c, identity.ExitOK, nil
}

// projectFor is the project the agent is set up in: abs, or, when the agent is already linked to another folder and
// the person answers No to moving it, that folder, so the rules, the link and the recap all name the same one.
func (g *walk) projectFor(m *config.Machine, name, abs string) (string, error) {
	old, err := userPlaces(m).ProjectOf(name)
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
// line, and the agent still works from its project. A way that goes through a link an agent may have made was on the
// screen with the folder it leads to (drawPlan): that folder is kept, so the person is asked about it once.
func (g *walk) linkProject(m *config.Machine, name, abs string) {
	if link, _ := userPlaces(m).LedBy(name, abs); link != "" {
		abs = linksFollowed(abs)
	}
	if err := registry.WriteProject(m.Registry.Value, name, abs); err != nil {
		g.bad("Couldn't link " + name + " to " + tildeHome(abs, m.Home) + ": " + err.Error() + ". Run it from that folder.")
	}
}

// machine checks that this machine can supervise an agent started from this shell, for the command named self, and says
// why when it cannot. Anything but ExitOK ends the guide.
func (g *walk) machine(ctx context.Context, m *config.Machine, self string) (int, error) {
	pa, err := setupProbe(ctx, m)
	if err != nil {
		return 0, err
	}
	in := guideInputsFor(m)
	g.check = &machineCheck{in: in, fresh: freshCheck(in, pa), found: pa}
	if pa.tier != "" {
		return identity.ExitOK, nil
	}
	g.storeCheck()
	bad := func(s string) { g.line("%s%s✗%s %s", colTop, g.red, g.offEsc, s) }
	if !pa.outside {
		bad("This machine can't run supervised agents yet. tego machine check shows why.")
		return identity.ExitFinding, nil
	}
	bad("Tego can't supervise agents started from this shell.")
	if pa.scopeError != "" {
		g.line("%s  It is outside your user manager's cgroup, and tego could not open a user scope from it: %s",
			colTop, record.Printable(pa.scopeError))
	}
	if o := scopeOpener(); o.Command != "" {
		g.line("%s  Open one where it can, then run %s again: %s%s%s", colTop, self, g.bold, o.Command, g.offEsc)
	}
	return identity.ExitFinding, nil
}

// machineReady says what machine found on a machine that can.
func (g *walk) machineReady() {
	pa := g.check.found
	g.line("%s%s✓%s This machine can run Tego · %s protection, no root needed", colTop, g.green, g.offEsc, backend.LevelName(pa.tier))
	if pa.throughScope {
		// Outside the user manager's cgroup, with entry rehearsed and working: no blocker (ADR 0142).
		g.line("%s  %s", colTop, upperFirst(guide.ThroughScopeFact)+".")
	}
}

// machineCheck is the check the guide made and the inputs it was made with, kept until storeCheck.
type machineCheck struct {
	in    guide.Inputs
	fresh guide.Check
	found probeAnswer
}

// storeCheck stores the guide's check, as the checklist does (runSetup): the dashboard's guide reads only stored
// files, and without it names tego setup as the next step to a person who has just run it. It is called where the
// guide ends at its first screen and before the recap starts the dashboard, never on a stop, so a stopped guide leaves
// no file behind.
func (g *walk) storeCheck() {
	c := g.check
	if c == nil {
		return
	}
	g.check = nil
	if why := storeFreshCheck(c.in, c.fresh); why != "" {
		g.detail("This check was not stored, so the dashboard will not see it: " + record.Printable(why))
	}
}

// chosenAgent is an agent, the command that starts it and the name the guide calls it by.
type chosenAgent struct {
	agent         guideAgent
	command, name string
}

// program is the program the agent's command starts, without its folder.
func (c *chosenAgent) program() string { return programOf(strings.Fields(c.command)) }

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

// guideOutcome is what the guide set up, for the recap and the next steps.
type guideOutcome struct {
	name, agentName, abs string
	demo                 bool   // the demonstration agent: the guide runs it once, as the first governed run
	home                 string // the person's home, for the list of what Tego made
	rules                string // what the demonstration's rules are called
	rulesFile            string // where they are, for the person to read and edit; "" when unknown
	first                string // guideAgent.first
	start                bool   // the person said to start the agent
	again                string // what starts the agent from now on
}

// againLine is the command that starts the plan's agent from now on, from any folder: tego and the agent's name, which
// takes the rules of the folder, or tego run and the rules' name where that would not take these. The Mac's tego and the
// one in Windows go to the project by themselves.
func againLine(m *config.Machine, p *startPlan) string {
	start := "tego run " + p.rulesName
	if p.agent.harness != "" {
		if names := rulesIn(m, p.agent, linksFollowed(p.project)); len(names) == 1 && names[0] == p.rulesName {
			start = "tego " + p.agent.command
		}
	}
	if setupHost().typedOutside() {
		return start
	}
	return "cd " + shellword.Quote(p.project) + " && " + start
}

// editLine is the command that opens the plan's rules and checks them again. It names their file: one with a mistake may
// have no name that can be read. The check follows the folder it is typed in.
func editLine(m *config.Machine, p *startPlan) string {
	file, err := agentFile(m, p.rulesName)
	if err != nil {
		return "Their name: " + p.rulesName
	}
	edit := "tego rules edit " + typedPath(file, m.Home)
	if wd, err := os.Getwd(); err == nil && !setupHost().typedOutside() && !sameDir(wd, p.project) {
		edit = "cd " + shellword.Quote(p.project) + " && " + edit
	}
	return record.Printable("To edit them: " + edit)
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

// demonstration is the way for a person with no agent: nothing to log in to, the test project, and rules Tego fixes (the
// demonstration's refused action is part of what it shows, so there is no rules question). The first run follows in
// guideRecap.
func (g *walk) demonstration(ctx context.Context, m *config.Machine, host guideHost, stderr io.Writer) (int, error) {
	g.ok("Nothing to log in to: the demonstration agent runs on this machine, with no account and no network")
	dir, err := g.sampleProject(m.Home)
	if err != nil {
		return 0, err
	}
	rc := rulesChoice{label: "Demonstration rules", presets: []string{"no-secrets", "no-prod", "repo-only-writes"}, writeProject: true, demo: true}
	if code, err := g.saveAgent(ctx, m, guideDemo, "", guideDemoName, dir, &rc, stderr); code != identity.ExitOK || err != nil {
		return code, err
	}
	g.detail("Writes only in " + guideDemoOut + "/ · never reads secrets · reaches no host")
	rememberProject(m.Home, dir)
	recordSampleGenerated(m.Home, dir)
	return g.guideRecap(ctx, m.Home, host, guideOutcome{name: guideDemo.label, agentName: guideDemoName, abs: dir, demo: true, home: m.Home,
		rules: rc.label, rulesFile: savedRulesFile(m, guideDemoName)})
}

// guideRecap is the dashboard, the agent's first session when the person said to start it, and what to type next. The
// demonstration agent is Tego's own script, so the guide runs it once, and the first run is then over when the guide
// ends.
func (g *walk) guideRecap(ctx context.Context, home string, host guideHost, o guideOutcome) (int, error) {
	if ctx.Err() != nil {
		return 0, errStopped
	}
	g.storeCheck()
	url, busProblem := g.dashboardStep(ctx, home)
	if ctx.Err() != nil {
		return 0, errStopped
	}
	if busProblem.found() {
		g.line("")
		writeUserBusProblem(g, busProblem, false)
	} else if url == "" && g.tty {
		g.line("")
		writeDashboardFailure(ctx, g, home, g.todo)
	}
	g.readyPanel(home, host, o, url, busProblem)
	code := identity.ExitOK
	started := false
	var err error
	switch {
	case o.demo:
		code, err = g.firstRun(ctx, o)
	case o.start:
		started, err = g.firstSession(ctx, o)
	}
	if err != nil {
		return 0, err
	}
	g.nextSteps(home, host, o, started)
	return code, nil
}

// readyPanel prints where the dashboard is and, for a person on another system, which shell the next commands are typed
// in. For the demonstration agent, which has no start screen, it also says what was set up.
func (g *walk) readyPanel(home string, host guideHost, o guideOutcome, url string, busProblem userBusProblem) {
	g.line("")
	g.line("%s%s%s%s", colTop, g.dim, strings.Repeat("─", 62), g.offEsc)
	g.line("")
	g.top(g.bold + "Ready" + g.offEsc)
	row := func(k, v string) { g.line("%s  %-12s%s", colTop, k, v) }
	if o.demo {
		row("Agent", o.agentName+" · "+o.name)
		row("Project", tildeHome(o.abs, home))
		row("Rules", o.rules)
		if o.rulesFile != "" {
			row("Rules file", tildeHome(o.rulesFile, home))
		}
	}
	for i, v := range dashboardRows(host, url, busProblem, windowsNative(), g.dim, g.offEsc) {
		k := ""
		if i == 0 {
			k = "Dashboard"
		}
		row(k, v)
	}
	switch host {
	case hostWindows:
		row("Shell", "Tego's Linux, inside Windows · type exit to return to Windows")
	case hostMac:
		row("Shell", "Tego's Linux VM · type exit to return to "+host.returnTo())
	case hostLinux, hostWSL: // the person's own shell
	}
}

// next prints one command to type, and what it does.
func (g *walk) next(what, c string) {
	g.line("%s  %-32s%s%s%s", colTop, what, g.bold, c, g.offEsc)
}

// shellSteps prints what the shell the person types in still needs: the way to tego and to the agent, and a login set
// there that would win over the one just saved.
func (g *walk) shellSteps() {
	switch dir := g.missingTegoDir(); {
	case dir != "":
		g.windowSteps(dir)
	case g.pathExport != "":
		g.next("Add the agent to this shell", "export PATH="+shellword.Quote(g.pathExport)+":\"$PATH\"")
	}
	if len(g.unsetLogins) > 0 {
		g.next("Use the saved login", unsetLine(guideShell(), g.unsetLogins))
	}
}

// nextSteps prints the commands to type next: what the shell still needs, then the demonstration's or the agent's own.
// started says that the guide made a run of the agent.
func (g *walk) nextSteps(home string, host guideHost, o guideOutcome, started bool) {
	g.line("")
	g.top(g.bold + "Next steps" + g.offEsc)
	next := g.next
	g.shellSteps()
	if o.demo {
		next("Show what the run did", "tego receipt")
		next("Run it again", "cd "+shellword.Quote(o.abs)+" && tego run "+o.agentName)
		next("Edit the rules", "tego rules edit "+o.agentName)
		if back := bringBack(host, home, o.abs); back != "" {
			next("Bring the work back", back)
		}
		next("Supervise an agent of your own", "tego setup")
		g.line("")
		return
	}
	run := "Run " + o.name + " under Tego"
	if started {
		run = "Run " + o.name + " again"
	}
	next(run, o.again)
	if host == hostWindows {
		g.detail("To start, copy the line above that begins with cd and press Enter.")
	}
	if o.first != "" && !started {
		g.detail(o.first)
	}
	next("List your runs", "tego session list")
	next("Show the last run", "tego receipt")
	next("Edit the rules", "tego rules edit "+o.agentName)
	if back := bringBack(host, home, o.abs); back != "" {
		next("Bring the work back", back)
	}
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
	err := g.handoff(func() error { return guideRun(ctx, o.abs, o.agentName, nil) })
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
