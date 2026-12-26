// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/nextrun"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// tego claude, tego codex and tego pi: tego in front of the command a person already uses. The agent starts under the
// rules of the folder they are in, through tego run (ADR 0142).

func init() {
	for _, a := range guideAgents {
		if a.harness != "" {
			register(cmdAgent(a))
		}
	}
}

// cmdAgent is the command named after agent a. Its words are the agent's, -h too, so Tego's page is tego help <name>.
func cmdAgent(a guideAgent) func() Command {
	return func() Command {
		return Command{
			Name:         a.command,
			HoldsSecrets: true,
			Supervises:   true,
			Passthrough:  true,
			Summary:      "start " + a.label + " in this folder, under its rules",
			Help:         func(w io.Writer) { writeAgentHelp(w, a) },
			Raw: func(ctx context.Context, args []string, stdout, stderr io.Writer) int {
				return agentStart{agent: a, words: args}.startHere(ctx, stdout, stderr)
			},
		}
	}
}

// writeAgentHelp is `tego help claude`.
func writeAgentHelp(w io.Writer, a guideAgent) {
	fmt.Fprintf(w, `usage: tego %[1]s [<arguments of %[1]s>]

Starts %[2]s in this folder, under the rules Tego keeps for it. The first time in a
folder it shows the rules and waits for Enter; after that it starts at once.

Every word after %[1]s goes to %[2]s: tego %[1]s --help is its own help.
The options of a run stay on tego run: tego run %[1]s --record summary
To change the rules: tego rules edit <the name tego %[1]s shows>
`, a.command, a.label)
}

// agentStart is one start of an agent by its name.
type agentStart struct {
	agent   guideAgent
	words   []string // tego claude WORDS: they follow the command the rules hold
	command []string // tego run claude -- COMMAND: it takes the place of the command the rules hold
	flags   []string // tego run's own options
	shown   bool     // the start screen has said where the agent starts and under which rules
}

// isNamed reports whether tego <arg> starts a.
func (a guideAgent) isNamed(arg string) bool { return a.harness != "" && a.command == arg }

// agentNamed is the agent that arg, tego run's argument, names: one Tego knows by its command, unless rules have that
// name.
func agentNamed(arg string) (guideAgent, bool) {
	i := slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.isNamed(arg) })
	if i < 0 {
		return guideAgent{}, false
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return guideAgent{}, false // tego run says what is wrong with it
	}
	_, rerr := resolveContract(arg, false, m)
	return guideAgents[i], rerr != nil && rerr.Code == registry.CodeNotFound
}

// agentForRun is the start that tego run <agent> stands for, with the options fs was given. It is false when args[0]
// names no agent.
func agentForRun(fs *flag.FlagSet, args []string) (agentStart, bool) {
	a, ok := agentNamed(args[0])
	if !ok {
		return agentStart{}, false
	}
	s := agentStart{agent: a, command: args[1:]}
	fs.Visit(func(f *flag.Flag) { s.flags = append(s.flags, "--"+f.Name+"="+f.Value.String()) })
	return s, true
}

// startHere starts the agent under the rules of the folder the person is in.
func (s agentStart) startHere(ctx context.Context, stdout, stderr io.Writer) int {
	cmd := "tego " + s.agent.command
	if s.refused(stderr) {
		return identity.ExitError
	}
	if gone := folderGone(); gone != "" {
		message(stderr, "", 0, 0, cmd+": "+gone, codeIO)
		return identity.ExitError
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		configRefused(stderr, cmd, err)
		return identity.ExitError
	}
	names := linkedRules(m, s.agent)
	if s.direct(m, names, guideInteractive(stdout)) {
		return s.startUnder(ctx, m, names[0], stdout, stderr)
	}
	switch {
	case guideInteractive(stdout):
		return s.ask(ctx, m, names, os.Stdin, stdout, stderr, true)
	case len(names) == 0 && os.Getenv("TEGO_YES") == "1":
		return s.takeDefaults(ctx, m, stdout, stderr)
	case len(names) == 0:
		wd, _ := os.Getwd()
		message(stderr, "", 0, 0, fmt.Sprintf("%s: there are no rules for %s in %s yet; type %s in a terminal once, or set TEGO_YES=1 to take the rules Tego would offer there",
			cmd, s.agent.label, tildeHome(wd, m.Home), cmd), registry.CodeNotFound)
		if places, err := registryPlaces(m); err == nil {
			for _, l := range listRulesFor(places, "tego run", s.agent.command, s.agent.label, m.Home) {
				fmt.Fprintln(stderr, record.Printable(l))
			}
		}
		return identity.ExitError
	}
	var lines []string
	for _, n := range names {
		lines = append(lines, "tego run "+n)
	}
	message(stderr, "", 0, 0, fmt.Sprintf("%s: several rules start %s in %s; name the ones you mean: %s",
		cmd, s.agent.label, tildeHome(userLinks(m).folder(names[0]), m.Home), strings.Join(lines, " or ")), registry.CodeAmbiguous)
	return identity.ExitError
}

// direct reports whether the agent starts under names without a question: there is one set of rules, and nothing a
// person at a terminal has to give first, a login or rules that can be read.
func (s agentStart) direct(m *config.Machine, names []string, atTerminal bool) bool {
	if len(names) != 1 || atTerminal && registryRules(m, names[0]) == nil {
		return false
	}
	_, missing := loginMissing(m, s.agent, names[0])
	return !missing || !atTerminal
}

// ask is the start in a folder with no rules for the agent, with several (names), or with rules that do not start as
// they are (direct): one question, the start screen, or both, and then the run.
func (s agentStart) ask(ctx context.Context, m *config.Machine, names []string, in io.Reader, stdout, stderr io.Writer, tty bool) int {
	var under string // the rules to start under
	code := runWalk(rehearseUserScope(ctx, stderr), in, stdout, stderr, tty, "tego "+s.agent.command,
		func(g *walk, ctx context.Context, stderr io.Writer) (int, error) {
			saved := ""
			if len(names) > 0 {
				name, err := g.whichRules(names)
				if err != nil {
					return 0, err
				}
				if s.direct(m, []string{name}, true) {
					under = name
					return identity.ExitOK, nil
				}
				saved = name
			}
			p, code, err := s.firstStart(ctx, g, m, saved, stderr)
			if p != nil {
				under = p.rulesName
				if p.agent.command != s.agent.command && len(s.words) > 0 {
					g.todo("The words after tego " + s.agent.command + " were for " + s.agent.label + ": " + p.name + " starts without them.")
					s.words = nil
				}
				s.agent, s.shown = p.agent, true
			}
			return code, err
		})
	if code != identity.ExitOK || under == "" {
		return code
	}
	return s.startUnder(ctx, m, under, stdout, stderr)
}

// firstStart shows the start screen and does what the person says: for the rules called saved, which do not start as they
// are, or, with "", for the folder they are in or the project they pick. The plan is nil when nothing is to start.
func (s agentStart) firstStart(ctx context.Context, g *walk, m *config.Machine, saved string, stderr io.Writer) (*startPlan, int, error) {
	defer recordConfigDirMade(m.Home, configDirExists(m.Home))
	adoptInstallNoteNextToSelf(m.Home)
	if code, err := g.machine(ctx, m, "tego "+s.agent.command); code != identity.ExitOK || err != nil {
		return nil, code, err
	}
	c := &chosenAgent{agent: s.agent, command: s.agent.command, name: s.agent.label}
	if _, err := guideLookPath(c.command); err != nil || programOfProject(c.command, m.Home) != "" {
		if code, err := g.ready(ctx, c, m.Home); code != identity.ExitOK || err != nil {
			return nil, code, err
		}
	}
	host := setupHost()
	var p *startPlan
	if saved != "" {
		p = savedPlan(m, c, saved)
	} else {
		project, err := g.projectHere(c.name, m.Home, host)
		if err != nil {
			return nil, 0, err
		}
		if p, err = g.planFor(m, c, project); err != nil {
			return nil, 0, err
		}
	}
	start, code, err := g.startScreen(ctx, m, host, p, stderr)
	if code != identity.ExitOK || err != nil {
		return nil, code, err
	}
	g.storeCheck()
	g.shellSteps()
	if wd, _ := os.Getwd(); !start || !sameDir(wd, p.project) {
		g.next("Next time", againLine(m, p))
	}
	if !start {
		return nil, identity.ExitOK, nil
	}
	if p.agent.first != "" {
		g.detail(p.agent.first)
	}
	g.top("Watch it in your browser: " + dashboardWords(host))
	g.line("")
	return p, identity.ExitOK, nil
}

// dashboardWords is the command that opens the dashboard, and where to type it when that is not here.
func dashboardWords(host guideHost) string {
	switch host {
	case hostMac:
		return "tego dashboard, typed on your Mac"
	case hostWindows:
		return "tego dashboard, typed in Windows"
	case hostLinux, hostWSL:
	}
	return "tego dashboard"
}

// takeDefaults is the start screen with nobody to ask, which TEGO_YES=1 says to take as it is. It picks no project,
// installs nothing, signs nobody in and replaces no rules: each of those takes a person.
func (s agentStart) takeDefaults(ctx context.Context, m *config.Machine, stdout, stderr io.Writer) int {
	cmd := "tego " + s.agent.command
	not := func(why, code string) int {
		message(stderr, "", 0, 0, cmd+": "+why, code)
		return identity.ExitError
	}
	wd, _ := os.Getwd()
	if !isProject(wd, m.Home) {
		return not(tildeHome(wd, m.Home)+" is not a project folder, and TEGO_YES=1 picks none; go to your project first", codeUsage)
	}
	if _, err := guideLookPath(s.agent.command); err != nil {
		return not(s.agent.command+" is not installed, and TEGO_YES=1 installs nothing; type "+cmd+" in a terminal once", codeUsage)
	}
	if why := programOfProject(s.agent.command, m.Home); why != "" {
		return not(why, config.CodeUntrusted)
	}
	if way := agentsWay(m, wd); way != "" {
		return not(way+" TEGO_YES=1 does not answer that; type "+cmd+" in a terminal once", codeUsage)
	}
	g := newWalk(strings.NewReader(""), stderr, false)
	g.ctx = ctx
	p, err := g.planFor(m, &chosenAgent{agent: s.agent, command: s.agent.command, name: s.agent.label}, wd)
	if err != nil {
		return not(err.Error(), codeIO)
	}
	if p.login == "" {
		return not("there is no login for "+s.agent.label+", and TEGO_YES=1 signs nobody in; type "+cmd+" in a terminal once", codeUsage)
	}
	if savedRulesFile(m, p.rulesName) != "" {
		return not("rules named "+p.rulesName+" are there already, and TEGO_YES=1 replaces none; type "+cmd+" in a terminal once", codeUsage)
	}
	rt, code := p.compile(m, stderr)
	if code != identity.ExitOK {
		return code
	}
	defer recordConfigDirMade(m.Home, configDirExists(m.Home))
	g.top("TEGO_YES=1: nobody is asked, so Tego takes these rules.")
	g.drawPlan(m, p, rt)
	if _, code, err := g.doPlan(ctx, m, p, false, stderr); err != nil {
		return not(err.Error(), codeIO)
	} else if code != identity.ExitOK {
		return code
	}
	s.shown = true
	return s.startUnder(ctx, m, p.rulesName, stdout, stderr)
}

// refused says why no agent can be started from here: this process is inside a run, or is root for another user, whose
// rules and record would become root's.
func (s agentStart) refused(stderr io.Writer) bool {
	if a := selfAnswer(); !a.Outside() {
		message(stderr, "", 0, 0, notOutside(s.agent.command, a, "cannot start another agent", "nothing was started", ""), codeGoverned)
		return true
	}
	if uid, _ := config.InvokingUID(); learnEUID() == 0 && uid != 0 {
		message(stderr, "", 0, 0, fmt.Sprintf("tego %s: as root for another user, the agent and its record would be root's; "+
			"type it without sudo", s.agent.command), codePrivilege)
		return true
	}
	return false
}

// startUnder is tego run for the rules called name, in their project. It goes on in this process, so signals, the
// terminal and the exit code are tego run's.
func (s agentStart) startUnder(ctx context.Context, m *config.Machine, name string, stdout, stderr io.Writer) int {
	cmd := "tego " + s.agent.command
	typedIn, _ := os.Getwd()
	if _, rerr := enterProject(name, m); rerr != nil {
		printRefusedName(stderr, cmd, name, m, rerr)
		return identity.ExitError
	}
	command := s.command
	if c := registryRules(m, name); c != nil {
		if why := programOfProject(c.Command[0], m.Home); why != "" {
			message(stderr, "", 0, 0, cmd+": "+why, config.CodeUntrusted)
			return identity.ExitError
		}
		if len(s.words) > 0 {
			if filepath.Base(c.Command[0]) != s.agent.command {
				message(stderr, "", 0, 0, fmt.Sprintf("%s: the rules %s start %s in a shell line, which takes no more words; type %s",
					cmd, name, s.agent.label, runAgain(runOptions{contract: name, given: append([]string{s.agent.command}, s.words...)}, "")), codeUsage)
				return identity.ExitUsage
			}
			command = append(slices.Clone(c.Command), s.words...)
		}
	}
	if !s.shown {
		project := userLinks(m).folder(name)
		here := sameDir(typedIn, project)
		outside := setupHost().typedOutside() // tego setup, typed there, asks for the project first
		change := "Change them: tego setup"
		switch {
		case outside:
			change = "Change them: tego rules edit " + name
		case !here:
			change += ", typed there"
		}
		fmt.Fprintln(stderr, record.Printable(fmt.Sprintf("%s in %s, under the rules %s. %s", s.agent.label, tildeHome(project, m.Home), name, change)))
		if !here && !outside {
			fmt.Fprintln(stderr, "For this folder alone: tego setup")
		}
	}
	args := slices.Clone(s.flags)
	if line := hostsNotFound(ctx, registryRules(m, name)); line != "" {
		fmt.Fprintln(stderr, record.Printable(line))
		args = append(args, "--offline") // a host that is found later is let in then
	}
	args = append(args, name)
	if len(command) > 0 {
		args = append(append(args, "--"), command...)
	}
	// A user scope is entered by starting tego again with this line (enterUserScope).
	ctx = context.WithValue(ctx, scopeKey{}, scopeInvocation{argv: append([]string{"tego", "run"}, args...)})
	if agentRun != nil {
		return agentRun(ctx, args, stdout, stderr)
	}
	code, _ := runCommand(ctx, "run", cmdRun(), args, stdout, stderr)
	return code
}

// hostsNotFound is one line about the hosts of the rules c that have no address here, "" when there are none: tego run
// would not start for one, and a company network may answer for no package registry while the agent's model is there.
func hostsNotFound(ctx context.Context, c *agent.Contract) string {
	if c == nil || c.Net == nil {
		return ""
	}
	var missing []string
	for _, u := range nextrun.UnresolvedHosts(ctx, ruleResolver, append(slices.Clone(c.Net.Allow), c.Net.Ask...), nextrun.HostBudget) {
		if hostWords[u.Host+":443"] != "" { // an agent's own model or sign-in
			return u.Host + " is not found from here. Is this computer online?"
		}
		missing = append(missing, u.Host)
	}
	switch len(missing) {
	case 0:
		return ""
	case 1:
		return missing[0] + " is not found from here: the agent starts without it."
	}
	return strings.Join(missing, ", ") + " are not found from here: the agent starts without them."
}

// agentRun, set by this package's tests, stands in for tego run.
var agentRun func(ctx context.Context, args []string, stdout, stderr io.Writer) int

// programOfProject says why the program the rules name must not be started, "" when it may: a name is looked for on the
// PATH, and a PATH that leads into the project (node_modules/.bin, a relative folder) would let the project choose what
// runs as the agent. The project is the folder the person is in, and the ones they picked. Their home, or a folder that
// holds it, is none: the programs there, ~/.local/bin/claude for one, are their own, unless a relative folder on the PATH
// brings them. A path in the rules is the person's own choice; what its first line starts it with is not.
func programOfProject(program, home string, picked ...string) string {
	wd, err := os.Getwd()
	if err != nil {
		return ""
	}
	projects := slices.DeleteFunc(append([]string{wd}, picked...), func(dir string) bool {
		return !offersThisFolder(linksFollowed(dir), linksFollowed(home))
	})
	within := func(p string, dirs ...string) bool {
		return slices.ContainsFunc(dirs, func(dir string) bool {
			return subpath.Within(p, dir) || subpath.Within(linksFollowed(p), linksFollowed(dir))
		})
	}
	name := program
	if strings.Contains(program, "/") {
		name = startedWith(program)
	}
	for i := 0; i < 4 && name != ""; i++ { // as deep as the kernel follows first lines
		abs, which, repair, relative := name, name, "", false
		if !filepath.IsAbs(name) {
			if abs, relative = firstOnPath(name, wd); abs == "" {
				return "" // tego run says that it is not installed
			}
			which = "the first " + name + " on your PATH, " + abs + ","
			repair = ". Install " + programLabel(name) + " for yourself, or take that folder off your PATH"
		}
		if within(abs, projects...) || relative && within(abs, wd) {
			return which + " belongs to this project, so the project would decide what runs; nothing was started" + repair
		}
		name = startedWith(abs)
	}
	return ""
}

// startedWith is the program that the first line of a script starts it with: node, to be found on the PATH, for
// #!/usr/bin/env node, the path that is written there for any other, "" for none.
func startedWith(script string) string {
	f, err := os.Open(script)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() // read only
	b := make([]byte, 256)           // as much of the line as the kernel reads
	n, _ := io.ReadFull(f, b)
	line, _, _ := strings.Cut(string(b[:n]), "\n")
	line, isScript := strings.CutPrefix(line, "#!")
	words := strings.Fields(line)
	if !isScript || len(words) == 0 || !filepath.IsAbs(words[0]) {
		return ""
	}
	if filepath.Base(words[0]) != "env" {
		return words[0]
	}
	for _, w := range words[1:] {
		if !strings.HasPrefix(w, "-") && !strings.Contains(w, "=") {
			return w
		}
	}
	return ""
}

// firstOnPath is the program a run started in wd finds under this name, "" for none, and whether a relative folder on the
// PATH brought it. The walk is the one the rules are compiled with (pkg/spec/agent, searchPath): an empty element of the
// PATH is the folder the run is in.
func firstOnPath(program, wd string) (found string, relative bool) {
	for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
		relative = !filepath.IsAbs(dir)
		if relative {
			dir = filepath.Join(wd, dir)
		}
		p := filepath.Join(dir, program)
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return p, relative
		}
	}
	return "", false
}

// links is the person's own registry, where tego setup links rules to a folder. A project's own rules are not in it: what
// a repository brings with it never decides how an agent runs there.
type links struct{ registry.Places }

func userLinks(m *config.Machine) links { return links{userPlaces(m)} }

// folder is the project the rules called name are linked to, "" for none or one that is gone.
func (l links) folder(name string) string {
	dir, err := l.ProjectOf(name)
	if err != nil {
		return ""
	}
	return dir
}

// linkedFolders are the names of the rules in the person's registry by the folder they are linked to, its links followed.
func linkedFolders(m *config.Machine) map[string][]string {
	linked := map[string][]string{}
	at := userLinks(m).Projects()
	for _, n := range slices.Sorted(maps.Keys(at)) {
		linked[at[n]] = append(linked[at[n]], n)
	}
	return linked
}

// rulesIn are the names of the rules for agent a in the folder dir. The ones named after the folder win over others.
// Rules that do not load are taken where no others are, so that tego run says what is wrong with them.
func rulesIn(m *config.Machine, a guideAgent, dir string) []string {
	return rulesAmong(m, a, dir, linkedFolders(m)[dir])
}

func rulesAmong(m *config.Machine, a guideAgent, dir string, linked []string) []string {
	var names, broken []string
	for _, n := range linked {
		switch c := registryRules(m, n); {
		case c == nil:
			if is := programInText(m, n); is == "" || is == a.command {
				broken = append(broken, n)
			}
		case rulesAreFor(c, a):
			names = append(names, n)
		}
	}
	if len(names) == 0 {
		names = broken
	}
	if own := agentNameFor(dir); slices.Contains(names, own) {
		return []string{own}
	}
	return names
}

// linkedRules are the rules for agent a of the folder the person is in, as rulesIn, or of the closest one above it.
func linkedRules(m *config.Machine, a guideAgent) []string {
	return nearestRules(m, func(dir string, linked []string) []string { return rulesAmong(m, a, dir, linked) })
}

// nearestRules are those pick takes of the rules linked to the folder the person is in or, where it takes none, to the
// closest folder above it inside the home. A project of its own on the way up ends the search: rules a person took for
// ~/Documents are not the ones for the repository below it. In a folder that is itself a project only a .git makes one
// below it a project of its own, so the packages of a monorepo keep its rules.
func nearestRules(m *config.Machine, pick func(dir string, linked []string) []string) []string {
	wd, err := os.Getwd()
	if err != nil {
		return nil
	}
	here, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return nil
	}
	home, _ := filepath.EvalSymlinks(m.Home)
	linked := linkedFolders(m)
	repository, marked := false, false // below dir, on the way to it
	for dir := here; dir == here || dir != home && subpath.Within(dir, home); dir = filepath.Dir(dir) {
		git, marks := fileExistsLstat(filepath.Join(dir, ".git")), len(setup.Registries(dir)) > 0
		if names := pick(dir, linked[dir]); len(names) > 0 {
			if repository || marked && !git && !marks {
				return nil
			}
			return names
		}
		repository, marked = repository || git, marked || marks
		if dir == filepath.Dir(dir) {
			break
		}
	}
	return nil
}

// registryRules are the rules called name in the person's registry, nil when they do not load.
func registryRules(m *config.Machine, name string) *agent.Contract {
	file, err := agentFile(m, name)
	if err != nil {
		return nil
	}
	text, err := readRulesPath(file)
	if err != nil {
		return nil
	}
	c, _, err := agent.LoadBytes(file, text, profileSources(m))
	if err != nil || c == nil || len(c.Command) == 0 {
		return nil
	}
	return c
}

// rulesAreFor reports whether rules are for agent a: their harness is a's, or, with none written, their command is a's
// program.
func rulesAreFor(c *agent.Contract, a guideAgent) bool {
	if c.Harness != "" {
		return string(c.Harness) == a.harness
	}
	return programOf(c.Command) == filepath.Base(a.command)
}
