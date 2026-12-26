// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/policy/credshape"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The start screen: what an agent may do in a project, and one key. Enter does what the screen says, c opens the guide's
// questions for each part of it, and nothing is made before Enter (ADR 0142).

// errGuideOver ends the guide with the exit code beside it: the demonstration ran in place of the plan, or there is
// nothing to start.
var errGuideOver = errors.New("the guide is over")

// startPlan is what Enter does: an agent in its project under its rules, with the login it needs.
type startPlan struct {
	*chosenAgent
	project   string
	rules     rulesChoice
	picked    bool // the person chose rules other than Base development: another project or agent keeps them
	rulesName string
	note      string // what has the project's own name already, when the rules got another
	saved     bool   // the rules are there already and stay as they are
	login     string // where the login is, "" when the person signs in after Enter
	open      string // what the last compile says of secrets the rules leave readable
	broken    string // why the saved rules do not work here, by the last compile
	fix       string // what that compile says helps, "" for nothing
}

// planFor is the plan for agent c in the project folder, with the login that is there.
func (g *walk) planFor(m *config.Machine, c *chosenAgent, project string) (*startPlan, error) {
	p := &startPlan{chosenAgent: c, project: project}
	p.findLogin(m.Home)
	return p, g.findRules(m, p)
}

// findRules takes the rules the person picked, else those saved for the plan's agent in its project, or new ones that fit
// the project.
func (g *walk) findRules(m *config.Machine, p *startPlan) error {
	if p.picked {
		p.takeRules(m, p.rules)
		return nil
	}
	var names []string
	if p.agent.harness != "" {
		names = rulesIn(m, p.agent, linksFollowed(p.project))
	}
	if len(names) == 0 {
		p.takeRules(m, baseRules(p.project))
		return nil
	}
	name, err := g.whichRules(names)
	if err == nil {
		p.takeSaved(m, name)
	}
	return err
}

// whichRules asks which of several rules to take.
func (g *walk) whichRules(names []string) (string, error) {
	if len(names) == 1 {
		return names[0], nil
	}
	items := make([]choice, len(names))
	for i, n := range names {
		items[i] = choice{name: n}
	}
	pick, err := g.chooseOne("Which rules?", items)
	if err != nil {
		return "", err
	}
	return names[pick], nil
}

// takeRules makes rc the plan's rules, under the name a rules file gives itself or the project's own.
func (p *startPlan) takeRules(m *config.Machine, rc rulesChoice) {
	p.saved, p.rules, p.note = false, rc, ""
	if rc.file != "" {
		if p.rulesName = rulesFileName(rc.file); p.rulesName != "" {
			return
		}
	}
	p.rulesName, p.note = nameBeside(m, agentNameFor(p.project), p.program(), p.project)
}

// findLogin looks for a login the agent can use. For an agent whose login is a file of its own the rules follow the kind
// of login, so without one the plan is made for the first kind, and the screen comes again when the person takes another.
func (p *startPlan) findLogin(home string) {
	p.login = ""
	saved := readSavedLogins(home, nil)
	for i, l := range p.agent.logins {
		if l.kept == "" {
			switch v := os.Getenv(l.envVar); {
			case v != "" && v != saved[l.envVar]:
				p.login = "set in this window"
				return
			case saved[l.envVar] != "":
				p.login = savedHere
				return
			}
			continue
		}
		_, err := keptLogin(home, agentknow.ByProgram(p.agent.command).Kept(l.kept))
		if i == 0 || err == nil {
			p.useKept(l)
		}
		if err == nil {
			p.keptIsThere(l)
			return
		}
	}
}

const savedHere = "saved on this computer"

// keptIsThere says that l, the login the plan's rules are made for, is there: the agent asks for none.
func (p *startPlan) keptIsThere(l guideLogin) {
	p.login, p.agent.first = l.yours+", "+savedHere, ""
}

// loginMissing is the login that the rules called name hand agent a, where there is none: the agent would ask for it
// inside the run, where its sign-in is refused. It is false for rules that name no login, for a model reached another
// way, and for a login the agent can take at its own start.
func loginMissing(m *config.Machine, a guideAgent, name string) (guideLogin, bool) {
	c, known := registryRules(m, name), agentknow.ByProgram(a.command)
	if c == nil || known == nil || !rulesAreFor(c, a) {
		return guideLogin{}, false
	}
	for _, l := range a.logins {
		if k := known.Kept(l.kept); k != nil && strings.HasSuffix(c.Env.Set[known.Needs.OwnEnv], "/"+k.Folder) {
			_, err := keptLogin(m.Home, k)
			return l, k.SignIn != nil && err != nil
		}
	}
	given := append(slices.Clone(c.Env.Keep), c.Env.Pass...)
	i := slices.IndexFunc(a.logins, func(l guideLogin) bool { return l.envVar != "" && slices.Contains(given, l.envVar) })
	if i < 0 || !reachesOwnModel(c, known) {
		return guideLogin{}, false
	}
	saved := readSavedLogins(m.Home, nil)
	if slices.ContainsFunc(given, func(v string) bool { return credshape.Name(v) && (os.Getenv(v) != "" || saved[v] != "") }) {
		return guideLogin{}, false
	}
	// A person may have signed the agent in between runs, in the folder it has in the project.
	own := filepath.Join(userLinks(m).folder(name), known.Needs.OwnFolder(), filepath.Base(known.Logins[0]))
	if fi, err := os.Stat(own); err == nil && fi.Size() > int64(len("{}\n")) {
		return guideLogin{}, false
	}
	return a.logins[i], true
}

// reachesOwnModel reports whether rules c let the agent reach its maker's model, and nothing sends it to another one.
func reachesOwnModel(c *agent.Contract, known *agentknow.Agent) bool {
	const elsewhere = "ANTHROPIC_BASE_URL"
	if c.Env.Set[elsewhere] != "" || os.Getenv(elsewhere) != "" {
		return false
	}
	return c.Net == nil || slices.ContainsFunc(known.Needs.Hosts, func(h agentknow.Entry) bool {
		return slices.Contains(c.Net.Allow, h.Value) || slices.Contains(c.Net.Allow, "tcp://"+h.Value) || slices.ContainsFunc(c.Models, func(e agent.ModelEndpoint) bool {
			return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) == h.Value
		})
	})
}

// savedPlan is the plan for the rules called name, which stay as they are, with the login they lack to be asked for.
func savedPlan(m *config.Machine, c *chosenAgent, name string) *startPlan {
	p := &startPlan{chosenAgent: c, project: userLinks(m).folder(name)}
	p.takeSaved(m, name)
	return p
}

// takeSaved makes the rules called name the plan's. They stay as they are, so the login is of the kind they are made
// for, whatever other one is saved.
func (p *startPlan) takeSaved(m *config.Machine, name string) {
	p.saved, p.rulesName, p.note, p.login = true, name, "", ""
	l, missing := loginMissing(m, p.agent, name)
	switch known := agentknow.ByProgram(p.agent.command); {
	case l.kept != "":
		p.useKept(l)
		if _, err := keptLogin(m.Home, known.Kept(l.kept)); err == nil {
			p.keptIsThere(l)
		} else if !missing {
			p.login = p.agent.asksForKey()
		}
	case !missing:
		p.findLogin(m.Home)
	}
}

// asksForKey is the Login row for an agent that takes a key at its own first start.
func (a guideAgent) asksForKey() string { return a.label + " asks for your key when it starts" }

// useKept makes l, a login that is a file in a folder of the agent's own, the one the plan's rules are made for.
func (p *startPlan) useKept(l guideLogin) {
	p.agent.kept, p.agent.host, p.agent.first = l.kept, l.host, l.first
}

// loginWords is the screen's Login row, "" for an agent Tego knows no login of.
func (p *startPlan) loginWords() string {
	switch {
	case len(p.agent.logins) == 0 || p.login != "":
		return p.login
	case p.agent.logins[0].setupToken || p.agent.logins[0].kept != "":
		return "you sign in once, in your browser or with a key"
	}
	return "you paste a key once"
}

// startScreen shows the plan until the person starts it, and then does it: the sign-in where there is no login, and the
// rules saved and linked to the project. start is false when they chose to save it and start later.
func (g *walk) startScreen(ctx context.Context, m *config.Machine, host guideHost, p *startPlan, stderr io.Writer) (start bool, code int, err error) {
	for {
		rt, code := p.compile(m, stderr)
		if code != identity.ExitOK && p.broken == "" {
			return false, code, nil
		}
		// The project was not known when ready asked, and a sign-in runs the program.
		if why := programOfProject(p.agent.command, m.Home, p.project); p.agent.harness != "" && why != "" {
			g.bad(why)
			return false, identity.ExitFinding, nil
		}
		// A key typed before the screen is there must not answer it. A Ctrl-C typed then still counts.
		if g.terminal != nil {
			if err := g.terminal.discardInput(); err != nil {
				return false, 0, err
			}
		}
		start := false
		if p.broken != "" {
			g.bad(record.Printable("The rules " + p.rulesName + " do not work here: " + p.broken))
			if p.fix != "" {
				g.detail(record.Printable("What helps: " + p.fix))
			}
			g.detail(editLine(m, p))
		} else {
			g.drawPlan(m, p, rt)
			if start, err = g.enterOrChange(); err != nil {
				return false, 0, err
			}
		}
		later := false
		if !start {
			if later, code, err = g.changePlan(ctx, m, host, p, stderr); code != identity.ExitOK || err != nil {
				return false, code, err
			}
			if !later {
				continue
			}
		}
		done, code, err := g.doPlan(ctx, m, p, later, stderr)
		switch {
		case errors.Is(err, errGuideBack): // no account for this agent: another one
			if code, err = g.changeAgent(ctx, m, p, stderr); code != identity.ExitOK || err != nil {
				return false, code, err
			}
		case code != identity.ExitOK || err != nil:
			return false, code, err
		case done:
			return !later, identity.ExitOK, nil
		}
	}
}

// compile compiles the plan's rules as the run will, with the folders that are made with them taken as there. What is
// wrong with rules that were there already goes into p.broken.
func (p *startPlan) compile(m *config.Machine, stderr io.Writer) (*agent.RuleTable, int) {
	p.broken, p.fix = "", ""
	env, code := initCheckEnv(stderr)
	if code != identity.ExitOK {
		return nil, code
	}
	file, err := agentFile(m, p.rulesName)
	if err != nil {
		message(stderr, "", 0, 0, err.Error(), codeIO)
		return nil, identity.ExitError
	}
	var text []byte
	var planned []string
	switch {
	case p.saved:
		if text, err = readRulesPath(file); err != nil {
			p.broken = err.Error()
			return nil, identity.ExitFinding
		}
		if c := registryRules(m, p.rulesName); c != nil {
			planned = ownFolders(c, linksFollowed(p.project))
		}
	case p.rules.file != "":
		text, code = ownRules(p.rulesName, p.rules.file, stderr)
		p.rules.text = text
	default:
		var composed *setup.Result
		if _, composed, code = composeRules(m, p.agent, p.command, p.rulesName, p.project, p.rules, stderr); code == identity.ExitOK {
			text, planned = composed.Contract, composed.MakeDirs
		}
	}
	if code != identity.ExitOK {
		return nil, code
	}
	if kept := keptFolder(p.agent, m.Home); kept != "" {
		planned = append(planned, kept)
	}
	rt, ds := setup.Preview(text, file, linksFollowed(p.project), planned, env)
	switch {
	case rt != nil:
		p.open = secretsOpen(ds)
		return rt, identity.ExitOK
	case p.saved:
		p.broken, p.fix = firstError(ds)
	default:
		_ = agent.WriteDiagnostics(stderr, ds)
	}
	return nil, identity.ExitFinding
}

// firstError is the first mistake of ds with its line, and what helps.
func firstError(ds []agent.Diagnostic) (what, fix string) {
	i := slices.IndexFunc(ds, agent.Diagnostic.IsError)
	if i < 0 {
		return "they do not compile", ""
	}
	if what, fix = ds[i].Message, ds[i].Fix; ds[i].Line != 0 {
		what = "line " + strconv.Itoa(ds[i].Line) + ": " + what
	}
	return what, fix
}

// linksFollowed is p with its links followed, p itself where they lead nowhere.
func linksFollowed(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	return p
}

// drawPlan prints the screen.
func (g *walk) drawPlan(m *config.Machine, p *startPlan, rt *agent.RuleTable) {
	name, under := p.name, "under these rules:"
	if p.saved {
		under = "under the rules " + p.rulesName + ":"
	}
	if p.saved || p.rules.file != "" { // rules somebody wrote say which program starts
		name = programLabel(programOf(rt.Contract.Command))
	}
	g.line("")
	g.top(g.bold + record.Printable(name+" in "+tildeHome(p.project, m.Home)) + g.offEsc + ", " + under)
	g.line("")
	if way := agentsWay(m, p.project); way != "" {
		g.todo(record.Printable(way + " If you did not make it, press Ctrl-C."))
		g.line("")
	}
	rows := rulesRows(rt, rulesPlace{project: linksFollowed(p.project), home: linksFollowed(m.Home),
		kept: linksFollowed(keptFolder(p.agent, m.Home)), agent: p.agent.label})
	if login := p.loginWords(); login != "" {
		rows = append(rows, screenRow{"Login", []string{login}})
	}
	for _, r := range rows {
		for _, l := range r.lines() {
			g.line("%s  %s", colTop, l)
		}
	}
	g.line("")
	if p.open != "" {
		g.top(p.open)
		g.line("")
	}
	if p.note != "" {
		g.top(record.Printable(p.note) + ". These rules are named " + p.rulesName + ".")
		g.line("")
	}
}

// agentsWay says where the folder project is when the way to it goes through a link that an agent may have made, "" for
// no such link.
func agentsWay(m *config.Machine, project string) string {
	link, rules := userPlaces(m).LedBy("", project)
	if link == "" {
		return ""
	}
	return "This folder is " + tildeHome(linksFollowed(project), m.Home) + ". The way here goes through the link " + tildeHome(link, m.Home) +
		", which an agent under the rules " + rules + " may have made."
}

// startKeys is what the keys of the screen do.
const startKeys = "Enter starts it · c changes something · Ctrl-C stops"

// enterOrChange waits for one of the screen's keys: true for Enter, false for c. Every other key, and pasted text,
// does nothing: the terminal marks a paste, so that its line end is no Enter. Plain prompts read a line, and the end of
// the input is no Enter.
func (g *walk) enterOrChange() (start bool, err error) {
	if g.terminal == nil || g.accessible {
		return g.enterOrChangeLine()
	}
	_, _ = io.WriteString(g.out, "\x1b[?2004h") // where this fails the terminal is gone, and its input ends too
	defer func() { _, _ = io.WriteString(g.out, "\x1b[?2004l") }()
	g.top(startKeys)
	for {
		select {
		case <-g.ctx.Done():
			return false, errStopped
		case event := <-g.terminal.input.events:
			key, ok := guideEvent(event).(tea.KeyPressMsg)
			if !ok {
				continue
			}
			switch key.String() {
			case "enter":
				return true, nil
			case "c", "C", "shift+c":
				return false, nil
			}
		}
	}
}

func (g *walk) enterOrChangeLine() (start bool, err error) {
	for {
		g.top(startKeys)
		var line string
		if g.terminal != nil {
			line, err = g.terminal.readLine(g.ctx, g.out, false)
		} else {
			var b [256]byte
			var n int
			n, err = g.in.Read(b[:])
			line = string(b[:n])
		}
		if errors.Is(err, io.EOF) {
			return false, errStopped
		}
		if err != nil {
			return false, err
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "":
			return true, nil
		case "c":
			return false, nil
		}
	}
}

// changePlan asks what to change and asks that part's own question. later is the answer "Don't start now".
func (g *walk) changePlan(ctx context.Context, m *config.Machine, host guideHost, p *startPlan, stderr io.Writer) (later bool, code int, err error) {
	rules := p.rules.label
	if p.saved {
		rules = p.rulesName
	}
	items := []choice{
		{name: "Project", desc: record.Printable(tildeHome(p.project, m.Home))},
		{name: "Rules", desc: rules},
		{name: "Agent", desc: p.name},
	}
	if p.broken == "" {
		items = append(items, choice{name: "Don't start now", desc: "Keeps these rules for later"}, choice{name: "Nothing", desc: "Back to the screen"})
	} else {
		items = append(items, choice{name: "Nothing", desc: "Stops here, and the rules stay as they are"})
	}
	if login := p.loginWords(); login != "" {
		items = slices.Insert(items, 2, choice{name: "Login", desc: upperFirst(login)})
	}
	pick, err := g.chooseOne("What do you want to change?", items)
	if err != nil {
		return false, 0, err
	}
	switch items[pick].name {
	case "Project":
		if p.project, err = g.project(p.name, m.Home, host); err == nil {
			err = g.findRules(m, p)
		}
	case "Rules":
		var rc rulesChoice
		if rc, err = g.rules(ctx, m, p.name, p.agent, p.project); err == nil {
			p.takeRules(m, rc)
			p.picked = rc.label != baseLabel
		}
	case "Login":
		if _, err = g.planLogin(ctx, m, p); errors.Is(err, errGuideBack) {
			code, err = g.changeAgent(ctx, m, p, stderr)
		}
	case "Agent":
		code, err = g.changeAgent(ctx, m, p, stderr)
	case "Don't start now":
		later = true
	case "Nothing":
		if p.broken != "" {
			code = identity.ExitFinding
		}
	}
	return later, code, err
}

// changeAgent asks which agent, and makes the plan for it in the same project, with the rules the person picked. A rules
// file of their own is for the agent it names, so it is not kept.
func (g *walk) changeAgent(ctx context.Context, m *config.Machine, p *startPlan, stderr io.Writer) (int, error) {
	c, code, err := g.pickAgent(ctx, m, stderr)
	if c == nil {
		if err == nil {
			err = errGuideOver
		}
		return code, err
	}
	next := &startPlan{chosenAgent: c, project: p.project, rules: p.rules, picked: p.picked && p.rules.file == ""}
	next.findLogin(m.Home)
	if err := g.findRules(m, next); err != nil {
		return 0, err
	}
	*p = *next
	return identity.ExitOK, nil
}

// planLogin signs the person in, or lets them take a login that is there. changed says that it is of another kind than
// the plan's rules were made for; the plan then has rules made for it.
func (g *walk) planLogin(ctx context.Context, m *config.Machine, p *startPlan) (changed bool, err error) {
	if p.agent.logins[0].kept == "" {
		err := g.signIn(ctx, p.agent, m.Home)
		p.findLogin(m.Home)
		return false, err
	}
	l, err := g.signInKept(ctx, p.agent, m.Home)
	if err != nil {
		return false, err
	}
	changed = p.agent.kept != l.kept
	p.useKept(l)
	if p.login = l.yours + ", " + savedHere; l.first != "" {
		p.login = p.agent.asksForKey()
	}
	if changed && p.saved {
		p.takeRules(m, baseRules(p.project))
	}
	return changed, nil
}

// doPlan does what the screen says. done is false when an answer changed what the screen said: it is then shown again,
// so that nothing starts under rules the person has not seen.
func (g *walk) doPlan(ctx context.Context, m *config.Machine, p *startPlan, later bool, stderr io.Writer) (done bool, code int, err error) {
	switch {
	case len(p.agent.logins) > 0 && p.login == "" && !later:
		changed, err := g.planLogin(ctx, m, p)
		if err != nil {
			return false, 0, err
		}
		if changed {
			g.detail("With this login " + p.agent.label + " reaches another address, so here are its rules again.")
			return false, 0, nil
		}
	case p.agent.kept != "": // a run may have changed the folder since the login was put there
		if err := g.readyKept(p.agent, agentknow.ByProgram(p.agent.command).Kept(p.agent.kept), m.Home); err != nil {
			return false, 0, err
		}
	}
	if !p.saved {
		project, err := g.projectFor(m, p.rulesName, p.project)
		if err != nil {
			return false, 0, err
		}
		if project != p.project {
			p.project = project
			return false, 0, nil
		}
		if code, err := g.saveAgent(ctx, m, p.agent, p.command, p.rulesName, p.project, &p.rules, stderr); code != identity.ExitOK || err != nil {
			return false, code, err
		}
		g.linkProject(m, p.rulesName, p.project)
		if p.rules.kept {
			p.saved = true
			if !later {
				return false, 0, nil
			}
		}
	}
	rememberProject(m.Home, p.project)
	recordSampleGenerated(m.Home, p.project)
	return true, identity.ExitOK, nil
}

// pickAgent asks which agent to supervise and makes sure it is installed. Leaving an installer comes back to the
// question. The demonstration agent has its own three steps, and ends the guide: the choice is then nil.
func (g *walk) pickAgent(ctx context.Context, m *config.Machine, stderr io.Writer) (*chosenAgent, int, error) {
	for {
		items, agents, why := agentChoices(m.Home)
		if why != "" {
			g.detail(why)
		}
		var missing []string
		for _, a := range guideAgents {
			if _, err := guideLookPath(a.command); a.harness != "" && err != nil {
				missing = append(missing, a.command)
			}
		}
		for _, note := range notFoundNotes(missing) {
			g.detail(note)
		}
		pick, err := g.chooseOne("Which agent do you want to supervise?", items)
		if err != nil {
			return nil, 0, err
		}
		c := &chosenAgent{agent: agents[pick], command: agents[pick].command}
		if c.agent.demo {
			code, err := g.demonstration(ctx, m, setupHost(), stderr)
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
		if code, err := g.ready(ctx, c, m.Home); errors.Is(err, errGuideBack) {
			continue
		} else if code != identity.ExitOK || err != nil {
			return nil, code, err
		}
		return c, identity.ExitOK, nil
	}
}

// ready makes sure the agent's program is there, and that the folder the person is in does not bring it: the guide runs
// it for its version, and a sign-in runs it with the person's own rights. A command they typed is their own choice.
func (g *walk) ready(ctx context.Context, c *chosenAgent, home string) (int, error) {
	program := strings.Fields(c.command)[0]
	if why := programOfProject(program, home); c.agent.harness != "" && why != "" {
		g.bad(why)
		return identity.ExitFinding, nil
	}
	return g.installed(ctx, c.agent, c.name, program, home)
}
