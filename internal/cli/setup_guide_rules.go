// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// rulesChoice is what "Which rules should <agent> follow?" decided.
type rulesChoice struct {
	label        string
	presets      []string
	writeProject bool // the whole project; otherwise only the agent state and temporary files
	hosts        []string
	registries   []setup.Registry // the package registries the project uses
	file         string           // a rules file of the person's own, used as it is
	text         []byte           // what file held when the start screen showed it, and what is saved: file may change until Enter
	demo         bool             // the demonstration agent's rules: it writes only in guideDemoOut, with its own short command
	kept         bool             // the person kept the rules that were there (saveAgent)
}

const baseLabel = "Base development"

// baseRules are the rules an agent gets unless the person picks others: the project is writable, secrets are not
// readable, and the network is the agent's own host and the package registries the project at abs uses.
func baseRules(abs string) rulesChoice {
	// The rules are written for the folder with its links followed (composeRules); so are the markers read.
	return rulesChoice{label: baseLabel, presets: []string{"no-secrets", "no-prod", "repo-only-writes"}, writeProject: true,
		registries: setup.Registries(linksFollowed(abs))}
}

// rules asks which rules the agent follows: a preset, the person's own pick of the same building blocks, or a rules
// file they wrote.
func (g *walk) rules(ctx context.Context, m *config.Machine, name string, a guideAgent, abs string) (rulesChoice, error) {
	all := []string{"no-secrets", "no-prod", "repo-only-writes"}
	host := a.host
	if host == "" {
		host = "the hosts you name"
	}
	choices := []choice{
		{name: "Base development", desc: "Changes files in the project · never reads secrets", recommended: true},
		{name: "Read-only review", desc: "Project content stays read-only · agent state and temporary files stay writable"},
		{name: "Choose each rule", desc: "Pick the rules one by one"},
	}
	saved := savedRulesFor(m, a)
	if len(saved) > 0 {
		choices = append(choices, choice{name: "Use saved rules", desc: "Rules you imported, used as they are"})
	}
	choices = append(choices, choice{name: "Use my own rules file", desc: "A rules file you wrote"})
	g.detail("More ready-made rules: " + presetsDocURL)
	pick, err := g.chooseOne("Which rules should "+name+" follow?", choices)
	if err != nil {
		return rulesChoice{}, err
	}
	switch choices[pick].name {
	case "Base development":
		return baseRules(abs), nil
	case "Read-only review":
		g.detail("The agent can still change file attributes, such as a file's mode, in the project.")
		return rulesChoice{label: "Read-only review", presets: all}, nil
	case "Use saved rules":
		items := make([]choice, len(saved))
		for i, n := range saved {
			items[i] = choice{name: n}
		}
		which, err := g.chooseOne("Which rules?", items)
		if err != nil {
			return rulesChoice{}, err
		}
		file, ferr := agentFile(m, saved[which])
		if ferr != nil {
			return rulesChoice{}, ferr
		}
		// Checked in the chosen project, where tego run will use them. A program not installed yet is no error here
		// (tools may come after setup), but it is named: tego run refuses until it is installed.
		p, missing, err := rulesFile(ctx, m, file, abs)
		if err != nil {
			return rulesChoice{}, err
		}
		g.notInstalled(missing)
		return rulesChoice{label: "Saved rules: " + saved[which], file: p}, nil
	case "Use my own rules file":
		file, err := g.typeText("Path to the rules file", "~/code/my-app/agent.yaml", false, func(s string) error {
			_, _, err := rulesFile(ctx, m, s, abs)
			return err
		})
		if err != nil {
			return rulesChoice{}, err
		}
		p, missing, _ := rulesFile(ctx, m, file, abs)
		g.notInstalled(missing)
		return rulesChoice{label: "Your own file", file: p}, nil
	}
	items := []choice{
		{name: "no-secrets", desc: "Never read keys, tokens or .env files", checked: true},
		{name: "repo-only-writes", desc: "Change files only inside the project", checked: true},
		{name: "no-prod", desc: "Connect only to " + host + " and the hosts you add", checked: true},
	}
	picked, err := g.chooseSeveral("Which rules?", items)
	if err != nil {
		return rulesChoice{}, err
	}
	// The project stays writable either way: without repo-only-writes the agent may change any file you can, which the
	// rules file then says.
	rc := rulesChoice{label: "Your own choice", writeProject: true}
	for _, p := range picked {
		rc.presets = append(rc.presets, items[p].name)
	}
	if containsString(rc.presets, "no-prod") {
		hosts, err := g.typeText("Other hosts it may reach", "api.github.com, pypi.org  (enter for none)", false, func(s string) error { return setup.ValidateHosts(splitList(s)) })
		if err != nil {
			return rulesChoice{}, err
		}
		rc.hosts = splitList(hosts)
	}
	return rc, nil
}

// notInstalled prints a line for each program the chosen rules name that isn't installed, the lines tego rules import
// prints (missingProgramLines).
func (g *walk) notInstalled(lines []string) {
	for _, l := range lines {
		g.todo(l)
	}
}

// keptFolder is the folder under home that holds the login the person chose for a, "" for a login that is no file.
func keptFolder(a guideAgent, home string) string {
	if k := agentknow.ByProgram(filepath.Base(a.command)).Kept(a.kept); k != nil {
		return filepath.Join(home, k.Folder)
	}
	return ""
}

func reviewState(a guideAgent) string {
	if k := agentknow.ByProgram(filepath.Base(a.command)); k != nil && k.Needs != nil {
		return ".tego/" + k.Needs.Own + "/"
	}
	return ".tego/review/"
}

// savedRulesFor are the names of the rules in the user registry that are for agent a: their harness is a's, or, with
// none written, their command is a's program. Sorted; rules that don't load are left out.
func savedRulesFor(m *config.Machine, a guideAgent) []string {
	dir := filepath.Join(m.Registry.Value, registry.AgentsDir)
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".yaml")
		if !ok || !registry.IsName(n) || !e.Type().IsRegular() {
			continue
		}
		if c := registryRules(m, n); c != nil && rulesAreFor(c, a) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// sameFile reports whether a and b are one file, through links.
func sameFile(a, b string) bool {
	fa, errA := os.Stat(a)
	fb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(fa, fb)
}

// rulesFile is a typed rules file's absolute path, once it reads and checks as tego run will compile it, with a line
// for each program it names that isn't installed yet (not an error until the run); otherwise the first thing wrong
// with it, in one line.
func rulesFile(ctx context.Context, m *config.Machine, s, cwd string) (string, []string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil, errors.New("type the rules file's path, for example ~/code/my-app/agent.yaml")
	}
	p, err := filepath.Abs(expandHome(s, m.Home))
	if err != nil {
		return "", nil, err
	}
	text, err := readRulesPath(p)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil, fmt.Errorf("%s doesn't exist", s)
	}
	if err != nil {
		return "", nil, fmt.Errorf("%s cannot be read: %w", s, err)
	}
	var diag bytes.Buffer
	// Relative entries resolve against the chosen project, where tego run will read this file.
	missing, err := checkRules(ctx, m, p, p, text, &diag, agent.WithCwd(cwd))
	if err != nil {
		first, _, _ := strings.Cut(strings.TrimSpace(diag.String()), "\n")
		if m := diagLine.FindStringSubmatch(first); m != nil {
			return "", nil, fmt.Errorf("%s line %s: %s", s, m[1], m[2])
		}
		return "", nil, fmt.Errorf("%s has an error: %s", s, first)
	}
	return p, missing, nil
}

// diagLine is a compile diagnostic as checkRules prints it: "error: <file>:<line>:<col>: <what> [<code>]".
var diagLine = regexp.MustCompile(`^(?:error: )?[^:]+:([0-9]+):[0-9]+: (.*?)(?: \[[a-z0-9-]+\])?$`)

// rulesFileName is the agent name a rules file gives itself (name:), or "" when it gives none that names an agent.
func rulesFileName(file string) string {
	b, err := readRulesPath(file)
	if err != nil {
		return ""
	}
	if n, err := registry.NameIn(b); err == nil && registry.IsName(n) {
		return n
	}
	return ""
}

// withRulesLine puts the rules' name, as tego run's start line shows it, after the marker line every composed file opens with.
func withRulesLine(text []byte, rc rulesChoice) []byte {
	what := rc.label
	if !strings.HasSuffix(what, " rules") {
		what += " rules"
	}
	if rc.label == "Your own choice" {
		what = "rules " + strings.Join(rc.presets, ", ")
	}
	first, rest, _ := strings.Cut(string(text), "\n")
	return []byte(first + "\n" + rulesLinePrefix + what + "\n" + rest)
}

// rulesLinePrefix opens the line withRulesLine writes; quietRun reads it back.
const rulesLinePrefix = "# Chosen in tego setup: "

// containsString reports whether list holds s (created.go reads it too).
func containsString(list []string, s string) bool { return slices.Contains(list, s) }

// splitList is a comma-separated answer as its trimmed, non-empty parts.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// saveAgent writes the agent's rules file. An agent of that name already there is kept unless the person replaces it.
func (g *walk) saveAgent(ctx context.Context, m *config.Machine, a guideAgent, command, name, abs string, rc *rulesChoice, stderr io.Writer) (int, error) {
	asItIs := func(file string) (int, error) {
		g.ok("Using " + name + " as it is")
		g.detail("Rules: " + tildeHome(file, m.Home))
		return identity.ExitOK, nil
	}
	if file, err := agentFile(m, name); err == nil && rc.file != "" && sameFile(rc.file, file) {
		return asItIs(file) // rules picked from the saved ones are the agent's already, and never copied
	}
	var over *replacedRules
	change := rulefile.Change{Summary: "replaced by the rules tego setup wrote"}
	if rc.file != "" {
		change.Summary = "replaced by a rules file given to tego setup"
	}
	if file, err := agentFile(m, name); err == nil {
		if _, err := os.Stat(file); err == nil {
			// The new rules are made before the question, so it can say what they allow more and less.
			text, code := newRules(m, a, command, name, abs, *rc, stderr)
			if code != identity.ExitOK {
				return code, nil
			}
			if over, err = openReplaced(m, file); err != nil {
				message(stderr, "", 0, 0, err.Error(), codeIO)
				return identity.ExitError, nil
			}
			if bytes.Equal(over.text, text) {
				return asItIs(file)
			}
			lines, direction := over.compare(ctx, m, text, abs)
			change.Direction = string(direction)
			yes, err := g.overwrite(tildeHome(file, m.Home)+" already exists", lines...)
			if err != nil {
				return 0, err
			}
			if !yes {
				rc.label = "Kept file: " + tildeHome(file, m.Home)
				rc.file, rc.kept = file, true
				g.ok("Kept agent " + name)
				g.detail("Rules: " + tildeHome(file, m.Home))
				return identity.ExitOK, nil
			}
		}
	}
	var code int
	var note string
	if rc.file != "" {
		note, code = saveOwnRules(ctx, m, name, abs, rc.text, over, change, stderr)
	} else {
		_, note, code = guideSaveRules(ctx, m, a, command, name, abs, *rc, over, change, stderr)
	}
	if code != identity.ExitOK {
		return code, nil
	}
	if rc.file != "" {
		g.ok("Saved the rules in " + tildeHome(rc.file, m.Home) + " as " + name)
	} else {
		g.ok("Saved these rules as " + name)
	}
	g.details(note)
	if a.harness == "" { // tego setup finds the rules of an agent Tego knows, and of no other program
		g.detail("Change them: tego rules edit " + name)
	} else {
		g.detail("Change them: tego setup")
	}
	return identity.ExitOK, nil
}

// details prints each line of a note (saveGuideRules') as a detail; nothing for "".
func (g *walk) details(note string) {
	for _, l := range strings.Split(note, "\n") {
		if l != "" {
			g.detail(l)
		}
	}
}

// newRules is the text saveAgent is about to save as the agent named name: the one of the person's own file that the
// start screen showed, or the composed one, which makes nothing.
func newRules(m *config.Machine, a guideAgent, command, name, abs string, rc rulesChoice, stderr io.Writer) ([]byte, int) {
	if rc.file != "" {
		return rc.text, identity.ExitOK
	}
	_, composed, code := composeRules(m, a, command, name, abs, rc, stderr)
	if code != identity.ExitOK {
		return nil, code
	}
	return composed.Contract, identity.ExitOK
}

// ownRules is the text of a rules file the person wrote, its name: line set to name.
func ownRules(name, file string, stderr io.Writer) ([]byte, int) {
	text, err := readRulesPath(file)
	if err != nil {
		message(stderr, file, 0, 0, err.Error(), codeIO)
		return nil, identity.ExitError
	}
	if text, err = withName(text, name); err != nil {
		message(stderr, file, 0, 0, err.Error(), agent.CodeSchema)
		return nil, identity.ExitError
	}
	return text, identity.ExitOK
}

// saveOwnRules saves text, rules the person wrote, as the agent named name, in the user registry where tego run <name>
// finds it, over the rules there when over is set (as change c; note says where their text is).
func saveOwnRules(ctx context.Context, m *config.Machine, name, abs string, text []byte, over *replacedRules, c rulefile.Change, stderr io.Writer) (note string, code int) {
	sv := registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name, Text: text, Writes: []string{abs}}
	path, note, err := saveGuideRules(ctx, sv, over, c)
	if err != nil {
		message(stderr, path, 0, 0, "saving the rules file: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	return note, identity.ExitOK
}

// agentFile is where the agent named name's rules file lives in the user registry.
func agentFile(m *config.Machine, name string) (string, error) {
	return registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name}.Path()
}

// composeOptions is what the guide asks setup.Compose for: the chosen presets and hosts, writable where the choice
// says (the project, or for the demonstration agent only its own folder), and the agent's program: Tego's own
// demonstration command, the person's command for another program, or the agent's interactive program with its own
// approval prompts kept.
func composeOptions(a guideAgent, command, name, dir, home string, rc rulesChoice) setup.Options {
	po := setup.Options{Presets: []string{strings.Join(rc.presets, ",")}, Hosts: rc.hosts, Registries: rc.registries,
		Agent: a.harness, Name: name, Dir: dir, Home: home, ReadOnlyProject: !rc.writeProject}
	if rc.writeProject {
		po.Writes = []string{dir + "/"}
	}
	switch {
	case rc.demo:
		// The command is left empty: Compose then writes the one tego init writes, which writes in the first folder
		// and tries one write outside it. That folder is the demonstration's own, never the whole project.
		po.Writes = []string{dir + "/" + guideDemoOut + "/"}
	case a.harness == "":
		po.Command = command
	default:
		po.Interactive, po.KeptLogin = true, a.kept
	}
	return po
}

// composeRules composes an agent's rules file from rc, the way tego init --agent does, with the agent's own interactive
// program (its own approval prompts kept), for the project folder at abs, whose links it resolves (po.Dir). It makes
// nothing.
func composeRules(m *config.Machine, a guideAgent, command, name, abs string, rc rulesChoice, stderr io.Writer) (po setup.Options, composed *setup.Result, code int) {
	dir, err := filepath.EvalSymlinks(abs)
	if err != nil {
		message(stderr, abs, 0, 0, err.Error(), codeIO)
		return po, nil, identity.ExitError
	}
	po = composeOptions(a, command, name, dir, m.Home, rc)
	composed, err = setup.Compose(po)
	if err != nil {
		message(stderr, "", 0, 0, err.Error(), codeIO)
		return po, nil, identity.ExitError
	}
	composed.Contract = withRulesLine(composed.Contract, rc)
	return po, composed, identity.ExitOK
}

// guideMade, set by this package's tests, runs once guideSaveRules has made the rules' folders: a test replaces the
// project folder there, with no clock involved.
var guideMade func()

// guideSaveRules saves the rules composeRules makes in the user registry, outside the project, where tego run <name>
// finds them, over the rules there when over is set (as change c; note says where their text is).
func guideSaveRules(ctx context.Context, m *config.Machine, a guideAgent, command, name, abs string, rc rulesChoice, over *replacedRules, c rulefile.Change, stderr io.Writer) (path, note string, code int) {
	env, code := initCheckEnv(stderr)
	if code != identity.ExitOK {
		return "", "", code
	}
	po, composed, code := composeRules(m, a, command, name, abs, rc, stderr)
	if code != identity.ExitOK {
		return "", "", code
	}
	dir := po.Dir
	sv := registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name, Text: composed.Contract,
		Writes: []string{dir}}
	file, err := sv.Path()
	if err != nil {
		message(stderr, "", 0, 0, "where to save the rules file: "+err.Error(), codeIO)
		return "", "", identity.ExitError
	}
	// The rules file lives in the user registry, outside the project, so it is checked as that file, run from the
	// project, once the folders it names exist. The project folder is opened once (beneath.Root: no link on its path)
	// and held: the folders are made beneath it, and a refused check removes them from it, never from whatever folder
	// is at the path by then.
	root, err := beneath.Root(dir)
	if err != nil {
		message(stderr, dir, 0, 0, err.Error(), codeIO)
		return "", "", identity.ExitError
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	had := fileExistsLstat(filepath.Join(dir, initDir))
	made, err := setup.CreateAt(ctx, root, composed, dir)
	if err != nil {
		message(stderr, dir, 0, 0, err.Error(), codeIO)
		return "", "", identity.ExitError
	}
	if guideMade != nil {
		guideMade()
	}
	check := func() ([]agent.Diagnostic, bool) { return setup.CheckFile(composed.Contract, file, dir, env) }
	if po.ReadOnlyProject {
		check = func() ([]agent.Diagnostic, bool) {
			return setup.CheckReviewFile(composed.Contract, file, dir, env, reviewState(a), keptFolder(a, m.Home))
		}
	}
	if ds, ok := check(); !ok {
		setup.RemoveAt(root, made)
		_ = agent.WriteDiagnostics(stderr, ds)
		return "", "", identity.ExitFinding
	}
	if err := setup.IgnoreAt(ctx, root, dir, composed.Ignore); err != nil {
		message(stderr, filepath.Join(dir, setup.IgnoreFile), 0, 0, err.Error(), codeIO)
		return "", "", identity.ExitError
	}
	listProjectFolder(dir, had)
	path, note, err = saveGuideRules(ctx, sv, over, c)
	if err != nil {
		message(stderr, path, 0, 0, "saving the rules file: "+err.Error(), codeIO)
		return "", "", identity.ExitError
	}
	for _, line := range setup.StandsBefore(dir, made) {
		message(stderr, "", 0, 0, "note: "+line, codeHeldPlaces)
	}
	return path, note, identity.ExitOK
}
