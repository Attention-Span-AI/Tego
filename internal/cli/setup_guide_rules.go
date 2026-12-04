// SPDX-License-Identifier: Apache-2.0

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

	"github.com/attention-span-ai/tego/internal/registry"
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
	summary      string // what the rules mean, in one line
	file         string // a rules file of the person's own, used as it is
	demo         bool   // the demonstration agent's rules: it writes only in guideDemoOut, with its own short command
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
	pick, err := g.chooseOne("Which rules should "+name+" follow?", choices)
	if err != nil {
		return rulesChoice{}, err
	}
	switch choices[pick].name {
	case "Base development":
		return rulesChoice{label: "Base development", presets: all, writeProject: true,
			summary: "Changes files in the project · never reads secrets · reaches only " + host}, nil
	case "Read-only review":
		return rulesChoice{label: "Read-only review", presets: all, summary: "Project content stays read-only · writes state and temporary files only in " + reviewState(a) + " · file attributes can change · reaches only " + host}, nil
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
		// Checked in the chosen project, where tego run will use them; a missing program is a line, not a refusal.
		p, missing, err := rulesFile(ctx, m, file, abs)
		if err != nil {
			return rulesChoice{}, err
		}
		for _, l := range missing {
			g.todo(l)
		}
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
		for _, l := range missing {
			g.todo(l)
		}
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
	rc.summary = strings.Join(rc.presets, " · ")
	if len(rc.hosts) > 0 {
		rc.summary += " · also reaches " + strings.Join(rc.hosts, ", ")
	}
	return rc, nil
}

func reviewState(a guideAgent) string {
	switch filepath.Base(a.command) {
	case "claude":
		return ".tego/claude/"
	case "codex":
		return ".tego/codex/"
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
		text, err := readRulesPath(filepath.Join(dir, e.Name()))
		if err != nil {
			continue
		}
		c, _, err := agent.LoadBytes(filepath.Join(dir, e.Name()), text, profileSources(m))
		if err != nil || c == nil {
			continue
		}
		switch {
		case c.Harness != "" && string(c.Harness) == a.harness:
		case c.Harness == "" && len(c.Command) > 0 && filepath.Base(c.Command[0]) == a.command:
		default:
			continue
		}
		names = append(names, n)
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
	missing, err := checkRules(ctx, m, p, text, &diag, agent.WithCwd(cwd))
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
	if l := rulesNameLine.Find(b); l != nil {
		if n := strings.Trim(strings.TrimSpace(strings.TrimPrefix(string(l), "name:")), `"'`); registry.IsName(n) {
			return n
		}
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

// rulesNameLine is a rules file's top-level name: line.
var rulesNameLine = regexp.MustCompile(`(?m)^name:.*$`)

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
func (g *walk) saveAgent(ctx context.Context, m *config.Machine, a guideAgent, command, name, abs string, rc *rulesChoice, test bool, stderr io.Writer) (int, error) {
	replace := false
	if file, err := agentFile(m, name); err == nil && rc.file != "" && sameFile(rc.file, file) {
		// Rules picked from the saved ones: they are the agent's rules already, used as they are, never copied.
		g.ok("Using " + name + " as it is")
		g.detail("Rules: " + tildeHome(file, m.Home))
		return identity.ExitOK, nil
	}
	if file, err := agentFile(m, name); err == nil {
		if _, err := os.Stat(file); err == nil {
			yes, err := g.overwrite(tildeHome(file, m.Home) + " already exists")
			if err != nil {
				return 0, err
			}
			if !yes {
				rc.label = "Kept file: " + tildeHome(file, m.Home)
				rc.file = file
				g.ok("Kept agent " + name)
				g.detail("Rules: " + tildeHome(file, m.Home))
				return identity.ExitOK, nil
			}
			replace = true
		}
	}
	var code int
	if rc.file != "" {
		_, code = saveOwnRules(m, name, abs, rc.file, replace, stderr)
	} else {
		_, code = guideSaveRules(ctx, m, a, command, name, abs, *rc, test, replace, stderr)
	}
	if code != identity.ExitOK {
		return code, nil
	}
	if rc.file != "" {
		g.ok("Created agent " + name + " from " + tildeHome(rc.file, m.Home))
		return identity.ExitOK, nil
	}
	g.ok("Created agent " + name)
	g.detail(rc.summary)
	g.detail("More ready-made rules: " + presetsDocURL)
	return identity.ExitOK, nil
}

// saveOwnRules saves a rules file the person wrote as the agent named name, in the user registry where tego run <name>
// finds it. Its name: line is set to name. replace atomically replaces an existing file.
func saveOwnRules(m *config.Machine, name, abs, file string, replace bool, stderr io.Writer) (string, int) {
	text, err := readRulesPath(file)
	if err != nil {
		message(stderr, file, 0, 0, "tego setup: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	if rulesNameLine.Match(text) {
		text = rulesNameLine.ReplaceAll(text, []byte("name: "+name))
	} else {
		text = append([]byte("name: "+name+"\n"), text...)
	}
	sv := registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name, Text: text, Writes: []string{abs}}
	path, err := saveGuideRules(sv, replace)
	if err != nil {
		message(stderr, path, 0, 0, "tego setup: saving the rules file: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	return path, identity.ExitOK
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
	po := setup.Options{Presets: []string{strings.Join(rc.presets, ",")}, Hosts: rc.hosts,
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
		po.Interactive = true
	}
	return po
}

// guideSaveRules composes an agent's rules file from rc, the way tego init --agent does, with the agent's own
// interactive program (its own approval prompts kept), and saves it in the user registry, outside the
// project, where tego run <name> finds it. replace atomically replaces an existing file.
func guideSaveRules(ctx context.Context, m *config.Machine, a guideAgent, command, name, abs string, rc rulesChoice, test, replace bool, stderr io.Writer) (string, int) {
	dir, err := filepath.EvalSymlinks(abs)
	if err != nil {
		message(stderr, abs, 0, 0, "tego setup: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	po := composeOptions(a, command, name, dir, m.Home, rc)
	env, code := initCheckEnv(stderr)
	if code != identity.ExitOK {
		return "", code
	}
	composed, err := setup.Compose(po)
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	composed.Contract = withRulesLine(composed.Contract, rc)
	sv := registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name, Text: composed.Contract,
		Writes: []string{dir}}
	file, err := sv.Path()
	if err != nil {
		message(stderr, "", 0, 0, "tego setup: where to save the rules file: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	// The rules file lives in the user registry, outside the project, so it is checked as that file, run from the
	// project, once the folders it names exist.
	made, err := setup.CreateContext(ctx, composed, dir)
	if err != nil {
		message(stderr, dir, 0, 0, "tego setup: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	check := func() ([]agent.Diagnostic, bool) { return setup.CheckFile(composed.Contract, file, dir, env) }
	if po.ReadOnlyProject {
		check = func() ([]agent.Diagnostic, bool) {
			return setup.CheckReviewFile(composed.Contract, file, dir, env, reviewState(a))
		}
	}
	if ds, ok := check(); !ok {
		setup.Remove(made, dir)
		_ = agent.WriteDiagnostics(stderr, ds)
		return "", identity.ExitFinding
	}
	path, err := saveGuideRules(sv, replace)
	if err != nil {
		message(stderr, path, 0, 0, "tego setup: saving the rules file: "+err.Error(), codeIO)
		return "", identity.ExitError
	}
	return path, identity.ExitOK
}

// saveGuideRules retains registry validation and publishes a replacement only after every byte is written.
func saveGuideRules(sv registry.Save, replace bool) (string, error) {
	if !replace {
		return sv.Write()
	}
	path, err := sv.Check()
	if err != nil {
		return path, err
	}
	if sv.Compile != nil {
		if err := sv.Compile(path, sv.Text); err != nil {
			return path, err
		}
	}
	err = replaceGuideFile(sv.Places.User, filepath.Join(registry.AgentsDir, sv.Name+".yaml"), sv.Text, 0600)
	return path, err
}
