// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// contractRef is the contract a command was given (compile's and run's argument, watch's and adopt's --boundary): a
// file named by its path, or an agent's name, which the registry resolved to its file.
type contractRef struct {
	// arg is the argument as given: a path, "-" for standard input (compile only), or a name.
	arg string
	// entry is the resolved name, nil for a path.
	entry *registry.Entry
}

// resolveContract reads arg: an agent name ([a-z0-9-]{1,40}: no '/' and no '.', so never a path to a .yaml file)
// is resolved in the registries, anything else is a path, read as before. generated is a contract tego wrote itself
// (watch's or adopt's with no --boundary), which is a path whatever its spelling.
func resolveContract(arg string, generated bool, m *config.Machine) (contractRef, *registry.Error) {
	if generated || !registry.IsName(arg) {
		return contractRef{arg: arg}, nil
	}
	places, rerr := registryPlaces(m)
	if rerr != nil {
		return contractRef{}, rerr
	}
	e, err := places.Resolve(arg)
	if err != nil {
		var re *registry.Error
		if !errors.As(err, &re) {
			re = &registry.Error{Code: registry.CodeEntry, What: err.Error(), Fix: "give the contract's path", Err: err}
		}
		return contractRef{}, re
	}
	return contractRef{arg: arg, entry: e}, nil
}

// otherWork gives the compile the folders that agents under the person's other rules may change, so that a link in one
// counts as one an agent may have made.
func (c contractRef) otherWork(m *config.Machine) agent.CompileOption {
	return agent.WithOtherWork(func() []agent.WorkPlace {
		return userPlaces(m).OtherWork(savedName(m, c.label()))
	})
}

// savedName is the name the person's own registry keeps the rules file at path under, "" for a file elsewhere.
func savedName(m *config.Machine, path string) string {
	file, err := filepath.Abs(path)
	if err != nil || !sameDir(filepath.Dir(file), filepath.Join(m.Registry.Value, registry.AgentsDir)) {
		return ""
	}
	return strings.TrimSuffix(filepath.Base(file), ".yaml")
}

// userPlaces is the person's own registry.
func userPlaces(m *config.Machine) registry.Places {
	uid, _ := config.InvokingUID()
	return registry.Places{User: m.Registry.Value, UID: uid, Home: m.Home}
}

// enterProject changes into the project tego setup linked to the agent arg names, so a run, a check or an edit by name
// works there from any folder: relative rules, ${TEGO_PROJECT_DIR}, the agent's folder and the run's record all
// follow the working directory. PWD follows too, for the programs a run starts. A path argument, or a name with no
// link, stays where it is. It returns the folder it moved to, "" when it stayed.
func enterProject(arg string, m *config.Machine) (string, *registry.Error) {
	if !registry.IsName(arg) {
		return "", nil
	}
	places, rerr := registryPlaces(m)
	if rerr != nil {
		return "", rerr
	}
	dir, err := places.ProjectOf(arg)
	if err != nil {
		var re *registry.Error
		if !errors.As(err, &re) {
			re = &registry.Error{Code: registry.CodeEntry, What: err.Error(), Fix: "give the contract's path", Err: err}
		}
		return "", re
	}
	if dir == "" || sameDir(places.Dir, dir) {
		return "", nil
	}
	if err := os.Chdir(dir); err != nil {
		return "", &registry.Error{Code: codeIO, Path: dir, What: arg + "'s project " + dir + ": " + err.Error(),
			Fix: "give the contract's path", Err: err}
	}
	_ = os.Setenv("PWD", dir) // only read by the programs the run starts; the directory itself is already changed
	return dir, nil
}

// sameDir reports whether a and b name one folder, through links.
func sameDir(a, b string) bool {
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

// enterRunProject is enterProject for tego run, before it opens a user scope (which keeps the working directory): it
// says once that the run is in the agent's project, and stops the run when the link is refused.
func enterRunProject(arg string, stderr io.Writer) (int, bool) {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return 0, false // the run loads the machine again and reports it
	}
	dir, rerr := enterProject(arg, m)
	if rerr != nil {
		printRefusedName(stderr, "tego run", arg, m, rerr)
		return identity.ExitError, true
	}
	if dir != "" {
		fmt.Fprintf(stderr, "Running in %s (%s's project)\n", tildeHome(dir, m.Home), arg)
	}
	return 0, false
}

// registryPlaces are the registries a name resolves in: the working directory, the machine config's registry:, the
// invoking user, and tego's own paths, which no entry may lie in (its directory, the ledger root, the profiles).
func registryPlaces(m *config.Machine) (registry.Places, *registry.Error) {
	wd, err := os.Getwd()
	if err != nil {
		what := folderGone()
		if what == "" {
			return registry.Places{}, &registry.Error{Code: codeIO, What: "the working directory: " + err.Error(),
				Fix: "give the contract's path", Err: err}
		}
		return registry.Places{}, &registry.Error{Code: codeIO, What: what, Err: err}
	}
	p := userPlaces(m)
	p.Dir, p.Own = wd, []string{m.LedgerRoot.Value, m.Profiles.Value}
	if a, err := anchorPath(m); err == nil {
		p.Own = append(p.Own, filepath.Dir(a))
	}
	return p, nil
}

// printRefusedName prints the refusal of arg, the name cmd was given, under its own code, naming the file it is about.
// Where the name is a program's, it says what to type instead.
func printRefusedName(stderr io.Writer, cmd, arg string, m *config.Machine, e *registry.Error) {
	if e.Code == registry.CodeNotFound {
		if what, lines := programNamed(cmd, arg, m); len(lines) > 0 {
			message(stderr, "", 0, 0, cmd+": "+what, e.Code)
			for _, l := range lines {
				fmt.Fprintln(stderr, record.Printable(l))
			}
			return
		}
	}
	message(stderr, e.Path, 0, 0, cmd+": "+e.Error(), e.Code)
	if e.Code == registry.CodeNotFound && cmd == "tego run" {
		fmt.Fprintln(stderr, "To create an agent contract: tego rules create --agent claude-code (or --agent codex, --agent pi), then tego run agent.yaml")
	}
}

// maxStarting bounds the rules programNamed lists.
const maxStarting = 5

// programNamed is the refusal of a person who typed a program's name where a rules file's belongs, and the lines that
// say what to type instead: tego setup names the rules after the project's folder, so tego run claude is a likely
// first try. The rules that start the program come first; where there are none, how to make some. It has no lines for a
// name that is no program here, and none for a command that takes no name in this place.
func programNamed(cmd, arg string, m *config.Machine) (what string, lines []string) {
	places, rerr := registryPlaces(m)
	if rerr != nil || !slices.Contains([]string{"tego run", "tego rules check", "tego rules edit"}, cmd) {
		return "", nil
	}
	program, label, harness := arg, arg, ""
	for _, a := range guideAgents {
		if a.harness != "" && (a.harness == arg || a.command == arg) {
			program, label, harness = a.command, a.label, a.harness
		}
	}
	what = fmt.Sprintf("no rules are named %s (looked in ./%s, ./%s", arg, registry.ProjectFile, filepath.Join(registry.ProjectDir, registry.AgentsDir))
	if places.User != "" {
		what += " and " + tildeHome(filepath.Join(places.User, registry.AgentsDir), m.Home)
	}
	what += ")"
	if lines = listRulesFor(places, cmd, program, label, m.Home); len(lines) > 0 {
		return what, lines
	}

	asks := stdinIsTerminal() && stderrIsTerminal()
	switch _, err := guideLookPath(program); {
	case harness != "" && asks:
		lines = []string{"To set up " + label + ": tego setup"}
	case harness != "":
		lines = []string{"To make rules for " + label + " without questions: tego rules create --agent " + harness + ", then tego run agent.yaml"}
	case err == nil && asks:
		lines = []string{"To make rules for " + label + ": tego setup, then choose Another program"}
	default:
		return "", nil
	}
	if names := places.Names(); len(names) > 0 {
		what += "; the names there: " + strings.Join(names, ", ")
	}
	return what, lines
}

// listRulesFor is a title and the first maxStarting of rulesThatStart, nil when there are none.
func listRulesFor(places registry.Places, cmd, program, label, home string) []string {
	found := rulesThatStart(places, cmd, program, home)
	if len(found) == 0 {
		return nil
	}
	if n := len(found) - maxStarting; n > 0 {
		found = append(found[:maxStarting], fmt.Sprintf("  and %d more: tego contracts", n))
	}
	return append([]string{"These rules start " + label + ":"}, found...)
}

// rulesThatStart is a line for each of the rules whose own command starts program: the folder they belong to, then cmd
// with their name. This folder's come first.
func rulesThatStart(places registry.Places, cmd, program, home string) []string {
	var here, others []string
	places = places.ReadOnce()
	for _, n := range places.AllNames() {
		e, err := places.Resolve(n)
		if err != nil || e.Program() != program {
			continue
		}
		dir, _ := places.ProjectOf(n) // a link that cannot be read is said when the name is used
		switch line := cmd + " " + n; {
		case e.Registry == registry.Project, sameDir(dir, places.Dir):
			here = append(here, "  this folder: "+line)
		case dir != "":
			others = append(others, "  "+tildeHome(dir, home)+": "+line)
		default:
			others = append(others, "  "+line)
		}
	}
	return append(here, others...)
}

// load is agent.Load of the file: for a name, the bytes the registry read through the descriptor it checked, labelled
// with the file's path, so the file recorded is the one compiled.
func (c contractRef) load(profiles agent.ProfileSource) (*agent.Contract, []agent.Diagnostic, error) {
	if c.entry != nil {
		return agent.LoadBytes(c.entry.Path, c.entry.Data, profiles)
	}
	return loadContract(c.arg, profiles)
}

// label is the file the command's own messages name.
func (c contractRef) label() string {
	if c.entry != nil {
		return c.entry.Path
	}
	return contractLabel(c.arg)
}

// source is what run_start records of the contract (record.ContractSource): the file's absolute path (the one the
// table was compiled from), and the name and registry it was resolved from. nil for standard input.
func (c contractRef) source(rt *agent.RuleTable) *record.ContractSource {
	if c.entry != nil {
		return &record.ContractSource{Learn: contractLearn(rt), Path: c.entry.Path, Name: c.entry.Name, Registry: c.entry.Registry}
	}
	if c.arg == stdinContract || rt == nil || rt.ContractPath == "" {
		return nil
	}
	return &record.ContractSource{Path: rt.ContractPath, Learn: contractLearn(rt)}
}

// contractLearn copies the compiled top-level history, never a file read after compile.
func contractLearn(rt *agent.RuleTable) *record.LearnNote {
	if rt == nil || rt.Contract == nil || rt.Contract.Learn == nil {
		return nil
	}
	n := *rt.Contract.Learn
	n.Withheld = append([]string(nil), n.Withheld...)
	return &n
}
