// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// starter is the agent.yaml tego init writes; __NAME__ becomes the agent id. The starter quotes it,
// since name is a YAML string and an id such as 2024, true or null is not one
// when plain; an agent id ([a-z0-9-]) never needs an escape inside the double quotes.
//
//go:embed agent.starter.yaml
var starter string

// Names of what init creates (relative to the project directory).
const (
	initDir       = ".tego"
	initContract  = "agent.yaml"
	initGitignore = ".gitignore"
	initIgnored   = ".tego/runs/"
	// initMarker opens every starter contract; a file without it is foreign and never overwritten
	// without --force.
	initMarker = setup.Marker
)

func init() { register(cmdInit) }

// cmdInit is `tego init [--name <agent>] [--force] [dir]` (R29): creates .tego/, a starter
// agent.yaml and the .gitignore line. Idempotent: a second run changes nothing and exits 0. An
// agent.yaml that init did not write is refused with exit 1 [exists] unless --force replaces it.
//
// With --preset <list> the agent.yaml extends the named presets and carries the --write
// folders, the --allow-host hosts and the --command line, composed by internal/setup and compiled offline before it
// is written; --list prints the presets and host groups.
func cmdInit() Command {
	var f initFlags
	liveMode := " [--live-mode locked|adjustable]"
	if !rootLevels() {
		liveMode = ""
	}
	return Command{
		Name:    "init",
		Summary: "scaffold .tego/ and a starter agent.yaml in a project directory",
		Usage:   "[--name <agent>] [--force]" + liveMode + " [--agent claude-code|codex|pi] [--prompt <text>] [--preset <list> [--write <dir>]... [--allow-host <host[:port]|@group>]... [--command <line>]] [--list] [dir]",
		Flags:   f.register,
		Run:     f.run,
	}
}

// initFlags is what `tego init`'s flags said, before they are checked.
type initFlags struct {
	name      string
	force     bool
	list      bool
	preset    string
	command   string
	agentKind string
	prompt    string
	writes    []string
	hosts     []string
	live      string
}

func (f *initFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&f.name, "name", "", "agent id for the starter contract (default: the directory name)")
	fs.BoolVar(&f.force, "force", false, "replace an agent.yaml that tego rules create did not write")
	fs.StringVar(&f.preset, "preset", "", "write a contract from presets, a comma list of no-secrets, no-prod, repo-only-writes, ci")
	fs.Func("write", "with --preset or --agent: a folder the agent may write (repeatable)", func(v string) error { f.writes = append(f.writes, v); return nil })
	fs.Func("allow-host", "with --preset or --agent: a host[:port] or @group the agent may reach (repeatable)", func(v string) error { f.hosts = append(f.hosts, v); return nil })
	fs.StringVar(&f.agentKind, "agent", "", "write a contract for claude-code, codex or pi (API key); --list shows setup commands")
	fs.StringVar(&f.prompt, "prompt", "", "with --agent: an initial task, passed as one literal argument")
	fs.StringVar(&f.command, "command", "", "with --preset: the agent's command line (default: a short demo of the presets)")
	fs.BoolVar(&f.list, "list", false, "print the presets, agents and host groups")
	live := "how the agent's rules change while it runs: locked (the default: file, program and network rules are " +
		"fixed when the run starts; tighten while it runs, loosen from the next run)"
	if rootLevels() {
		live += " or adjustable (live both ways: loosen and tighten while it runs inside a fence Tego's live layer enforces; " +
			"needs tier cgroup or bpflsm). docs/user/live-modes.md weighs the two"
	}
	fs.StringVar(&f.live, "live-mode", string(agent.LiveLocked), live)
}

func (f *initFlags) run(_ context.Context, fs *flag.FlagSet, stdout, stderr io.Writer) int {
	if f.list {
		return printPresetList(stdout, stderr)
	}
	dir, mode, problem := f.settle(fs)
	if problem != "" {
		message(stderr, "", 0, 0, problem, codeUsage)
		return identity.ExitUsage // R25: usage error
	}
	if f.preset == "" {
		return runInitLive(dir, f.name, f.force, nil, mode, stdout, stderr)
	}
	return runInitLive(dir, f.name, f.force, &setup.Options{Presets: []string{f.preset}, Writes: f.writes, Hosts: f.hosts, Command: f.command, Agent: f.agentKind, Prompt: f.prompt}, mode, stdout, stderr)
}

// settle checks the flags against each other, fills in what --agent implies, and returns the project directory and the
// live mode, or the first thing wrong, as the line to say.
func (f *initFlags) settle(fs *flag.FlagSet) (dir string, mode agent.LiveMode, problem string) {
	if fs.NArg() > 1 {
		return "", "", "tego rules create: at most one directory argument"
	}
	dir = "."
	if fs.NArg() == 1 && fs.Arg(0) == "" {
		// An unset "$DIR" named no directory, and the current one got the scaffold.
		return "", "", "tego rules create: the directory is an empty string; give none for the current directory"
	}
	if fs.NArg() == 1 {
		dir = fs.Arg(0)
	}
	mode = agent.LiveMode(f.live)
	if mode != agent.LiveLocked && mode != agent.LiveAdjustable {
		return "", "", fmt.Sprintf("tego rules create: --live-mode %q is not locked or adjustable (docs/user/live-modes.md)", f.live)
	}
	if mode == agent.LiveAdjustable && !rootLevels() {
		return "", "", "tego rules create: --live-mode adjustable: " + adjustableNeeds
	}
	if f.agentKind != "" {
		if f.preset == "" {
			f.preset = "no-secrets,no-prod,repo-only-writes"
		}
		if len(f.writes) == 0 {
			f.writes = slices.Clone(setup.DefaultWrites)
		}
	}
	if flagGiven(fs, "agent") && f.agentKind == "" || flagGiven(fs, "prompt") && (f.prompt == "" || f.agentKind == "") {
		return "", "", "tego rules create: --agent and --prompt need non-empty values; use tego rules create --agent claude-code --prompt <text>"
	}
	if f.preset == "" && (len(f.writes) > 0 || len(f.hosts) > 0 || f.command != "") {
		return "", "", "tego rules create: --write, --allow-host and --command fill a preset contract; add --preset <list>"
	}
	return dir, mode, ""
}

// runInitLive performs init in dir, writing a preset contract when po is not nil, in the live mode `--live-mode`
// chose (ADR 0125): Locked writes exactly the contract init always wrote; Adjustable appends liveAdjustableBlock.
func runInitLive(dir, name string, force bool, po *setup.Options, live agent.LiveMode, stdout, stderr io.Writer) int {
	abs, code := initProjectDir(dir, stderr)
	if abs == "" {
		return code
	}
	if name == "" {
		name = agentNameFor(abs)
	}
	id, err := identity.ParseAgentID(name)
	if err != nil {
		message(stderr, "", 0, 0, fmt.Sprintf("tego rules create: --name %q is not an agent id ([a-z0-9-]{1,40})", name), codeUsage)
		return identity.ExitUsage // R25: usage error
	}
	r := &initRun{abs: abs, id: id, force: force, po: po, live: live, stdout: stdout, stderr: stderr,
		contractPath: filepath.Join(abs, initContract)}
	if code, stop := r.open(); stop {
		return code
	}
	defer func() { _ = r.root.Close() }() // a path descriptor: nothing to flush
	if code, stop := r.checkOwner(); stop {
		return code
	}
	// Notes for a project folder that is an overlay's own layer folder come after the result, so they are said as
	// init returns.
	defer func() {
		if len(r.laterNotes) > 0 {
			laterNotes(stderr, r.laterNotes)
		}
	}()
	if po != nil {
		if code, stop := r.compose(); stop {
			return code
		}
	}
	if code, stop := r.checkWritable(); stop {
		return code
	}
	if initChecked != nil {
		initChecked()
	}
	if code, stop := r.scaffold(); stop {
		return code
	}
	r.report()
	return identity.ExitOK
}

// initChecked, set by this package's tests, runs after init checked the project folder and before its first write:
// a test swaps the folder there, with no clock involved.
var initChecked func()

// open resolves the project folder once and opens it with no symbolic link on its path (beneath.Root). Every write
// init makes is beneath that descriptor (internal/platform/beneath): the project folder is one an agent that ran
// there, any process of the person, or under sudo a less-privileged owner can write, so a component of its path
// swapped for a link after this is never followed, and the folder written is the folder checked, wherever it is moved.
// A project reached through a link (a cd through a linked folder) is the folder the link leads to.
func (r *initRun) open() (code int, stop bool) {
	real, err := filepath.EvalSymlinks(r.abs)
	if err == nil {
		r.root, err = beneath.Root(real)
	}
	if err != nil {
		why := err.Error()
		if errors.Is(err, unix.ELOOP) {
			why += ", so the project folder changed while it was being opened: nothing was written"
		}
		message(r.stderr, r.abs, 0, 0, "tego rules create: "+why, codeIO)
		return identity.ExitError, true // R25: Tego's own error
	}
	r.real = real
	return identity.ExitOK, false
}

// initProjectDir is the absolute project folder init scaffolds. init scaffolds a project that exists and does not
// create one: a missing directory, or a path that is not one, is the caller's mistake and a usage error naming it
// (R29); creating it would turn a typo into a new project. An empty result is the exit code to return.
func initProjectDir(dir string, stderr io.Writer) (string, int) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		message(stderr, dir, 0, 0, "tego rules create: "+err.Error(), codeIO)
		return "", identity.ExitError // R25: Tego's own error
	}
	fi, err := os.Stat(abs)
	if err == nil && fi.IsDir() {
		return abs, identity.ExitOK
	}
	what := "does not exist"
	if err == nil {
		what = "is not a directory"
	} else if !errors.Is(err, os.ErrNotExist) {
		what = "cannot be read: " + err.Error()
	}
	why := fmt.Sprintf("tego rules create: %s %s; name a project folder that is there", abs, what)
	if err != nil && errors.Is(err, os.ErrNotExist) {
		if words := windowsPathWords(dir, true); words != "" {
			if form, _ := classifyWindowsPath(dir); form == windowsOwn && ownDistribution() {
				why = fmt.Sprintf("tego rules create: %s does not exist; %s", dir, words)
			} else {
				why = fmt.Sprintf("tego rules create: %s is not a folder here; %s", dir, words)
			}
		}
	}
	message(stderr, abs, 0, 0, why, codeUsage)
	return "", identity.ExitUsage // R25: usage error
}

// initRun is one `tego init`: the project folder, what the flags asked for, and what has been done so far.
type initRun struct {
	abs          string
	id           identity.AgentID
	force        bool
	po           *setup.Options // the preset contract to compose; nil writes the starter
	live         agent.LiveMode
	stdout       io.Writer
	stderr       io.Writer
	contractPath string  // for words: agent.yaml in the project folder as the person named it
	real         string  // the project folder with its links resolved, as open opened it
	root         *sys.FD // the project folder, held from open to init's last write

	composed   *setup.Result
	env        setup.CheckEnv
	write      bool // the contract is to be written: none is there, or --force
	rootTier   bool // an Adjustable contract written with tier: cgroup in place of the template's tier: landlock
	actions    []string
	laterNotes []agent.Diagnostic
}

// step records what a step did, or says why it failed; it reports whether init may go on.
func (r *initRun) step(what string, done bool, err error, file string) bool {
	if err != nil {
		code := codeIO
		if errors.Is(err, errForeign) || errors.Is(err, errInitDirTaken) {
			code = codeExists
		}
		message(r.stderr, filepath.Join(r.abs, file), 0, 0, "tego rules create: "+err.Error(), code)
		return false
	}
	if done {
		r.actions = append(r.actions, what)
	}
	return true
}

// stepExit is the exit code for a failed step: a finding when err is the sentinel that says the path holds something
// else (R25), otherwise Tego's own error.
func stepExit(err, finding error) int {
	if errors.Is(err, finding) {
		return identity.ExitFinding
	}
	return identity.ExitError
}

// compose drafts the preset contract, compiled offline, before anything is created. The contract is composed for the
// project folder with its symlinks resolved, as the dashboard's check resolves it, and its folders are made beneath
// the descriptor open holds (setup.ApplyAt), so a link swapped into its path after this is never followed.
func (r *initRun) compose() (code int, stop bool) {
	var err error
	r.po.Dir = r.real
	r.po.Name = string(r.id)
	r.po.Home, _ = os.UserHomeDir()
	if w := r.holdsRules(); w != "" {
		message(r.stderr, "", 0, 0, fmt.Sprintf("tego rules create: --write %s holds %s, and an agent may not change its own rules: name the folders it works in, "+
			"as in --write src/ --write tests/, or run tego setup, which keeps the rules outside the project", w, initContract), codeUsage)
		return identity.ExitUsage, true // R25: a usage error
	}
	if r.env, code = initCheckEnv(r.stderr); code != identity.ExitOK {
		return code, true
	}
	if r.composed, err = setup.Draft(*r.po, r.env); err != nil {
		code, exit := codeUsage, identity.ExitUsage
		if !setup.IsUsage(err) {
			code, exit = codeIO, identity.ExitError
		}
		message(r.stderr, "", 0, 0, "tego rules create: "+err.Error(), code)
		return exit, true // R25: a usage error, or Tego's own
	}
	return identity.ExitOK, false
}

// holdsRules is the first --write folder that the rules file lies in or is, "" for none. The compile refuses one it is
// not told of here, a folder reached through a link, in its own words.
func (r *initRun) holdsRules() string {
	rules := filepath.Join(r.real, initContract)
	for _, w := range r.po.Writes {
		p := w
		if rest, home := strings.CutPrefix(w, "~/"); home {
			p = filepath.Join(r.po.Home, rest)
		} else if !filepath.IsAbs(w) {
			p = filepath.Join(r.real, w)
		}
		if subpath.Within(rules, p) {
			return w
		}
	}
	return ""
}

// checkOwner refuses, as root, a project folder that is not root's (exit 125 [privilege]), before anything is
// created: the folder and files root made there would be root's, in another user's project, and that user's own tego
// could not replace them. It looks at the folder init holds, not at its path again.
func (r *initRun) checkOwner() (code int, stop bool) {
	if learnEUID() != 0 {
		return identity.ExitOK, false
	}
	var st unix.Stat_t
	if err := r.root.Fstat(&st); err != nil {
		message(r.stderr, r.abs, 0, 0, "tego rules create: "+err.Error(), codeIO)
		return identity.ExitError, true // R25: an I/O failure is Tego's own error
	}
	if st.Uid == 0 {
		return identity.ExitOK, false
	}
	message(r.stderr, r.abs, 0, 0, fmt.Sprintf("tego rules create: as root in a folder that belongs to uid %d: the files root made there "+
		"(agent.yaml, .tego/) would be root's, in that user's project, where their own tego could not replace them; "+
		"nothing was written; run tego rules create as the folder's owner, without sudo", st.Uid), codePrivilege)
	return identity.ExitLauncher, true
}

// checkWritable refuses a project folder init cannot write, after every usage check and before anything is created.
// The common case is a Mac folder, which Tego's Lima VM mounts read-only.
func (r *initRun) checkWritable() (code int, stop bool) {
	err := unix.Access(r.abs, unix.W_OK)
	if err == nil {
		return identity.ExitOK, false
	}
	why := "permission denied"
	if errors.Is(err, unix.EROFS) {
		why = "read-only file system"
	}
	message(r.stderr, r.abs, 0, 0, fmt.Sprintf("tego rules create: %s is not writable (%s); agent.yaml and .tego/ go there", r.abs, why), codeIO)
	base := filepath.Base(r.abs)
	writeHint(r.stderr, "make the project in a folder you can write (inside Tego's VM on a Mac), then run tego rules create there:",
		"mkdir -p ~/"+base+" && cd ~/"+base)
	return identity.ExitError, true // R25: an I/O failure is Tego's own error, as ensureDir's
}

// scaffold plans what is to be written, then creates the .tego folder, the contract and the .gitignore lines. Every
// file is planned before anything is written: a link, a FIFO or an oversized .gitignore refused init only after
// .tego/ and agent.yaml were created, and the refusal did not say so.
func (r *initRun) scaffold() (code int, stop bool) {
	var err error
	r.write, err = planContract(r.root, r.abs, r.force)
	if !r.step("", false, err, initContract) {
		return stepExit(err, errForeign), true // a finding: an existing foreign contract
	}
	// --force replaces rules a later run is held to; a first file in a folder is not a change to any.
	if r.write && r.force {
		if _, err := os.Lstat(r.contractPath); err == nil && refuseGoverned("rules create --force", r.stderr) {
			return identity.ExitFinding, true
		}
	}
	gitignore, _, err := readInitFile(r.root, r.abs, initGitignore, false)
	if !r.step("", false, err, initGitignore) {
		return identity.ExitError, true
	}
	if missingLines(gitignore, r.ignored()) {
		// A line will be added: the file must be the project's own, one name (readInitFile's write check).
		if _, _, err := readInitFile(r.root, r.abs, initGitignore, true); !r.step("", false, err, initGitignore) {
			return identity.ExitError, true
		}
	}
	if r.write && r.composed != nil {
		before, after := createNotes(r.composed.Diagnostics, r.po.Writes, inOverlayLayer(r.po.Dir))
		r.composed.Diagnostics, r.laterNotes = before, after
		if refusedComposed(r.stderr, r.contractPath, r.composed) {
			return identity.ExitFinding, true
		}
	}
	done, err := ensureDir(r.root, r.abs, initDir)
	if done && err == nil {
		// The .tego folder is Tego's, made in the person's project: the list names it, so tego uninstall --everything can.
		recordCreated(ownLogHomeOf(os.Geteuid()), createdThing{Kind: createdProject, Path: filepath.Join(r.abs, initDir)})
	}
	if !r.step("created "+initDir+"/", done, err, initDir) {
		return stepExit(err, errInitDirTaken), true // a finding: the path is something else
	}
	switch {
	case r.write && r.composed != nil:
		if code, stop := r.writeComposed(); stop {
			return code, true
		}
	case r.write:
		if code, stop := r.writeStarter(); stop {
			return code, true
		}
	}
	return r.ignoreGenerated()
}

// writeComposed creates the composed contract's folders and writes the contract. Draft compiled the bytes offline
// before anything was created, so a contract that does not compile leaves no agent.yaml and no folder behind; ApplyAt
// makes the folders beneath the project folder init holds, compiles again with them in place (a check Draft could not
// make, R10) and removes them when that refuses.
func (r *initRun) writeComposed() (code int, stop bool) {
	made, ds, ok, err := setup.ApplyAt(context.Background(), r.root, r.composed, r.po.Dir, r.env)
	if err != nil {
		message(r.stderr, r.abs, 0, 0, "tego rules create: "+err.Error(), codeIO)
		return identity.ExitError, true // R25: Tego's own error
	}
	if !ok {
		r.composed.Diagnostics, r.composed.OK = errorsOnly(ds), false // Draft printed the warnings
		refusedComposed(r.stderr, r.contractPath, r.composed)
		return identity.ExitFinding, true // R25: a finding, as compile's own exit for the same contract
	}
	held := setup.HeldPlaces(r.po.Dir, made)
	for _, d := range made {
		if !slices.Contains(held, d) {
			r.actions = append(r.actions, "created "+d+"/")
		}
	}
	if len(held) > 0 {
		r.actions = append(r.actions, fmt.Sprintf("created %d files and folders in %s/ that no run may change", len(held), filepath.Dir(held[0])))
	}
	for _, line := range setup.StandsBefore(r.po.Dir, made) {
		message(r.stderr, "", 0, 0, "note: "+line, codeHeldPlaces)
	}
	content, pinned := withLiveMode(r.composed.Contract, r.live)
	err = writeContractBytes(r.root, r.abs, initContract, content, r.force)
	r.rootTier = pinned
	what := fmt.Sprintf("created %s (name: %s, presets: %s)", initContract, r.id, strings.Join(r.composed.Presets, ","))
	if !r.step(what, true, err, initContract) {
		return stepExit(err, errForeign), true // another writer may have created the contract after planning
	}
	return identity.ExitOK, false
}

// writeStarter writes the starter contract, named for the agent.
func (r *initRun) writeStarter() (code int, stop bool) {
	var content []byte
	content, r.rootTier = withLiveMode([]byte(strings.ReplaceAll(starter, "__NAME__", string(r.id))), r.live)
	err := writeContractBytes(r.root, r.abs, initContract, content, r.force)
	if !r.step(fmt.Sprintf("created %s (name: %s)", initContract, r.id), true, err, initContract) {
		return stepExit(err, errForeign), true
	}
	return identity.ExitOK, false
}

// ignored are the lines init adds to the project's .gitignore.
func (r *initRun) ignored() []string {
	ignored := []string{initIgnored}
	if r.composed != nil {
		ignored = append(ignored, r.composed.Ignore...)
	}
	return ignored
}

// missingLines reports whether any of lines is not a line of existing (blanks around it aside), as ensureLine reads it.
func missingLines(existing []byte, lines []string) bool {
	have := map[string]bool{}
	for _, l := range strings.Split(string(existing), "\n") {
		have[strings.TrimSpace(l)] = true
	}
	for _, l := range lines {
		if !have[l] {
			return true
		}
	}
	return false
}

// ignoreGenerated adds the folders init made to the project's .gitignore.
func (r *initRun) ignoreGenerated() (code int, stop bool) {
	for _, line := range r.ignored() {
		done, err := ensureLine(r.root, r.abs, initGitignore, line)
		if !r.step(fmt.Sprintf("added %s to %s", line, initGitignore), done, err, initGitignore) {
			return identity.ExitError, true // R25: Tego's own error
		}
	}
	return identity.ExitOK, false
}

// report says what init did, or that it had nothing to do, and what to type next.
func (r *initRun) report() {
	out := r.stdout
	if len(r.actions) == 0 {
		fmt.Fprintf(out, "tego rules create: already initialized (%s)\n", r.abs)
		r.sayNotApplied()
		return
	}
	for _, a := range r.actions {
		fmt.Fprintln(out, a)
	}
	r.sayNotApplied()
	if r.live == agent.LiveAdjustable && r.write {
		fmt.Fprintln(out, "live mode: adjustable (live both ways): list under live.fence what you may grant while it runs; "+
			"Tego's live layer, not the kernel, refuses those entries until you lift them (docs/user/live-modes.md)")
		if r.rootTier {
			fmt.Fprintln(out, "tier: cgroup written in place of tier: landlock: Adjustable needs tier cgroup or bpflsm, which need root")
		} else {
			fmt.Fprintln(out, "Adjustable needs tier cgroup or bpflsm, which need root: a run that lands at tier landlock is refused")
		}
	}
	switch {
	case r.composed != nil && r.write:
		fmt.Fprintln(out, "presets:")
		for _, n := range r.composed.Notes {
			fmt.Fprintln(out, n)
		}
		fmt.Fprintf(out, "next, from %s (the rules file's paths are relative to it): tego rules check agent.yaml; tego run agent.yaml; tego receipt\n", r.abs)
	case r.write:
		// The starter's command is a placeholder: run as written in a project with no agent.py, the run ends on
		// python's "can't open file", so the hint says to replace it.
		next := "next: set command: in agent.yaml to your agent's command line, then tego rules check agent.yaml; tego run agent.yaml"
		if _, err := os.Stat(filepath.Join(r.abs, "agent.py")); err == nil {
			next = "next: tego rules check agent.yaml; tego run agent.yaml (it runs python3 agent.py)"
		}
		fmt.Fprintln(out, next)
	}
}

// sayNotApplied says which flags a re-run did not apply: an agent.yaml init wrote earlier is kept, where "already
// initialized" alone read as if the flags had been.
func (r *initRun) sayNotApplied() {
	if r.composed != nil && !r.write {
		fmt.Fprintf(r.stdout, "tego rules create: %s already exists, so these --preset flags were not applied: edit it, or re-run with --force to replace it\n", initContract)
		if r.po.Agent != "" {
			fmt.Fprintf(r.stdout, "--agent and --prompt were not applied either; to replace the contract: tego rules create --force --agent %s %s\n", shellQuote(r.po.Agent), shellQuote(r.abs))
		}
	}
	if r.live == agent.LiveAdjustable && !r.write {
		fmt.Fprintf(r.stdout, "tego rules create: %s already exists, so --live-mode adjustable was not applied: add its live: section (docs/user/live-modes.md), or re-run with --force to replace it\n", initContract)
	}
}

// refusedComposed prints the diagnostics Draft's offline compile found for r and, when one is an error, the line
// saying nothing was written, with compile's own code; it reports whether init must stop.
func refusedComposed(stderr io.Writer, contractPath string, r *setup.Result) bool {
	_ = agent.WriteDiagnostics(stderr, runNotices(r.Diagnostics, false)) // best effort: stderr is the diagnostics' only reader
	if r.OK {
		return false
	}
	message(stderr, contractPath, 0, 0, "tego rules create: the agent.yaml composed from these flags does not compile, so nothing was written; the diagnostics above say which entry to change (a --command not on PATH, a --write folder)", agent.CodeSchema)
	return true
}

// createNotes is ds, less the compile warning that a rule's folder is on an overlay filesystem. It is there for a
// person who wrote a rule against an overlay's upper or lower layer folder, which never applies to the merged tree the
// agent sees. In a container the project folder is on the image's overlay as a matter of course, and `tego rules create`
// composed every entry from the project folder and the presets (none is a layer folder), so two lines before the result
// told the person nothing to act on. With --write the person named a folder themselves, so the
// notes stay where they were. When the project folder is itself an overlay layer folder (projectInLayer), the rules
// never apply to the merged tree: the one case a person must hear about, so the notes are returned as after, to be said
// once, after the result. `tego rules check` prints the notes for the file whatever the way it was made.
func createNotes(ds []agent.Diagnostic, writes []string, projectInLayer bool) (before, after []agent.Diagnostic) {
	if len(writes) > 0 {
		return ds, nil
	}
	before = make([]agent.Diagnostic, 0, len(ds))
	for _, d := range ds {
		switch {
		case d.Code == agent.CodeMountWarning && strings.Contains(d.Message, " is on an overlay filesystem: "):
			if projectInLayer {
				after = append(after, d)
			}
		default:
			before = append(before, d)
		}
	}
	return before, after
}

// laterNotes prints the notes a result is followed by.
func laterNotes(stderr io.Writer, ds []agent.Diagnostic) {
	_ = agent.WriteDiagnostics(stderr, runNotices(ds, false)) // best effort, as refusedComposed's
}

// layerFolders is the overlay layer folders (upper, work and lower directories) the mount table names; a variable so a
// test gives it the machine it needs. Nil when the table cannot be read: no folder is then called a layer.
var layerFolders = func() []string {
	mt, _, err := agent.ReadMountSnapshot("/proc/self/mountinfo")
	if err != nil {
		return nil
	}
	var out []string
	for _, point := range mt.Points() {
		for _, l := range mt.Of(point).Layers {
			if !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
	}
	return out
}

// inOverlayLayer reports whether dir is, or lies inside, a layer folder of an overlay mount (layerFolders).
func inOverlayLayer(dir string) bool {
	for _, l := range layerFolders() {
		if subpath.Within(dir, l) {
			return true
		}
	}
	return false
}

// errorsOnly is the error diagnostics of ds.
func errorsOnly(ds []agent.Diagnostic) []agent.Diagnostic {
	var out []agent.Diagnostic
	for _, d := range ds {
		if d.IsError() {
			out = append(out, d)
		}
	}
	return out
}

// initCheckEnv is the machine a preset contract is checked against before init writes it: the one `tego compile
// --offline` compiles against (the machine config, its profiles, PATH, the home, the tiers this binary builds and the
// chain anchor), so a contract init writes compiles as compile would compile it. A machine config that cannot be read
// is Tego's own error, as it is for compile.
func initCheckEnv(stderr io.Writer) (setup.CheckEnv, int) {
	m, cds, err := loadMachine(config.TrustAbort)
	writeConfigDiagnostics(stderr, cds)
	if err != nil {
		configRefused(stderr, "tego rules create", err)
		return setup.CheckEnv{}, identity.ExitError // R25: Tego's own error (I/O on a config layer)
	}
	opts := []agent.CompileOption{agent.WithPATH(os.Getenv("PATH")), agent.WithClock(time.Now), agent.WithTiers(builtTiers()...)}
	if m.Home != "" {
		opts = append(opts, agent.WithHome(m.Home))
	}
	opts = append(opts, anchorCompileOptions(m)...)
	return setup.CheckEnv{Machine: m, Profiles: profileSources(m), Options: opts}, identity.ExitOK
}

// printPresetList is `tego init --list`: each preset with its revision and promise, and the host groups.
func printPresetList(stdout, stderr io.Writer) int {
	fmt.Fprintln(stdout, "presets (tego rules create --preset a,b,c; docs/user/presets.md):")
	for _, p := range presets.List() {
		fmt.Fprintf(stdout, "  %-17s %s@%d: %s\n", p.Name, p.Ref(), p.Revision, p.Promise)
	}
	gs, err := presets.HostGroups()
	if err != nil {
		message(stderr, "", 0, 0, "tego rules create: "+err.Error(), codeIO)
		return identity.ExitError // R25: Tego's own error
	}
	fmt.Fprintln(stdout, "agents (--agent; no credential is read):")
	for _, a := range setup.Harnesses() {
		fmt.Fprintf(stdout, "  %s: %s\n", a.Name, a.Summary)
		for _, n := range a.Notes {
			fmt.Fprintln(stdout, n)
		}
		fmt.Fprintln(stdout, setup.DefaultWritesNote)
	}
	fmt.Fprintln(stdout, "host groups (--allow-host @group):")
	for _, g := range gs {
		fmt.Fprintf(stdout, "  @%-14s %s\n", g.Name, strings.Join(g.Hosts, " "))
	}
	fmt.Fprintln(stdout, "always on: no local daemon sockets (ADR 0070), no privilege escalation (no_new_privs)")
	return identity.ExitOK
}

// errForeign marks an existing file that tego init did not write.
var errForeign = errors.New("exists and was not written by tego rules create; re-run with --force to replace it")

// errInitDirTaken marks a .tego that is not a directory. --force replaces agent.yaml and nothing else, so the message
// offers no flag: errForeign's sent the reader round in a circle.
var errInitDirTaken = errors.New("exists and is not a directory; move it aside and run tego rules create again")

// agentNameFor derives an agent id from a directory name: lower-case, every other rune to '-',
// trimmed to 40, "agent" when nothing is left.
func agentNameFor(abs string) string {
	base := strings.ToLower(filepath.Base(abs))
	var b strings.Builder
	for _, r := range base {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.Trim(b.String(), "-")
	for strings.Contains(s, "--") {
		s = strings.ReplaceAll(s, "--", "-")
	}
	if len(s) > 40 {
		s = strings.Trim(s[:40], "-")
	}
	if s == "" {
		return "agent"
	}
	return s
}

// ensureDir makes the folder name (0700) beneath root, the project folder dir names, when it is absent; reports
// whether it did. Something there that is not a folder is errInitDirTaken; a symbolic link is refused by name, never
// taken for the folder, wherever it leads.
func ensureDir(root *sys.FD, dir, name string) (bool, error) {
	made, err := beneath.MkdirAll(context.Background(), root, dir, name, 0o700)
	switch {
	case errors.Is(err, unix.ENOTDIR):
		return false, errInitDirTaken
	case errors.Is(err, unix.ELOOP):
		return false, fmt.Errorf("%w: remove the link, or replace it with a folder, and run tego rules create again; if you "+
			"linked it on purpose, move the folder it leads to here in its place (Tego keeps only a run's working files in "+
			".tego, and tego rules create never follows a link there; ledger_root in the machine config says where run records go)", err)
	case err != nil:
		return false, fmt.Errorf("mkdir: %w", err)
	}
	return len(made) > 0, nil
}

// planContract decides what init does with agent.yaml before anything is created, so a refusal
// leaves nothing behind, .tego/ included: write it when absent, leave an init-written one alone,
// and replace anything else (a foreign file, a symbolic link, a FIFO) only with force.
func planContract(root *sys.FD, dir string, force bool) (write bool, err error) {
	existing, exists, err := readInitFile(root, dir, initContract, false)
	switch {
	case !exists:
		return true, nil
	case force && (err == nil || errors.Is(err, errNotProjectFile)):
		return true, nil
	case err == nil && setup.Written(existing):
		return false, nil
	case err == nil:
		return false, errForeign
	case errors.Is(err, errNotProjectFile):
		return false, fmt.Errorf("%w: %w", err, errForeign)
	}
	return false, err
}

// liveAdjustableBlock is what `tego init --live-mode adjustable` appends to the contract it writes (ADR 0125): the
// two modes in a line each, and an empty fence to fill.
const liveAdjustableBlock = `
# How this agent's rules change while it runs (docs/user/live-modes.md):
#   locked:     file, program and network rules are fixed when the run starts; tighten while it runs, loosen from the next run.
#   adjustable: the kernel enforces a wider fence; Tego's live layer enforces the rules inside it, so you can
#               loosen and tighten while it runs. Weaker if Tego fails; needs tier cgroup or bpflsm (root).
live:
  mode: adjustable
  fence:            # what you may grant while it runs; every entry starts refused
    read: []
    net: []
    exec: []
`

// withLiveMode is content as `--live-mode` makes it: unchanged under Locked; under Adjustable with
// liveAdjustableBlock appended and a `tier: landlock` line, which Adjustable is refused at, made `tier: cgroup`
// (pinned says so).
func withLiveMode(content []byte, live agent.LiveMode) (out []byte, pinned bool) {
	if live != agent.LiveAdjustable {
		return content, false
	}
	lines := strings.SplitAfter(string(content), "\n")
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, "tier: landlock"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\n' || rest[0] == '#') {
			lines[i], pinned = "tier: cgroup"+rest, true
		}
	}
	s := strings.Join(lines, "")
	if !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return []byte(s + liveAdjustableBlock), pinned
}

// writeContractBytes publishes a contract as name beneath root, the project folder dir names, atomically: a temporary
// file made there exclusively, then a link to name that refuses an existing destination, including one created after
// planContract; a filesystem with no hard links gets renameat2(RENAME_NOREPLACE), with the same answer. With force, a
// rename replaces whatever is at name, a symbolic link itself rather than the file it leads to. Every name is one
// component relative to root's descriptor, so no step follows a link out of the project folder.
func writeContractBytes(root *sys.FD, dir, name string, content []byte, force bool) error {
	tmp, f, err := createTemp(root, dir, "."+name+".")
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	// After a link the temporary name is the second one, and after a rename it is gone (ENOENT): either way it goes.
	defer func() { _ = root.Borrow(func(n int) error { return unix.Unlinkat(n, tmp, 0) }) }()
	_, err = f.Write(content)
	if err == nil {
		err = f.Chmod(0o644)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		if force {
			err = root.Borrow(func(n int) error { return unix.Renameat(n, tmp, n, name) })
		} else {
			err = linkContract(root, tmp, name)
			if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.ENOSYS) {
				// No hard links here (vfat, exFAT, vboxsf; some FUSE and network mounts): rename without
				// replacing, as ledger.PlaceNewFileThen does, so the destination is still refused if it exists.
				err = root.Borrow(func(n int) error { return unix.Renameat2(n, tmp, n, name, unix.RENAME_NOREPLACE) })
			}
			if errors.Is(err, unix.EEXIST) {
				return errForeign
			}
		}
	}
	if err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// linkContract is linkat(2) of oldname to newname, both in root; a test stands in a filesystem with no hard links.
var linkContract = func(root *sys.FD, oldname, newname string) error {
	return root.Borrow(func(n int) error { return unix.Linkat(n, oldname, n, newname, 0) })
}

// createTemp creates a file beneath root named prefix and a random suffix, exclusively (beneath.Open O_CREAT|O_EXCL,
// mode 0600 as os.CreateTemp makes it), and returns its name and the open file: the temporary copy tego init and tego
// rules edit publish a rules file from.
func createTemp(root *sys.FD, dir, prefix string) (string, *os.File, error) {
	for range 16 {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			return "", nil, err
		}
		name := prefix + hex.EncodeToString(b[:])
		fd, _, err := beneath.Open(context.Background(), root, dir, name,
			beneath.Options{Flags: unix.O_RDWR | unix.O_CREAT | unix.O_EXCL, Mode: 0o600})
		if errors.Is(err, unix.EEXIST) {
			continue
		}
		if err != nil {
			return "", nil, err
		}
		f, err := fd.Release(filepath.Join(dir, name))
		if err != nil {
			_ = fd.Close() // Release failed; the owner still holds it, and nothing was written
			return "", nil, err
		}
		return name, f, nil
	}
	return "", nil, unix.EEXIST
}

// errNotProjectFile marks an agent.yaml or .gitignore that is a symbolic link or not a regular file.
// Init writes only a file it can see is the project's own: a link there may lead anywhere, outside
// the project (a cloned repository's .gitignore linked to ~/.bashrc), and a FIFO would hang init.
var errNotProjectFile = errors.New("is a symbolic link or not a regular file")

// readInitFile reads name beneath root, the project folder dir names, a file init may write, without following a
// symbolic link and without opening a FIFO or a device (beneath.Open looks first): exists is false when nothing is
// there. A file init is about to write in place (write: a .gitignore missing a line init adds) must have one name: a
// hard link to a file outside the project would carry init's write there (linkedFile says how to part them).
func readInitFile(root *sys.FD, dir, name string, write bool) (data []byte, exists bool, err error) {
	fd, _, err := beneath.Open(context.Background(), root, dir, name, beneath.Options{Flags: unix.O_RDONLY})
	switch {
	case errors.Is(err, unix.ENOENT):
		return nil, false, nil
	case errors.Is(err, unix.ELOOP), errors.Is(err, beneath.ErrNotRegular):
		return nil, true, errNotProjectFile
	case err != nil:
		return nil, true, fmt.Errorf("read: %w", err)
	}
	var st unix.Stat_t
	if err := fd.Fstat(&st); err != nil {
		_ = fd.Close() // read-only
		return nil, true, fmt.Errorf("read: %w", err)
	}
	if write && st.Nlink > 1 {
		_ = fd.Close() // read-only
		return nil, true, linkedFile(dir, name)
	}
	f, err := fd.Release(filepath.Join(dir, name))
	if err != nil {
		_ = fd.Close() // Release failed; the owner still holds it
		return nil, true, fmt.Errorf("read: %w", err)
	}
	defer func() { _ = f.Close() }() // read-only
	data, err = io.ReadAll(io.LimitReader(f, maxInitFile+1))
	if err != nil {
		return nil, true, fmt.Errorf("read: %w", err)
	}
	if len(data) > maxInitFile {
		return nil, true, fmt.Errorf("read: larger than %d bytes", maxInitFile)
	}
	return data, true, nil
}

// linkedFile is why init does not add a line to name, a file in the project folder dir with another name (a hard
// link), and how to give it a file of its own. The other name may be outside the project (a file an agent that ran
// there linked in), and an append through this one would change it.
func linkedFile(dir, name string) error {
	return fmt.Errorf("%s has another name elsewhere (a hard link), so adding a line to it would change that file too; "+
		"give it a file of its own, in %s: cp %s %s.own && mv %s.own %s", filepath.Join(dir, name), dir, name, name, name, name)
}

// maxInitFile bounds what init reads of agent.yaml or .gitignore: a contract is at most
// agent.MaxContractSize, and a .gitignore that large is no hand-written one.
const maxInitFile = 4 << 20

// ensureLine appends line to name beneath root, the project folder dir names (creating it), unless an identical line
// is present.
func ensureLine(root *sys.FD, dir, name, line string) (bool, error) {
	existing, _, err := readInitFile(root, dir, name, false)
	if err != nil {
		return false, err
	}
	for _, l := range strings.Split(string(existing), "\n") {
		if strings.TrimSpace(l) == line {
			return false, nil
		}
	}
	// The file may have been swapped since the read: beneath.Open opens only a regular file with one name that is
	// there (a link, a FIFO or a second name is refused) and creates one where nothing is.
	fd, _, err := beneath.Open(context.Background(), root, dir, name,
		beneath.Options{Flags: unix.O_WRONLY | unix.O_APPEND | unix.O_CREAT, Mode: 0o644})
	if errors.Is(err, beneath.ErrLinked) {
		return false, linkedFile(dir, name)
	}
	if err != nil {
		return false, fmt.Errorf("open: %w", err)
	}
	f, err := fd.Release(filepath.Join(dir, name))
	if err != nil {
		_ = fd.Close() // Release failed; nothing was written
		return false, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()
	prefix := ""
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		prefix = "\n"
	}
	if _, err := fmt.Fprintf(f, "%s%s\n", prefix, line); err != nil {
		return false, fmt.Errorf("write: %w", err)
	}
	return true, nil
}
