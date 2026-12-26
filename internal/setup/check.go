// SPDX-License-Identifier: AGPL-3.0-only

package setup

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
	"github.com/attention-span-ai/tego/pkg/spec/subpath"
)

// CheckEnv is the machine a composed contract is checked against. The caller supplies it, so this package reads no
// machine config and holds no engine code: `tego init` passes the machine config it loaded and the options
// `tego compile` uses (PATH, home, the tiers its binary builds, the chain anchor); a dashboard passes its own.
type CheckEnv struct {
	// Machine is the machine config; nil is config.Builtin().
	Machine *config.Machine
	// Profiles resolves the contract's extends: names; nil is the built-in presets alone, which is all a composed
	// contract names.
	Profiles agent.ProfileSource
	// Options are added to the compile's own (Offline and the project directory as the cwd); WithPATH belongs here,
	// since without it no command basename resolves.
	Options []agent.CompileOption
}

// Check loads contract as the agent.yaml in dir and compiles it offline, as `tego compile --offline agent.yaml`
// run from dir does: relative entries resolve against dir, an unresolvable host is a warning. It returns every
// diagnostic, labelled with dir/agent.yaml, sorted as compile prints them; ok is false when any is an error.
// It reads the paths the contract names and writes nothing.
func Check(contract []byte, dir string, env CheckEnv) (diags []agent.Diagnostic, ok bool) {
	return CheckFile(contract, filepath.Join(dir, ContractFile), dir, env)
}

// CheckFile is Check of contract as the file label, run from dir: a contract that does not live in dir, such as a
// user registry's entry that `tego run <name>` typed in dir finds, is compiled as that file.
func CheckFile(contract []byte, label, dir string, env CheckEnv) (diags []agent.Diagnostic, ok bool) {
	_, diags, ok = compileFile(contract, label, dir, env)
	return diags, ok
}

// Preview is CheckFile before anything is made: planned are the folders that will be there by the first run. It returns
// the compiled rules, nil when they do not compile, so that what a person is shown is what the rules allow. No name is
// looked up: the rules are read by their hosts' names.
func Preview(contract []byte, label, dir string, planned []string, env CheckEnv) (*agent.RuleTable, []agent.Diagnostic) {
	// A run holds a name that is missing in a folder that is there, so one beneath a planned folder is no mistake yet.
	made := func(cwd, p string) bool {
		return agentknow.MadeAtStart(cwd, p) || slices.ContainsFunc(planned, func(dir string) bool { return subpath.Within(p, dir) })
	}
	env.Options = append(slices.Clone(env.Options), agent.WithPlannedDirectories(planned), agent.WithMadeAtStart(made), agent.WithResolver(noNames{}))
	rt, diags, ok := compileFile(contract, label, dir, env)
	if !ok {
		return nil, diags
	}
	return rt, diags
}

// noNames is a resolver that knows no name.
type noNames struct{}

func (noNames) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("not looked up")
}

func compileFile(contract []byte, label, dir string, env CheckEnv) (rt *agent.RuleTable, diags []agent.Diagnostic, ok bool) {
	profiles := env.Profiles
	if profiles == nil {
		profiles = (&agent.ProfileChain{}).WithBuiltin(presets.Source{})
	}
	c, ds, err := agent.LoadBytes(label, contract, profiles)
	if err != nil {
		if !agent.HasErrors(ds) {
			ds = append(ds, agent.Diagnostic{File: label, Code: agent.CodeSchema, Message: err.Error(), Severity: agent.SeverityError})
		}
		return nil, ds, false
	}
	m := env.Machine
	if m == nil {
		m = config.Builtin()
	}
	opts := append([]agent.CompileOption{agent.Offline(), agent.WithCwd(dir), agent.WithMadeAtStart(agentknow.MadeAtStart)}, env.Options...)
	rt, cds, err := agent.Compile(c, m, opts...)
	ds = append(ds, cds...)
	if err != nil && !agent.HasErrors(ds) {
		ds = append(ds, agent.Diagnostic{File: label, Code: agent.CodeSchema, Message: err.Error(), Severity: agent.SeverityError})
	}
	return rt, ds, rt != nil && !agent.HasErrors(ds)
}

// ContractFile is the file name init writes the contract to, in the project directory.
const ContractFile = "agent.yaml"

// Draft is the whole composition without a write: Compose, then Check of the bytes against env, with the
// diagnostics in the result. It is the entry a "set up a new agent" page calls on every change of its form, since it
// creates nothing: a write folder that does not exist yet (one of MakeDirs) is reported by compile as path-missing
// only when its parent is missing too, and Draft drops exactly those diagnostics, which CreateContext makes untrue. An
// options mistake is a UsageError; a contract that does not compile is not an error but a Result with OK false.
func Draft(o Options, env CheckEnv) (*Result, error) {
	res, err := Compose(o)
	if err != nil {
		return nil, err
	}
	ds, _ := Check(res.Contract, o.Dir, env)
	for _, d := range ds {
		if d.Code == agent.CodePathMissing && res.created(d.Message) {
			continue
		}
		res.Diagnostics = append(res.Diagnostics, d)
	}
	res.OK = !agent.HasErrors(res.Diagnostics)
	return res, nil
}

// created reports whether msg is compile's path-missing message for an fs.write entry naming one of MakeDirs.
func (r *Result) created(msg string) bool {
	for _, v := range r.makeEntries {
		if strings.HasPrefix(msg, fmt.Sprintf("fs.write %q:", v)) {
			return true
		}
	}
	return false
}

// ApplyAt is CreateContext beneath root followed by Check of r.Contract in dir, now that every folder it names exists:
// compile stops checking an fs.write entry at its path-missing error, so a check Draft could not make (an entry inside
// tego's own directory, R10) shows up only here. root is the project folder dir (its symlinks resolved, as
// CreateContext takes it) as the caller opened it (beneath.Root) and holds for its own writes, so the folders made and
// the files the caller writes land in the one folder it checked; root stays the caller's. When that compile finds an
// error, CreateContext's work fails, or ctx is cancelled (checked before each mkdir and after compile), ApplyAt
// removes the folders it made as Remove does, beneath root, and returns ok false with the diagnostics: the caller
// writes nothing. made are the folders it made, relative to dir, in creation order.
func ApplyAt(ctx context.Context, root *sys.FD, r *Result, dir string, env CheckEnv) (made []string, diags []agent.Diagnostic, ok bool, err error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, false, err
	}
	made, err = CreateAt(ctx, root, r, dir)
	if err == nil {
		diags, ok = Check(r.Contract, dir, env)
		err = ctx.Err()
		if err == nil && ok {
			return made, diags, true, nil
		}
	}
	RemoveAt(root, made)
	return nil, diags, false, err
}

// RemoveAt removes the folders made, as CreateAt returned them for the project directory it holds as root (relative to
// it inside it, absolute outside it, a parent before its child), the deepest first and only while empty; a caller
// whose write after CreateAt failed calls it. Each is removed with unlinkat AT_REMOVEDIR in its parent, reached as
// CreateAt reached it: beneath root (nil: the folders inside it stay), or, outside it, from the nearest folder above it
// that CreateAt did not make, resolved once, and below that a component at a time with no link followed
// (beneath.Walk). So a folder that holds anything stays, and so does one swapped since for a file or a link, or with a
// link swapped in on its way: RemoveAt unlinks no file but one CreateAt made in an agent's own folder that still holds
// the few bytes it was made with (removeHeldFile), never removes through a link, and never looks for the project by its
// path. It is best effort and says nothing: what it cannot remove stays.
func RemoveAt(root *sys.FD, made []string) {
	for i := len(made) - 1; i >= 0; i-- {
		p := made[i]
		if filepath.IsAbs(p) {
			rmdirOutside(p, made[:i])
		} else if root != nil {
			removeHeldFile(root, filepath.FromSlash(p))
			rmdirIn(root, filepath.FromSlash(p))
		}
	}
}

// rmdirOutside removes the empty folder p, made outside the project beneath the nearest folder above it that CreateContext
// did not make (before are the folders it made ahead of p): that folder is resolved once, as mkdirOutside resolved
// it, and p's parent reached below it with no link followed.
func rmdirOutside(p string, before []string) {
	top := filepath.Dir(p)
	for slices.Contains(before, top) && filepath.Dir(top) != top {
		top = filepath.Dir(top)
	}
	rel, err := filepath.Rel(top, p)
	if err != nil {
		return
	}
	resolved, err := filepath.EvalSymlinks(top)
	if err != nil {
		return
	}
	root, err := beneath.Root(resolved)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	rmdirIn(root, rel)
}

// rmdirIn removes the empty folder rel beneath root: its parent is opened a component at a time (beneath.Walk), and
// the folder removed there with unlinkat AT_REMOVEDIR, which removes an empty folder alone, never a file, and follows
// no link (a link there is ENOTDIR).
func rmdirIn(root *sys.FD, rel string) {
	parent, name := filepath.Split(rel)
	dir, err := beneath.Walk(root, "", filepath.Clean(parent)) // "" cleans to ".", the root's own duplicate
	if err != nil {
		return // a link or a file on the way, swapped in since: nothing is removed through it
	}
	defer func() { _ = dir.Close() }()                                                     // a path descriptor: nothing to flush
	_ = dir.Borrow(func(n int) error { return unix.Unlinkat(n, name, unix.AT_REMOVEDIR) }) // best effort: what stays, stays
}

// CreateAt checks cancellation before path work and each mkdir, then makes the folders r.MakeDirs names (mode 0755),
// then the files and folders of r.Held that are not there (MakeHeldAt), and returns every one it made, a missing parent
// included, in creation order (a parent before its child), each relative to dir when inside it. A folder that already
// exists is not returned. It stops at the first failure, returning what it made until then.
//
// root is the project directory r was composed for (Options.Dir, its symlinks resolved), as the caller opened it with
// beneath.Root and holds for its own writes (and, the dashboard's Save, checked against what it reviewed); dir is its
// path, naming the folders, for words and for the ones outside it. Every folder inside dir is made beneath root with
// beneath.MkdirAll, a component at a time: openat2 RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS, or openat O_NOFOLLOW where
// openat2 is refused (ENOSYS inside a tego run, whose filter answers it so; EPERM from an older container profile), and
// mkdirat first when it is missing. A symbolic link on the way, pointing in or out, there before or swapped in since,
// is refused with an error naming it, and nothing is made through it; a folder on the way moved out of the project
// while it was held fails the call, and the folder made there is removed; nothing is looked for by dir's path. A folder
// outside dir (Claude Code's socket folder under the runtime directory) is made the same way beneath its nearest
// existing parent, whose own path no check came before: it is resolved once, its links followed. A mkdir already
// submitted to the kernel can still finish after cancellation. root stays the caller's.
func CreateAt(ctx context.Context, root *sys.FD, r *Result, dir string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	var made []string
	for _, d := range r.MakeDirs {
		if err := ctx.Err(); err != nil {
			return made, err
		}
		d = filepath.Clean(d)
		var m []string
		var err error
		if rel, rerr := filepath.Rel(dir, d); rerr == nil && filepath.IsLocal(rel) {
			m, err = beneath.MkdirAll(ctx, root, dir, rel, 0o755) // made relative to dir, as returned
		} else {
			m, err = mkdirOutside(ctx, d)
		}
		made = append(made, m...)
		if err != nil {
			return made, refusal(err, d)
		}
	}
	held, err := MakeHeldAt(ctx, root, dir, r.Held)
	return append(made, held...), err
}

// mkdirOutside makes d, a folder outside the project, beneath its nearest existing parent (found with links followed,
// as Compose found d missing): no check came before, so that parent's path is resolved once, and below it
// beneath.MkdirAll goes on as inside the project, refusing a link. It returns the folders it made as d's path names
// them, parent first.
func mkdirOutside(ctx context.Context, d string) ([]string, error) {
	top := d
	for !exists(top) && filepath.Dir(top) != top {
		top = filepath.Dir(top)
	}
	resolved, err := filepath.EvalSymlinks(top)
	if err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", d, err)
	}
	rel, err := filepath.Rel(top, d)
	if err != nil {
		return nil, fmt.Errorf("mkdir %s: %w", d, err)
	}
	root, err := beneath.Root(resolved)
	if err != nil { // a link swapped in since the resolve
		return nil, err
	}
	defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
	m, err := beneath.MkdirAll(ctx, root, top, rel, 0o755)
	made := make([]string, len(m))
	for i, p := range m {
		made[i] = filepath.Join(top, p)
	}
	return made, err
}

// refusal is why the folder target is not made, from beneath's error naming the component it stopped at. A link's
// fix is to remove it: one an agent planted leads where the agent chose, so making the folder through it by hand would
// put the folder there, and the next contract would grant it. The context's error, and a resolve's, come back as
// they are.
func refusal(err error, target string) error {
	var e *beneath.Error
	if !errors.As(err, &e) {
		return err
	}
	switch {
	case errors.Is(err, unix.ELOOP):
		return linkOnTheWay(e.Path)
	case errors.Is(err, unix.ENOTDIR):
		return fileOnTheWay(e.Path, target)
	}
	return fmt.Errorf("mkdir %s: %w", target, err)
}

func linkOnTheWay(at string) error {
	return fmt.Errorf("%s is a symbolic link where a folder was expected, and a folder is never made through one: "+
		"remove the link, or replace it with a folder, and try again", at)
}

func fileOnTheWay(at, target string) error {
	return fmt.Errorf("%s is not a folder, so %s cannot be made", at, target)
}

// Unmakeable is why CreateAt would not make a folder r needs in the project folder dir: a symbolic link or a file
// where a folder is expected. It is nil when nothing on the way stops it. It makes nothing, so a preview can refuse
// what the write would refuse; CreateAt checks again as it goes.
func Unmakeable(r *Result, dir string) error {
	want := slices.Clone(r.MakeDirs)
	for _, place := range r.Held {
		if _, _, ok := agentknow.HeldAt(filepath.ToSlash(filepath.Clean(place))); ok {
			want = append(want, filepath.Dir(filepath.Join(dir, place)))
		}
	}
	for _, d := range want {
		rel, err := filepath.Rel(dir, filepath.Clean(d))
		if err != nil || rel == "." || !filepath.IsLocal(rel) {
			continue // a folder outside the project is made below its nearest existing one, links followed (mkdirOutside)
		}
		at := dir
		for _, name := range strings.Split(rel, string(filepath.Separator)) {
			at = filepath.Join(at, name)
			fi, err := os.Lstat(at)
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			switch {
			case err != nil:
				return fmt.Errorf("mkdir %s: %w", d, err)
			case fi.Mode()&fs.ModeSymlink != 0:
				return linkOnTheWay(at)
			case !fi.IsDir():
				return fileOnTheWay(at, d)
			}
		}
	}
	return nil
}

// rootRefusal is why the project directory dir, resolved when it was checked, does not open with no symlink on its
// path: a link on it now means it changed since, and the error names the link beneath.Root stopped at.
func rootRefusal(dir string, err error) error {
	var e *beneath.Error
	if !errors.Is(err, unix.ELOOP) || !errors.As(err, &e) {
		return fmt.Errorf("open the project folder %s: %w", dir, err)
	}
	if e.Path == filepath.Clean(dir) {
		return fmt.Errorf("the project folder %s is a symbolic link where a folder was expected, so it changed after "+
			"it was checked: no folder was made in it", dir)
	}
	return fmt.Errorf("%s is a symbolic link where a folder was expected, so the project folder %s changed after it "+
		"was checked: no folder was made in it", e.Path, dir)
}
