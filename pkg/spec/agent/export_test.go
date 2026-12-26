// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// readSmall is readSmallErr (whose doc is the contract) reporting only whether it read.
func readSmall(path string, limit int64, follow bool) ([]byte, bool) {
	data, err := readSmallErr(path, limit, follow)
	return data, err == nil
}

// readDirBounded is listDir (whose doc is the contract) without its error.
func readDirBounded(path string, max int) (entries []os.DirEntry, more bool) {
	entries, more, _ = listDir(path, max)
	return entries, more
}

// withHostSocketProbe re-roots R19's host-socket probe at root, as uid, so a test decides which daemon
// sockets exist instead of inheriting the machine's.
func withHostSocketProbe(root string, uid int) CompileOption {
	return func(o *compileOptions) { o.socketRoot, o.socketUID, o.socketSet = root, uid, true }
}

// withNSSwitch makes the name-service note read the sources from path and not from /etc/nsswitch.conf.
func withNSSwitch(path string) CompileOption {
	return func(o *compileOptions) { o.nsswitch = path }
}

// withWSLFacts gives compile WSL's facts: whether the machine is WSL, and the launcher sockets it has, each with
// its identity read from the file at its path (a path that cannot be read keeps identity zero).
func withWSLFacts(on bool, sockets ...string) CompileOption {
	return func(o *compileOptions) {
		f := wslFacts{on: on}
		for _, p := range sockets {
			s := wslSocket{path: p}
			if fi, err := os.Stat(p); err == nil {
				if st, ok := fi.Sys().(*syscall.Stat_t); ok {
					s.dev, s.ino = st.Dev, st.Ino
				}
			}
			f.sockets = append(f.sockets, s)
		}
		o.wsl = &f
	}
}

// canonical is decide.Canonical: path with the longest symlinked entry's declared prefix rewritten to its
// resolved one.
func (rt *RuleTable) canonical(path string) string { return core().Canonical(rt, path) }

// action is build (whose doc is the contract) with each path cleaned.
func (r TestRow) action(cwd, home string) Action { return r.build(cwd, home, false) }

// withInstallDirs names the directories ownBinaries looks for an installed tego in, so a test decides which installs
// exist instead of inheriting the machine's.
func withInstallDirs(dirs ...string) CompileOption {
	return func(o *compileOptions) { o.installDirs, o.installDirsSet = dirs, true }
}

// withFileIdentity gives compile the device and inode each path reaches (compileOptions.fileID), so a test can model a
// bind's two names as one file without a symlink (bindStandIn).
func withFileIdentity(id func(string) (dev, ino uint64, err error)) CompileOption {
	return func(o *compileOptions) { o.fileID = id }
}

// withScanGuard sets the scans' wall clock (scanGuardTime). A test of a count budget puts it out of reach
// (countsDecide), and a test of the guard sets it already over (guardOver): the first check then finds the time gone
// on any machine, so no test reaches a clock by work and none depends on the machine's speed.
func withScanGuard(d time.Duration) CompileOption {
	return func(o *compileOptions) { o.scanGuard = d }
}

// countsDecide puts the scans' guard out of reach; guardOver makes it over before a scan starts.
var (
	countsDecide = withScanGuard(time.Hour)
	guardOver    = withScanGuard(-time.Second)
)

// scanClock is one scan's clock in a test: it stands at one instant while the scan asks its guard, and from the
// reading after Checks of them it is far past any guard, so the scan runs out of time in the middle of its walk, at
// the same step on every machine and with no time spent. Checks below zero never runs out. Readings counts how often
// the scan asked its guard: a walk that stops asking shows as a smaller count.
type scanClock struct {
	Scan     string
	Checks   int
	Readings int
}

// option gives the scan its clock; every other scan keeps the wall clock.
func (c *scanClock) option() CompileOption {
	return func(o *compileOptions) { o.scanClock = c.of }
}

// of is the clock of the scan named: c's for its own scan, the wall clock (nil) for any other.
func (c *scanClock) of(scan string) func() time.Time {
	if scan != c.Scan {
		return nil
	}
	started := false
	start := time.Unix(1_700_000_000, 0)
	return func() time.Time {
		if !started {
			started = true // the guard's own first reading, from which it counts its length
			return start
		}
		c.Readings++
		if c.Checks >= 0 && c.Readings > c.Checks {
			return start.Add(1000 * time.Hour)
		}
		return start
	}
}

// CommandOrderHost is commandOrderFixture for the comparison's differential test (commandorder_test.go), which imports
// agentdiff and so runs in the external test package.
type CommandOrderHost struct{ f *fixture }

// NewCommandOrderHost makes the fixture.
func NewCommandOrderHost(t *testing.T) *CommandOrderHost {
	return &CommandOrderHost{commandOrderFixture(t)}
}

// Bin is the folder the fixture's commands are in, the run's PATH.
func (h *CommandOrderHost) Bin() string { return h.f.bin }

// Compile loads and compiles a contract text in the fixture's project; a text that does not compile is an error that
// holds its diagnostics.
func (h *CommandOrderHost) Compile(text string) (*RuleTable, error) {
	path := filepath.Join(h.f.project, "agent.yaml")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		return nil, err
	}
	c, ds, err := Load(path, h.f.profiles())
	if err != nil {
		return nil, fmt.Errorf("load: %w\n%s", err, render(ds))
	}
	rt, ds, err := Compile(c, h.f.machine, h.f.opts()...)
	if err != nil {
		return nil, fmt.Errorf("compile: %w\n%s", err, render(ds))
	}
	return rt, nil
}

// Start is an exec of the fixture's command name with args, as the supervisor reads it (commandStart).
func (h *CommandOrderHost) Start(t testing.TB, name string, args ...string) *execmatch.Facts {
	return commandStart(t, h.f.bin, name, args...)
}

// CommandOutcome is commandOutcome: allow, ask or deny.
func CommandOutcome(rt *RuleTable, f *execmatch.Facts) string { return commandOutcome(rt, f) }

// CoreOrderHost is a fixture machine whose core tools are one program file, for the comparison's differential test of
// changes to the names such a file is held to (commandorder_test.go, the external test package): its names ls, cat, rm
// and env, a prefixed name uutils-ls, the file's own name coreutils and a link x that is no tool are on the run's PATH.
type CoreOrderHost struct {
	h *nixHost
	// wholeDir is a folder that holds a hard link of the file, "" where the layout has none.
	wholeDir string
}

// The layouts of NewCoreOrderHost.
const (
	// CoreLayoutUbuntu is the Rust core tools as Ubuntu lays them out: a hard link for each tool, and one more in another folder.
	CoreLayoutUbuntu = "the Rust core tools, a hard link for each tool"
	// CoreLayoutNixRust is NixOS's uutils-coreutils-noprefix: one file under symlink names.
	CoreLayoutNixRust = "the Rust core tools, one link under symlink names"
	// CoreLayoutGNU is GNU's single binary as NixOS lays it out.
	CoreLayoutGNU = "GNU's core tools, one link under symlink names"
)

// NewCoreOrderHost makes the fixture of a layout.
func NewCoreOrderHost(t *testing.T, layout string) *CoreOrderHost {
	t.Helper()
	c := &CoreOrderHost{}
	var file, dir string
	switch layout {
	case CoreLayoutUbuntu:
		c.h, file, dir = rustHost(t)
		c.wholeDir = filepath.Join(c.h.f.root, "usr", "bin")
		if err := os.MkdirAll(c.wholeDir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustLink(t, file, filepath.Join(c.wholeDir, "coreutils"))
	case CoreLayoutNixRust:
		c.h = newNixHost(t)
		file = uutilsStore(t, c.h, "rm", "ls", "cat", "env")
		dir = filepath.Dir(file)
	case CoreLayoutGNU:
		c.h, file = coreHost(t)
		dir = filepath.Dir(file)
	default:
		t.Fatalf("no core tools layout %q", layout)
	}
	c.h.link("coreutils", file)
	c.h.link("uutils-ls", filepath.Join(dir, "ls"))
	c.h.link("x", filepath.Join(dir, "ls"))
	c.h.jq() // a program of its own beside the core tools
	return c
}

// WholeDir is a folder that holds a hard link of the file, for a directory entry that grants it whole; "" for none.
func (c *CoreOrderHost) WholeDir() string { return c.wholeDir }

// Compile compiles a contract text on the fixture's PATH; a text that does not compile is an error with its findings.
func (c *CoreOrderHost) Compile(text string) (*RuleTable, error) {
	h := c.h
	rt, ds, err := Compile(h.f.load(text), h.f.machine, h.f.opts(WithPATH(h.usr+":"+h.sys+":"+h.f.bin))...)
	if err != nil || HasErrors(ds) {
		return nil, fmt.Errorf("compile: %v\n%s", err, render(ds))
	}
	return rt, nil
}

// Start is a start of the fixture's name on the PATH with argv, as the supervisor reads it: the pathname, the walked
// link's name, the file's identity and argv.
func (c *CoreOrderHost) Start(t testing.TB, name string, argv ...string) *execmatch.Facts {
	t.Helper()
	f := commandStart(t, c.h.sys, name)
	f.Argv0, f.Argv = argv[0], argv
	return f
}
