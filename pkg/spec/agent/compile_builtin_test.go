// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func TestBuiltinFIFOIsImmutableAndNestedReadIsHeld(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "screen")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	k := &compiler{c: &Contract{}, rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}, FS: []FSRule{{Path: dir, Resolved: dir, Kind: FSWrite}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 2 {
		t.Fatalf("FIFO target missing: %+v", k.rt.FS)
	}
	r := k.rt.FS[1]
	if r.Canonical() != fifo || r.Kind != FSDenyRead || r.RuleName() != BuiltinHostIPC || !r.Unenforced {
		t.Fatalf("wrong immutable FIFO target: %+v", r)
	}
	if w, ok := k.nestedWrite[fifo]; !ok || w.resolved != dir {
		t.Fatalf("nested FIFO read would bypass held-read selection: %+v", k.nestedWrite)
	}
}

func TestBuiltinUnreadableSubtreeIsAReadTarget(t *testing.T) {
	dir := t.TempDir()
	orig := readDirN
	readDirN = func(f *os.File, n int) ([]os.DirEntry, error) {
		if f.Name() == dir {
			return nil, os.ErrPermission
		}
		return orig(f, n)
	}
	t.Cleanup(func() { readDirN = orig })
	k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 1 || k.rt.FS[0].RuleName() != BuiltinHostIPC || k.rt.FS[0].Canonical() != dir {
		t.Fatalf("unreadable subtree silently omitted: %+v", k.rt.FS)
	}
}

func TestBuiltinWriteRowsHaveNoOptOutOrOverlapRequirement(t *testing.T) {
	f := newFixture(t)
	rt, _ := f.compile(f.load("version: 0\nname: builtin-rows\ncommand: [\"python\"]\nfs:\n  deny_read: []\n  deny_write: []\n"))
	if len(rt.DenyWrite) == 0 || len(rt.Builtins.Names) == 0 {
		t.Fatal("immutable rows disappeared with empty deny lists and no write grants")
	}
	for _, p := range []string{"/run/user/4242/bus", filepath.Join(f.home, ".screen", "fifo")} {
		r, ok := rt.DenyWriteTarget(p, false)
		if !ok || r.RuleName() != BuiltinHostIPC {
			t.Errorf("%s: %+v %v", p, r, ok)
		}
	}
	for _, r := range rt.DenyWrite {
		if r.BuiltinRule != "" && r.Unenforced {
			t.Errorf("nonoverlapping immutable target spuriously needs a plane: %+v", r)
		}
	}
}

func TestBuiltinPeerExceptionRequiresExactExistingParent(t *testing.T) {
	dir := t.TempDir()
	alias := filepath.Join(dir, "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	b := &BuiltinRefusals{PeerSockets: []string{filepath.Join(alias, "ssh-agent.socket"), filepath.Join(dir, "ssh-agent.socket"), filepath.Join(dir, "missing/ssh-agent.socket")}}
	k := &compiler{rt: &RuleTable{Builtins: b}}
	k.builtinPeerNames()
	if len(b.PeerNames) != 1 || b.PeerNames[0].Parent != dir || b.PeerNames[0].Name != "ssh-agent.socket" {
		t.Fatalf("native exception broadened or duplicated: %+v", b.PeerNames)
	}
}

func TestBuiltinRefusalsOmittedFromObserve(t *testing.T) {
	f := newFixture(t)
	rt, _ := f.compile(f.load("version: 0\nname: observe-builtin\ncommand: [\"python\"]\nhost_sockets: true\n"), WithObserve())
	if rt.Builtins != nil {
		t.Fatal("record-only table installs the immutable relay state")
	}
	for _, r := range append(rt.FS, rt.DenyWrite...) {
		if r.BuiltinRule != "" {
			t.Errorf("record-only table carries %s", r.BuiltinRule)
		}
	}
}

func TestBuiltinRelativeEnvironmentAddsResolvedRefusals(t *testing.T) {
	f := newFixture(t)
	invoking, target := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(target, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(target, "sub"), filepath.Join(invoking, "link")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMUX_TMPDIR", "mux")
	t.Setenv("SCREENDIR", "link/../screen")
	rt, _ := f.compile(f.load("version: 0\nname: relative-ipc\ncommand: [\"python\"]\nhost_sockets: true\n"), WithCwd(invoking))
	for _, p := range []string{filepath.Join(invoking, "mux/tmux-4242/server"), filepath.Join(target, "screen/server")} {
		if got := rt.Builtins.UnixRule(p, true); got != BuiltinHostIPC {
			t.Errorf("relative environment refusal %s = %q", p, got)
		}
	}
}

func TestBuiltinUnplaceableEnvironmentFailsClosed(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink("loop", filepath.Join(f.project, "loop")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCREENDIR", "loop/../screen")
	_, ds, err := f.compileErr(f.load("version: 0\nname: unknown-ipc\ncommand: [\"python\"]\n"))
	if err == nil || !strings.Contains(render(ds), "cannot be placed for builtin.host_ipc") {
		t.Fatalf("unknown refusal base compiled: %v %s", err, render(ds))
	}
	if got := render(ds); strings.Contains(got, "loop/../screen") || !strings.Contains(got, "echo $SCREENDIR") {
		t.Fatalf("the refusal echoes the value, or does not say how to print it: %s", got)
	}
}

// TestPlacedEnvValueAlwaysWalks: the host_ipc placement check refuses a TMUX_TMPDIR or SCREENDIR only when
// WalkedPath cannot place it, and every value identity.EnvPlace accepts (an absolute clean path of printable
// characters) is placed. So the refusal is only ever about a value that failed validation, and it has one wording,
// which never echoes the value.
func TestPlacedEnvValueAlwaysWalks(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")
	for _, v := range []string{"/", "/tmp", "/a/b/c", missing, missing + "/x/y", "/a b/c", "/caf\u00e9", "/a/...", "/a/..b", "/..a/b",
		"/a/.b", "/a=b", "/a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p"} {
		if !identity.EnvPlace(v) {
			t.Fatalf("the table holds %q, which is not a place", v)
		}
		if _, ok := WalkedPath(v); !ok {
			t.Errorf("WalkedPath(%q) cannot place a value identity.EnvPlace accepts", v)
		}
	}
}

// A directory can be listed without being searchable. Its children are then
// present in getdents but absent from every successful stat until an outside
// chmod. The immutable fallback must cover that entire directory.
func TestBuiltinFIFOListingWithoutSearch(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root bypasses directory search permission")
	}
	dir := t.TempDir()
	fifo := filepath.Join(dir, "screen")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o400); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("listing: %v, %v", entries, err)
	}
	if _, err := os.Stat(fifo); !os.IsPermission(err) {
		t.Fatalf("stat: %v, want permission denied", err)
	}
	k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 1 || k.rt.FS[0].Canonical() != dir || k.rt.FS[0].RuleName() != BuiltinHostIPC {
		t.Fatalf("unsearchable listed subtree omitted: %+v, %s", k.rt.FS, render(k.ds.list))
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if !Covers(k.rt.FS[0].Canonical(), fifo) {
		t.Fatal("restored search permission exposes the FIFO")
	}
}

func TestBuiltinFIFOMetadataErrorsFailCompilation(t *testing.T) {
	for _, target := range []string{"loop", "file/child"} {
		t.Run(target, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "file"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, filepath.Join(dir, "loop")); err != nil {
				t.Fatal(err)
			}
			k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
			k.builtinFIFOs()
			if !hasCode(k.ds.list, CodeUnenforced) || !strings.Contains(render(k.ds.list), "cannot stat FIFO inventory entry") {
				t.Fatalf("metadata error silently omitted: %s", render(k.ds.list))
			}
		})
	}
}

func TestBuiltinFIFOBudgetProtectsUninventoriedSubtree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := 0; i < 4097; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 1 || k.rt.FS[0].Canonical() != dir || k.rt.FS[0].RuleName() != BuiltinHostIPC {
		t.Fatalf("bounded scan lost coverage: %+v", k.rt.FS)
	}
	if firstError(k.ds.list) != nil {
		t.Fatalf("budget fallback failed: %s", render(k.ds.list))
	}
}

// A desktop's /run/user/<uid>/gnupg holds one directory per GNUPGHOME ever used (4043 on the dev box), each empty or
// holding a few sockets. Those directory names must not spend the budget meant for the files the walk stats, or the
// next real folder (systemd, pulse) is refused whole and the FIFO in it is protected only by that blanket refusal.
func TestBuiltinFIFOBudgetIsNotSpentOnDirectoryNames(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	gnupg := filepath.Join(dir, "gnupg")
	for i := 0; i < 4043; i++ {
		if err := os.MkdirAll(filepath.Join(gnupg, fmt.Sprintf("d.%04d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	later := filepath.Join(dir, "zz-systemd")
	if err := os.MkdirAll(filepath.Join(later, "units"), 0o700); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 100; i++ {
		if err := os.WriteFile(filepath.Join(later, "units", fmt.Sprintf("u%d", i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fifo := filepath.Join(later, "units", "pipe")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 1 || k.rt.FS[0].Canonical() != fifo || k.rt.FS[0].RuleName() != BuiltinHostIPC {
		t.Fatalf("directory names spent the file budget: want only the FIFO %s, got %+v", fifo, k.rt.FS)
	}
	if firstError(k.ds.list) != nil {
		t.Fatalf("inventory failed: %s", render(k.ds.list))
	}
}

// The directory count has its own bound: past it the folder that would be the next to open is refused whole.
func TestBuiltinFIFODirectoryBudgetProtectsUninventoriedSubtree(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for i := 0; i < builtinFIFODirs+1; i++ {
		if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("d%d", i)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	k := &compiler{rt: &RuleTable{Builtins: &BuiltinRefusals{Runtime: []string{dir}}}}
	k.builtinFIFOs()
	if len(k.rt.FS) != 1 || k.rt.FS[0].Canonical() != dir || k.rt.FS[0].RuleName() != BuiltinHostIPC {
		t.Fatalf("directory bound lost coverage: %+v", k.rt.FS)
	}
}

// Creating a protected directory must change neither its configured entry name
// nor its compiled parent; only Prepare's held identity depends on presence.
func TestBuiltinNamesIndependentOfHostPresence(t *testing.T) {
	f := newFixture(t)
	root := t.TempDir()
	target := filepath.Join(root, "missing/podman/podman.sock")
	t.Setenv("SCREENDIR", target)
	compileName := func() BuiltinName {
		rt, _ := f.compile(f.load("version: 0\nname: stable-builtin\ncommand: [\"python\"]\n"))
		for _, n := range rt.Builtins.Names {
			if n.Path == "builtin:"+target {
				return n
			}
		}
		t.Fatal("configured entry disappeared")
		return BuiltinName{}
	}
	want := BuiltinName{Path: "builtin:" + target, Parent: filepath.Dir(target), Name: "podman.sock", Target: target}
	if got := compileName(); got != want {
		t.Fatalf("absent entry: %+v, want %+v", got, want)
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		t.Fatal(err)
	}
	if got := compileName(); got != want {
		t.Fatalf("present parent changed configured name: %+v, want %+v", got, want)
	}
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if got := compileName(); got != want {
		t.Fatalf("present entry changed configured name: %+v, want %+v", got, want)
	}
}

func TestBuiltinConfiguredAliasKeepsItsName(t *testing.T) {
	f := newFixture(t)
	root := t.TempDir()
	actual, alias := filepath.Join(root, "actual"), filepath.Join(root, "configured")
	if err := os.Mkdir(actual, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(actual, alias); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCREENDIR", alias)
	rt, _ := f.compile(f.load("version: 0\nname: alias-builtin\ncommand: [\"python\"]\n"))
	for _, n := range rt.Builtins.Names {
		if n.Path == "builtin:"+alias {
			if n.Name != "configured" || n.Parent != root || n.Target != actual {
				t.Fatalf("configured entry took its name from its target: %+v", n)
			}
			return
		}
	}
	t.Fatal("configured alias has no immutable name row")
}

// TestBuiltinFIFOCheckNamesTheFolderAndTheLoop: the FIFO check names the entry it could not read and why (a link
// loop here), as it names any place: the folder is one Tego resolved from SCREENDIR (rule (c)).
func TestBuiltinFIFOCheckNamesTheFolderAndTheLoop(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.project, "qz-screens")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("loop", filepath.Join(dir, "loop")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SCREENDIR", dir)
	_, ds, err := f.compileErr(f.load("version: 0\nname: private-env\ncommand: [python]\n"))
	got := render(ds)
	if err == nil || !strings.Contains(got, "cannot stat FIFO inventory entry "+filepath.Join(dir, "loop")) || !strings.Contains(got, "too many levels of symbolic links") {
		t.Fatalf("FIFO diagnostic lacks the entry or the loop: %v %s", err, got)
	}
}

// TestCredentialAgentExceptionsDoNotFollowTheEnvironment: the sockets a built-in refusal excepts are a fixed list of
// names; an SSH_AUTH_SOCK (or any variable) that points a socket there changes no decision.
func TestCredentialAgentExceptionsDoNotFollowTheEnvironment(t *testing.T) {
	probes := []string{"/run/user/4242/gnupg/S.gpg-agent", "/run/user/4242/gnupg/S.gpg-agent.extra", "/run/user/4242/bus",
		"/run/user/4242/gnupg/S.gpg-agent.ssh", "/run/user/4242/openssh_agent", "/run/user/4242/mine-agent.sock"}
	decide := func() map[string]string {
		f := newFixture(t)
		rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nhost_sockets: true\n"))
		out := map[string]string{}
		for _, p := range probes {
			out[p] = rt.Builtins.UnixRule(p, false)
		}
		return out
	}
	t.Setenv("SSH_AUTH_SOCK", "")
	want := decide()
	if want[probes[0]] != BuiltinHostIPC || want[probes[3]] != "" {
		t.Fatalf("the baseline decisions are not the built-ins': %v", want)
	}
	for _, p := range probes {
		t.Setenv("SSH_AUTH_SOCK", p)
		got := decide()
		for _, q := range probes {
			if got[q] != want[q] {
				t.Errorf("SSH_AUTH_SOCK=%s changed the decision for %s: %q, was %q", p, q, got[q], want[q])
			}
		}
	}
}
