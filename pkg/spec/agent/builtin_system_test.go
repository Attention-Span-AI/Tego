// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// systemRowsAt points the absolute rows (builtInDenySystem) and the runtime-directory rows at names under a
// test's own root for the length of the test, since the real rows name places of the machine the tests run on.
func systemRowsAt(t *testing.T, system, runtime []string) {
	t.Helper()
	oldS, oldR := builtInDenySystem, builtInDenyRuntime
	builtInDenySystem, builtInDenyRuntime = system, runtime
	t.Cleanup(func() { builtInDenySystem, builtInDenyRuntime = oldS, oldR })
}

const systemRowContract = "version: 0\nname: t\ncommand: [\"python\"]\nexec:\n  allow: [\"python\"]\nfs:\n  write: [\"out/\"]\n"

func systemRowRead(rt *RuleTable, p string) EvalResult {
	return rt.Evaluate(Action{Kind: ActionFSRead, Path: p}, backend.TierLandlock)
}

// tableBytes is the part of a compiled table the built-in rows reach, as bytes: every fs rule, the absent-row
// enumeration, the alternate guard's patterns, the deny_write set and what the run_start line would name. (The whole
// table holds a function in an exec rule, which no encoder writes.)
func tableBytes(t *testing.T, rt *RuleTable) []byte {
	t.Helper()
	b, err := json.Marshal(struct {
		FS               []FSRule
		AbsentDenyRead   []AbsentRow
		DenyReadPatterns []DenyReadPattern
		DenyWrite        any
		BuiltInRows      []string
		OwnReadable      []string
	}{rt.FS, rt.AbsentDenyRead, rt.DenyReadPatterns, rt.DenyWrite, rt.BuiltInRows, rt.OwnReadable})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A machine without the places compiles exactly the table it compiled before the rows existed: the same bytes, and
// no absent-row enumeration of /run or /var/lib (D7 of ADR 0174, the review's first condition).
func TestSystemRowsAbsentLeaveTheTableAsItWas(t *testing.T) {
	f := newFixture(t)
	absent := []string{filepath.Join(f.root, "run", "secrets"), filepath.Join(f.root, "run", "secrets.d"), filepath.Join(f.root, "var", "lib", "sops-nix")}

	systemRowsAt(t, nil, nil)
	runtime := WithRuntimeDir(filepath.Join(f.root, "run", "user", "4242"))
	before, _ := f.compile(f.load(systemRowContract), runtime)
	systemRowsAt(t, absent, []string{"sops-nix/secrets"})
	after, _ := f.compile(f.load(systemRowContract), runtime)

	a, b := tableBytes(t, before), tableBytes(t, after)
	if string(a) != string(b) {
		i := 0
		for i < len(a) && i < len(b) && a[i] == b[i] {
			i++
		}
		t.Fatalf("rows for places that do not exist changed the compiled table, first at byte %d:\nbefore ...%s\nafter  ...%s", i, a[max(0, i-80):min(len(a), i+160)], b[max(0, i-80):min(len(b), i+160)])
	}
	if len(after.AbsentDenyRead) != len(before.AbsentDenyRead) {
		t.Fatalf("an absent system row went to AbsentDenyRead: %+v", after.AbsentDenyRead)
	}
	for _, r := range after.AbsentDenyRead {
		for _, p := range absent {
			if r.Path == p || strings.HasPrefix(r.At, filepath.Dir(p)) && filepath.Dir(p) != f.home {
				t.Errorf("absent row %s is enumerated through %+v", p, r)
			}
		}
	}
}

// The sops-nix layout: /run/secrets is a link to a generation folder inside /run/secrets.d. A read through the link,
// through the folder, and through a generation made after the link was repointed is refused; another entry of the
// same /run is not.
func TestSystemRowsProtectALinkedGenerationFolder(t *testing.T) {
	f := newFixture(t)
	run := filepath.Join(f.root, "run")
	gen1 := filepath.Join(run, "secrets.d", "1")
	mkdirs(t, gen1, filepath.Join(run, "agenix.d", "1"), filepath.Join(run, "keys"), filepath.Join(run, "nscd"), filepath.Join(f.root, "var", "lib", "sops-nix"))
	f.file(filepath.Join(gen1, "db-password"), "hunter2", 0o600)
	f.file(filepath.Join(run, "nscd", "socket"), "x", 0o644)
	link := filepath.Join(run, "secrets")
	if err := os.Symlink(gen1, link); err != nil {
		t.Fatal(err)
	}
	rows := []string{link, filepath.Join(run, "secrets.d"), filepath.Join(run, "agenix"), filepath.Join(run, "agenix.d"), filepath.Join(run, "keys"), filepath.Join(f.root, "var", "lib", "sops-nix")}
	systemRowsAt(t, rows, nil)

	rt, ds := f.compile(f.load(systemRowContract))
	wantRows := []string{link, filepath.Join(run, "secrets.d"), filepath.Join(run, "agenix.d"), filepath.Join(run, "keys"), filepath.Join(f.root, "var", "lib", "sops-nix")}
	if !slices.Equal(rt.BuiltInRows, wantRows) {
		t.Errorf("BuiltInRows = %q, want the rows that exist, in list order: %q", rt.BuiltInRows, wantRows)
	}
	for _, p := range []string{link, filepath.Join(run, "secrets.d"), filepath.Join(run, "agenix.d"), filepath.Join(run, "keys"), filepath.Join(f.root, "var", "lib", "sops-nix")} {
		r := findFS(rt, FSDenyRead, p)
		if r == nil || !r.BuiltIn {
			t.Fatalf("no built-in deny_read row for the existing place %s:\n%s", p, render(ds))
		}
	}
	if findFS(rt, FSDenyRead, filepath.Join(run, "agenix")) != nil {
		t.Errorf("a row for /run/agenix, which does not exist here, was compiled")
	}
	for _, at := range []string{filepath.Join(link, "db-password"), filepath.Join(gen1, "db-password")} {
		if r := systemRowRead(rt, at); r.Verdict != VerdictRefused {
			t.Errorf("read of %s = %s (%s), want refused", at, r.Verdict, r.Rule)
		}
	}
	// The link is repointed during a run: a generation that did not exist at compile is still inside the .d folder.
	if r := systemRowRead(rt, filepath.Join(run, "secrets.d", "2", "db-password")); r.Verdict != VerdictRefused {
		t.Errorf("a generation made after compile is readable through the .d folder: %s (%s)", r.Verdict, r.Rule)
	}
	if r := systemRowRead(rt, filepath.Join(run, "nscd", "socket")); r.Verdict == VerdictRefused {
		t.Errorf("another entry of /run is refused too: %s", r.Rule)
	}
	// A person's alternate for a secret is refused by name, whether or not it is under the link.
	if _, ok := rt.DenyReadPatternOf(filepath.Join(gen1, "db-password")); !ok {
		t.Errorf("the generation folder is not held to the alternate guard")
	}
}

// deny_read: [] switches the list off, the rows outside the home included.
func TestSystemRowsFollowTheListsOwnSwitch(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.root, "run", "secrets")
	mkdirs(t, dir)
	systemRowsAt(t, []string{dir}, nil)
	if rt, _ := f.compile(f.load(systemRowContract)); findFS(rt, FSDenyRead, dir) == nil {
		t.Fatal("no row for an existing place")
	}
	off := strings.Replace(systemRowContract, "fs:\n", "fs:\n  deny_read: []\n", 1)
	rt, _ := f.compile(f.load(off))
	if len(rt.BuiltInRows) != 0 {
		t.Fatalf("deny_read: [] still names rows: %q", rt.BuiltInRows)
	}
	if findFS(rt, FSDenyRead, dir) != nil {
		t.Fatalf("deny_read: [] left the system row on")
	}
}

// A contract can still ask to be asked for one of these places, as for any built-in row: the entry replaces the
// built-in row (fs.ask_read, ADR 0057 D4), with the warning and the record's ask_read_relaxes.
func TestSystemRowCanBeRelaxedByAnAskReadEntry(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.root, "run", "keys")
	mkdirs(t, dir)
	f.file(filepath.Join(dir, "deploy-key"), "k", 0o600)
	systemRowsAt(t, []string{dir}, nil)
	rt, ds := f.compile(f.load(askReadContract(`  ask_read: ["` + dir + `"]`)))
	r := findFS(rt, FSDenyRead, dir)
	if r == nil || !r.AskRead || r.BuiltIn {
		t.Fatalf("the ask_read entry did not replace the built-in row: %+v", r)
	}
	if len(warningsWith(ds, CodeUnenforced, "relaxes the built-in deny_read entry "+dir+", which it replaces")) != 1 {
		t.Fatalf("no warning names the replaced row:\n%s", render(ds))
	}
	if !slices.ContainsFunc(rt.AskReadRelaxes, func(a AskReadRelax) bool { return a.BuiltIn == dir && a.How == AskReadReplaces }) {
		t.Fatalf("the record would not name the relaxed row: %+v", rt.AskReadRelaxes)
	}
	if got := systemRowRead(rt, filepath.Join(dir, "deploy-key")); got.Verdict == VerdictAllow {
		t.Errorf("a read of the relaxed place is allowed outright: %+v", got)
	}
}

// A row under the user's runtime directory is one line of builtInDenyRuntime, compiled only where it exists.
func TestRuntimeDirRowsAreExistenceGated(t *testing.T) {
	f := newFixture(t)
	base := filepath.Join(f.root, "run", "user", "4242")
	mkdirs(t, filepath.Join(base, "agenix", "x"), filepath.Join(base, "pipewire-0"))
	systemRowsAt(t, nil, []string{"agenix", "agenix.d", "secrets.d"})
	rt, _ := f.compile(f.load(systemRowContract), WithRuntimeDir(base))
	if findFS(rt, FSDenyRead, filepath.Join(base, "agenix")) == nil {
		t.Errorf("an existing runtime-directory row was not compiled")
	}
	if findFS(rt, FSDenyRead, filepath.Join(base, "secrets.d")) != nil {
		t.Errorf("an absent runtime-directory row was compiled")
	}
	for _, r := range rt.AbsentDenyRead {
		if strings.HasPrefix(r.At, base) {
			t.Errorf("the runtime directory is enumerated through %+v", r)
		}
	}
	if r := systemRowRead(rt, filepath.Join(base, "pipewire-0")); r.Verdict == VerdictRefused {
		t.Errorf("another entry of the runtime directory is refused: %s", r.Rule)
	}
}

// ~/.config/sops/age is a home row like the others.
func TestSopsAgeKeyFolderIsAHomeRow(t *testing.T) {
	f := newFixture(t)
	dir := filepath.Join(f.home, ".config", "sops", "age")
	mkdirs(t, dir)
	f.file(filepath.Join(dir, "keys.txt"), "AGE-SECRET-KEY-1", 0o600)
	systemRowsAt(t, nil, nil)
	rt, _ := f.compile(f.load(systemRowContract))
	if r := findFS(rt, FSDenyRead, dir); r == nil || !r.BuiltIn {
		t.Fatalf("no built-in row for %s", dir)
	}
	if r := systemRowRead(rt, filepath.Join(dir, "keys.txt")); r.Verdict != VerdictRefused {
		t.Errorf("keys.txt: %s", r.Verdict)
	}
	// NOT rows: no vendor names ~/.config/age, the tool cannot work without nix.conf, /etc/nixos is edited by agents.
	for _, rel := range []string{".config/age", ".config/nix/nix.conf"} {
		if slices.Contains(builtInDenyRead, rel) {
			t.Errorf("%s must not be a built-in row (docs/spec/builtin-deny-read.md, rows left out)", rel)
		}
	}
	if slices.Contains(builtInDenySystem, "/etc/nixos") {
		t.Errorf("/etc/nixos is not a row")
	}
}

// A deny row that resolves into the Nix store warns: the store is readable by everyone.
func TestDenyRowInTheStoreWarns(t *testing.T) {
	f := newFixture(t)
	store := filepath.Join(f.root, "nix", "store")
	oldStore := nixStoreDir
	nixStoreDir = store
	t.Cleanup(func() { nixStoreDir = oldStore })
	target := filepath.Join(store, "0123456789abcdfghijklmnpqrsvwxyz-secrets")
	mkdirs(t, target)
	if err := os.Symlink(target, filepath.Join(f.home, ".oci2")); err != nil {
		t.Fatal(err)
	}
	// built-in: a home row that is a link into the store
	if err := os.Remove(filepath.Join(f.home, ".aws")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(f.home, ".aws")); err != nil {
		t.Fatal(err)
	}
	// declared
	contract := strings.Replace(systemRowContract, "fs:\n", "fs:\n  deny_read: [\""+filepath.Join(f.home, ".oci2")+"\"]\n", 1)
	_, ds := f.compile(f.load(contract))
	got := withCode(ds, CodeStoreDenyRead)
	if len(got) != 2 {
		t.Fatalf("want a warning for the built-in and the declared row, got:\n%s", render(ds))
	}
	for _, d := range got {
		if d.IsError() || !strings.Contains(d.Message, "every user of the machine can read") {
			t.Errorf("warning: %+v", d)
		}
	}
}

// The shipped runtime-directory rows are the home-manager modules' paths as the projects' sources name them.
func TestShippedRuntimeDirRows(t *testing.T) {
	want := []string{"secrets.d", "agenix", "agenix.d"}
	if !slices.Equal(builtInDenyRuntime, want) {
		t.Errorf("builtInDenyRuntime = %q, want %q", builtInDenyRuntime, want)
	}
	if !slices.Contains(builtInDenyRead, ".config/sops-nix/secrets") {
		t.Errorf("~/.config/sops-nix/secrets is not a home row")
	}
}
