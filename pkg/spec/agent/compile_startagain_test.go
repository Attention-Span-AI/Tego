// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// userUnitPlaces are the home-relative places from which a program starts again without the agent: the systemd user
// manager's units and settings, and the environment every user unit gets.
var userUnitPlaces = []string{
	".config/systemd/user", ".config/systemd/user.conf", ".config/systemd/user.conf.d", ".config/systemd/user.control",
	".local/share/systemd/user", ".config/environment.d",
}

// layUserUnitPlaces makes each of userUnitPlaces under the fixture's home, a file or a folder as systemd has it.
func layUserUnitPlaces(t *testing.T, f *fixture) {
	t.Helper()
	for _, rel := range userUnitPlaces {
		p := filepath.Join(f.home, rel)
		if strings.HasSuffix(rel, "user.conf") {
			f.file(p, "[Manager]\n", 0o644)
			continue
		}
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUserUnitPlacesAreBuiltInDenyWrite: a write entry over ~/.config or ~/.local holds the user manager's unit and
// settings places and environment.d as built-in deny_write rows (ADR 0113), unenforced
// at tier landlock like the rest of the set, and an entry that names one of them lifts that one (R20). A place not there
// is held by its name instead (ADR 0177, TestTheSetHoldsTheNamesOnTheWay).
func TestUserUnitPlacesAreBuiltInDenyWrite(t *testing.T) {
	f := newFixture(t)
	layUserUnitPlaces(t, f)
	config, local := filepath.Join(f.home, ".config"), filepath.Join(f.home, ".local")
	if err := os.MkdirAll(filepath.Join(config, "app"), 0o755); err != nil {
		t.Fatal(err)
	}

	rt, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [\"" + config + "\", \"" + local + "\"]\n"))
	var want []string
	for _, rel := range userUnitPlaces {
		want = append(want, filepath.Join(f.home, rel))
	}
	slices.Sort(want)
	got := denyWritePaths(rt)
	if !slices.Equal(got, want) {
		t.Fatalf("deny_write set %v\nwant %v\n%s", got, want, render(ds))
	}
	for _, r := range ordinaryDenyWriteRows(rt) {
		if r.Kind != FSDenyWrite || !r.BuiltIn || !r.Unenforced {
			t.Errorf("%+v: want a built-in, unenforced deny_write row", r)
		}
	}
	if !strings.Contains(render(ds), filepath.Join(config, "systemd", "user")+" (systemd user units)") {
		t.Errorf("the warning must say what the place is:\n%s", render(ds))
	}

	unit := filepath.Join(config, "systemd", "user", "a.service")
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup} {
		got := rt.Evaluate(Action{Kind: ActionFSWrite, Path: unit}, tier)
		if got.Verdict != VerdictRefused || got.Rule != "fs.deny_write["+filepath.Join(config, "systemd", "user")+"]" {
			t.Errorf("%s: %+v: want a write of a unit file refused under the built-in row", tier, got)
		}
	}

	// The entry at a place's own path is the author granting it: that place leaves the set and nothing else does.
	named := filepath.Join(config, "environment.d")
	rt, _ = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [\"" + config + "\", \"" + named + "\"]\n"))
	var rest []string
	for _, rel := range userUnitPlaces {
		if p := filepath.Join(f.home, rel); strings.HasPrefix(p, config+"/") && p != named {
			rest = append(rest, p)
		}
	}
	slices.Sort(rest)
	if got := denyWritePaths(rt); !slices.Equal(got, rest) {
		t.Errorf("naming %s in fs.write: deny_write set %v, want %v", named, got, rest)
	}

	// An entry that reaches none of them holds none.
	rt, _ = f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [\"" + filepath.Join(config, "app") + "\"]\n"))
	if got := denyWritePaths(rt); len(got) != 0 {
		t.Errorf("an entry beside the places: deny_write set %v, want none", got)
	}
}

// TestWritesOverTheDeployStoreAreRefused: the deploy store is <home>/.tego/deploy, inside the
// folder that holds the chain anchor. A write entry at it, inside it, at that folder or over the home contains or lies
// inside tego's own directory, which R10 refuses as a contradiction whether or not the store exists yet.
func TestWritesOverTheDeployStoreAreRefused(t *testing.T) {
	f := newFixture(t)
	tego := filepath.Join(f.home, ".tego")
	store := filepath.Join(tego, "deploy")
	if err := os.MkdirAll(filepath.Join(store, "app"), 0o700); err != nil {
		t.Fatal(err)
	}
	anchor := WithChainAnchor(filepath.Join(tego, "chain.log"))
	for _, entry := range []string{store, filepath.Join(store, "app"), tego, f.home} {
		c := f.load("version: 0\nname: a\ncommand: [python]\nnet: {}\nfs:\n  write: [\"" + entry + "\"]\n")
		_, ds, err := Compile(c, f.machine, f.opts(anchor)...)
		if !errors.Is(err, ErrContractOverlap) || !hasCode(ds, CodeContradiction) {
			t.Errorf("fs.write %s compiled (err %v): %v", entry, err, codes(ds))
		}
	}
}

// TestRuntimeDirUnitPlacesAreBuiltInRefused: the user manager's runtime unit folders lie beneath
// the runtime directory, which builtin.host_ipc holds against writes in every contract, with no lift.
func TestRuntimeDirUnitPlacesAreBuiltInRefused(t *testing.T) {
	f := newFixture(t)
	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\n"))
	for _, p := range []string{"/run/user/4242/systemd/user/a.service", "/run/user/4242/systemd/user.control/a", "/run/user/4242/systemd/transient/a.service"} {
		if r, ok := rt.DenyWriteTarget(p, false); !ok || r.RuleName() != BuiltinHostIPC {
			t.Errorf("%s: held by %q (%v), want %s", p, r.RuleName(), ok, BuiltinHostIPC)
		}
	}
}

// startAgainFindings are the start-again-writable warnings of a compile of the contract with the write entries.
func startAgainFindings(f *fixture, entries ...string) []Diagnostic {
	f.t.Helper()
	return startAgainFindingsWith(f, nil, entries...)
}

func startAgainFindingsWith(f *fixture, opts []CompileOption, entries ...string) []Diagnostic {
	f.t.Helper()
	list := make([]string, len(entries))
	for i, e := range entries {
		list[i] = strconv.Quote(e)
	}
	_, ds := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: ["+strings.Join(list, ", ")+"]\n"), opts...)
	var out []Diagnostic
	for _, d := range ds {
		if d.Code == CodeStartAgainWritable {
			out = append(out, d)
		}
	}
	return out
}

// TestWideWriteNamesTheStartAgainPlacesNoRowHolds: a write entry over ~/.config or ~/.local is told only of the places
// no built-in row holds. The user manager's places are held made or not (a place not there by its name, ADR 0177), so
// the warning leaves them out either way, and an entry over ~/.local with ~/.local/bin off the PATH gets none; the
// desktop's autostart folder, which no row holds, is named as a positioned warning with a fix. An entry that reaches
// none gets nothing, and the warning refuses nothing.
func TestWideWriteNamesTheStartAgainPlacesNoRowHolds(t *testing.T) {
	f := newFixture(t)
	config, local := filepath.Join(f.home, ".config"), filepath.Join(f.home, ".local")
	for _, d := range []string{filepath.Join(config, "app"), filepath.Join(local, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	unitPlacesNamed := func(ds []Diagnostic) []string {
		var named []string
		for _, rel := range userUnitPlaces {
			if strings.Contains(strings.Join(messages(ds), "\n"), filepath.Join(f.home, rel)+" (") {
				named = append(named, rel)
			}
		}
		return named
	}

	got := startAgainFindings(f, config)
	if len(got) != 1 || got[0].IsError() || got[0].Informational() || got[0].Line == 0 || got[0].Fix == "" ||
		!strings.Contains(got[0].Message, filepath.Join(config, "autostart")+" (") {
		t.Fatalf("~/.config with no place made: %v, want one positioned warning with a fix naming the autostart folder", got)
	}
	if named := unitPlacesNamed(got); len(named) != 0 {
		t.Errorf("~/.config with no place made names %v, which the set holds by name", named)
	}
	if got := startAgainFindings(f, local); len(got) != 0 {
		t.Errorf("~/.local: %v, want none: its one place is held by name", got)
	}
	if got := startAgainFindings(f, filepath.Join(config, "app"), filepath.Join(local, "state")); len(got) != 0 {
		t.Errorf("entries that reach none of the places: %v, want no warning", got)
	}

	// A folder that exists is a built-in row: it is held too.
	layUserUnitPlaces(t, f)
	if named := unitPlacesNamed(startAgainFindings(f, config, local)); len(named) != 0 {
		t.Errorf("with the places made the warning names %v", named)
	}
}

// TestWideWriteNamesTheLoginPlaces: the places a login, a shell or a remote login starts programs from, which no built-in
// row holds whether or not they exist, are named too: the desktop's autostart folder, ~/.local/bin only while it is on the
// PATH, and ssh's authorized_keys, rc and config. An entry beside them is not told anything.
func TestWideWriteNamesTheLoginPlaces(t *testing.T) {
	f := newFixture(t)
	config, local, ssh := filepath.Join(f.home, ".config"), filepath.Join(f.home, ".local"), filepath.Join(f.home, ".ssh")
	for _, d := range []string{filepath.Join(config, "app"), filepath.Join(local, "bin"), filepath.Join(local, "state")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mentions := func(ds []Diagnostic, paths ...string) bool {
		if len(ds) != 1 {
			return false
		}
		for _, p := range paths {
			if !strings.Contains(ds[0].Message, p+" (") {
				return false
			}
		}
		return true
	}

	if got := startAgainFindings(f, config); !mentions(got, filepath.Join(config, "autostart")) || !strings.Contains(got[0].Message, "programs the desktop starts at login") {
		t.Errorf("~/.config: %v, want the autostart folder named with what it is", got)
	}
	if got := startAgainFindings(f, filepath.Join(ssh, "known_hosts"), filepath.Join(config, "app"), filepath.Join(local, "state")); len(got) != 0 {
		t.Errorf("entries beside the places: %v, want none", got)
	}

	// ~/.local/bin is named only where the launcher's PATH has it.
	bin := filepath.Join(local, "bin")
	if got := startAgainFindings(f, local); strings.Contains(strings.Join(messages(got), "\n"), bin) {
		t.Errorf("~/.local with ~/.local/bin off the PATH named it: %v", got)
	}
	onPath := []CompileOption{WithPATH(bin + ":" + f.bin)}
	if got := startAgainFindingsWith(f, onPath, local); !mentions(got, bin) || !strings.Contains(got[0].Message, "a folder on your PATH") ||
		strings.Contains(got[0].Message, filepath.Join(local, "share", "systemd", "user")) {
		t.Errorf("~/.local with ~/.local/bin on the PATH: %v, want it named, and not the unit folder the set holds by name", got)
	}
}

// TestAnEntryThatNamesAPlaceGrantsItOnPurpose: for a place no row holds, an entry that is the place (a file such as
// ~/.ssh/config or a folder such as ~/.config/autostart) is the author's own grant and gets no warning, and a second
// entry of the contract that names the place leaves it out of a wide entry's warning, as naming a place lifts a row. An
// entry inside a place covers none of it and gets none; an entry above still names the place.
func TestAnEntryThatNamesAPlaceGrantsItOnPurpose(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	config, ssh := filepath.Join(f.home, ".config"), filepath.Join(f.home, ".ssh")
	autostart := filepath.Join(config, "autostart")
	for _, d := range []string{filepath.Join(config, "app"), autostart} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, entry := range []string{autostart, filepath.Join(ssh, "authorized_keys"), filepath.Join(ssh, "config"), filepath.Join(ssh, "rc")} {
		if got := startAgainFindings(f, entry); len(got) != 0 {
			t.Errorf("an entry at %s: %v, want no warning: it names the place", entry, got)
		}
	}
	if got := startAgainFindings(f, filepath.Join(autostart, "mine.desktop")); len(got) != 0 {
		t.Errorf("an entry inside autostart: %v, want no warning: it covers no place", got)
	}
	// Above the place: named. Above it with the place named by another entry: left out.
	if got := startAgainFindings(f, config); len(got) != 1 || !strings.Contains(got[0].Message, autostart+" (") {
		t.Errorf("~/.config: %v, want autostart named", got)
	}
	if got := startAgainFindings(f, config, autostart); strings.Contains(strings.Join(messages(got), "\n"), autostart+" (") {
		t.Errorf("~/.config and autostart named: %v, want it left out of the wide entry's warning", got)
	}
	// The fix of a warned entry can be followed: it names folders inside the entry, and the place to name itself.
	got := startAgainFindings(f, config)
	if len(got) != 1 || !strings.Contains(got[0].Fix, "inside "+config) || !strings.Contains(got[0].Fix, "name a place itself in fs.write") || strings.Contains(got[0].Fix, "make") {
		t.Errorf("the fix: %v", got)
	}
}

// TestAWriteEntryOverTheSSHFolderIsAContradiction: ~/.ssh is a built-in deny_read, so a write entry over it is refused at
// compile and never reaches the start-again warning (the pages say so).
func TestAWriteEntryOverTheSSHFolderIsAContradiction(t *testing.T) {
	f := newFixture(t)
	_, ds, err := Compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: ["+strconv.Quote(filepath.Join(f.home, ".ssh"))+"]\n"), f.machine, f.opts()...)
	if err == nil || !hasCode(ds, CodeContradiction) {
		t.Errorf("fs.write ~/.ssh: %v, want a contradiction\n%s", err, render(ds))
	}
}

// TestStartAgainPlacesReachedThroughALink: a place reached through a link into a dotfiles folder that no row holds (the
// autostart folder, ~/.local/bin on the PATH) is named by its own name, and an entry over the folder the link leads to
// names it by where it lands. A place of the set behind such a link (the systemd user units) is held by the link's name
// (ADR 0177), so the warning leaves it out.
func TestStartAgainPlacesReachedThroughALink(t *testing.T) {
	f := newFixture(t)
	config, local := filepath.Join(f.home, ".config"), filepath.Join(f.home, ".local")
	dots := filepath.Join(f.home, "dots")
	for _, d := range []string{filepath.Join(dots, "systemd", "user"), filepath.Join(dots, "autostart"), filepath.Join(dots, "bin"), config, local} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		filepath.Join(config, "systemd"):   filepath.Join(dots, "systemd"),
		filepath.Join(config, "autostart"): filepath.Join(dots, "autostart"),
		filepath.Join(local, "bin"):        filepath.Join(dots, "bin"),
	} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	onPath := []CompileOption{WithPATH(filepath.Join(local, "bin") + ":" + f.bin)}
	got := startAgainFindingsWith(f, onPath, config, local)
	var all strings.Builder
	for _, d := range got {
		all.WriteString(d.Message + "\n")
	}
	for _, p := range []string{filepath.Join(config, "autostart"), filepath.Join(local, "bin")} {
		if !strings.Contains(all.String(), p+" (") {
			t.Errorf("%s is a link and no row holds it: the warnings must name it:\n%s", p, all.String())
		}
	}
	units := filepath.Join(config, "systemd", "user")
	if strings.Contains(all.String(), units+" (") {
		t.Errorf("%s is held by the link's name, yet the warnings name it:\n%s", units, all.String())
	}
	rt, _ := f.compile(f.load("version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  write: [" + strconv.Quote(config) + "]\n"))
	if r, ok := heldRow(rt, units); !ok || !slices.Contains(r.Names, HeldName{Path: filepath.Join(config, "systemd")}) {
		t.Errorf("%s: row %+v (found %v), want it held with the link %s", units, r, ok, filepath.Join(config, "systemd"))
	}
	// An entry over the folder the link leads to reaches the place where it lands.
	if got := startAgainFindings(f, dots); len(got) != 1 || !strings.Contains(got[0].Message, filepath.Join(config, "autostart")+" (") {
		t.Errorf("an entry over the dotfiles folder: %v, want the linked autostart named", got)
	}
}

// TestAWritePastASystemdPlaceUnderAssuranceKernel pins what an old contract meets: a contract pinned at tier landlock
// with fs.assurance: kernel and a write entry over ~/.config stops compiling whether or not a systemd user place exists,
// since a place that is there is a deny_write target and one that is not is held by its name (ADR 0177), and tier
// landlock has no kernel plane to hold either. The words name the place in each case; naming it in fs.write lifts it
// from them, and a project's own .config folder is no place of the set.
func TestAWritePastASystemdPlaceUnderAssuranceKernel(t *testing.T) {
	const head = "version: 0\nname: t\ncommand: [\"python\"]\ntier: landlock\nfs:\n  assurance: kernel\n  write: ["
	f := newFixture(t)
	config := filepath.Join(f.home, ".config")
	user := filepath.Join(config, "systemd", "user")
	if err := os.MkdirAll(filepath.Join(config, "app"), 0o755); err != nil {
		t.Fatal(err)
	}
	compile := func(entries ...string) ([]Diagnostic, error) {
		for i, e := range entries {
			entries[i] = strconv.Quote(e)
		}
		_, ds, err := Compile(f.load(head+strings.Join(entries, ", ")+"]\n"), f.machine, f.opts()...)
		return ds, err
	}
	refusedFor := func(ds []Diagnostic, place string) bool {
		return slices.ContainsFunc(ds, func(d Diagnostic) bool {
			return d.IsError() && strings.Contains(d.Message, "every run of this contract is refused before the child starts") &&
				strings.Contains(d.Message, place+" (")
		})
	}
	ds, err := compile(config)
	if !errors.Is(err, ErrInvalidContract) || !refusedFor(ds, user) || !refusedFor(ds, filepath.Join(config, "environment.d")) {
		t.Fatalf("no place made: err %v\n%s\nwant the compile refused for the places not there", err, render(ds))
	}
	if err := os.MkdirAll(user, 0o755); err != nil {
		t.Fatal(err)
	}
	ds, err = compile(config)
	if !errors.Is(err, ErrInvalidContract) || !refusedFor(ds, user) {
		t.Fatalf("with %s made: err %v\n%s\nwant the compile refused for that place", user, err, render(ds))
	}
	if ds, _ := compile(config, user); refusedFor(ds, user) {
		t.Errorf("naming %s in fs.write: still refused for it\n%s", user, render(ds))
	}
	// A project's own .config folder is no place of the set: its refusal names none of the home's places.
	project := filepath.Join(f.project, ".config", "systemd", "user")
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if ds, _ := compile(filepath.Join(f.project, ".config")); refusedFor(ds, project) || hasCode(ds, CodeStartAgainWritable) {
		t.Errorf("a project .config folder:\n%s\nwant no word of the home's places", render(ds))
	}
}

func messages(ds []Diagnostic) []string {
	var out []string
	for _, d := range ds {
		out = append(out, d.Message)
	}
	return out
}
