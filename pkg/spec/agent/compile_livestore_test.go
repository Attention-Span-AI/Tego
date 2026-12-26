// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// updateFenceOffStore rewrites testdata/fence_off_store_golden, written at the commit before a fence entry could be a
// name (dd54b8651): what a machine with no Nix store prints for each shape of fence.exec entry must not change.
var updateFenceOffStore = flag.Bool("update-fence-off-store", false, "pinned: rewrite testdata/fence_off_store_golden (only at a commit whose compile is the reference)")

// updateFenceOffStoreDeny rewrites testdata/fence_off_store_deny_golden: the off-store entries that name a program of a
// tool whose exec.deny entry refuses the whole tool.
var updateFenceOffStoreDeny = flag.Bool("update-fence-off-store-deny", false, "rewrite testdata/fence_off_store_deny_golden")

// fenceHost is a nixHost on which the fence's chain checks have a defined machine: root's ids are the initial
// namespace's, and the launcher is a person (SUDO_UID), so a root-suite run answers as an ordinary one.
func fenceHost(t *testing.T) *nixHost {
	t.Helper()
	h := newNixHost(t)
	t.Setenv("SUDO_UID", "1000")
	t.Cleanup(UseHookFacts(syscall.Stat, func() bool { return true }))
	return h
}

// jq makes the store file of jq (-bin output) and the system profile's name for it.
func (h *nixHost) jq() string {
	h.f.t.Helper()
	p := h.file("c6jla31hdxqnyqsjqjaapic672frynyz-jq-1.8.2-bin/bin/jq", string(elf64("", 2)))
	h.link("jq", p)
	return p
}

// fenceYAML is an Adjustable contract with the given exec.allow and exec.deny entries and exec fence entries.
func fenceYAML(allow, deny string, entries ...string) string {
	y := "version: 0\nname: fence\ncommand: [static-tool]\ntier: cgroup\nexec:\n  allow: [" + allow + "]\n"
	if deny != "" {
		y += "  deny: [" + deny + "]\n"
	}
	y += "env: {pass: [PATH, HOME]}\nlive:\n  mode: adjustable\n  fence:\n    exec: ["
	for i, e := range entries {
		if i > 0 {
			y += ", "
		}
		y += `"` + e + `"`
	}
	return y + "]\n"
}

// fenceCompile compiles yaml on h's PATH (the person's profile, the system profile, the fixture's bin).
func (h *nixHost) fenceCompile(yaml string) (*RuleTable, []Diagnostic, error) {
	h.f.t.Helper()
	return h.f.compileErr(h.f.load(yaml), WithPATH(h.usr+":"+h.sys+":"+h.f.bin))
}

// fenceRefused compiles yaml and fails unless a live-fence-entry error holds every one of words.
func (h *nixHost) fenceRefused(t *testing.T, yaml string, words ...string) []Diagnostic {
	t.Helper()
	rt, ds, err := h.fenceCompile(yaml)
	if err == nil || rt != nil {
		t.Fatalf("compile accepted it:\n%s", render(ds))
	}
	if !hasLiveCode(ds, CodeLiveFenceEntry, SeverityError, words...) {
		t.Fatalf("no [%s] error with %q:\n%s", CodeLiveFenceEntry, words, render(ds))
	}
	return ds
}

// fenceHolds compiles yaml and checks the fence holds want, the store file, for the entry written as raw: the entry
// is the file, it was granted as an exact path (never by name), and nothing names a link.
func (h *nixHost) fenceHolds(t *testing.T, yaml, raw, want string) (*RuleTable, []Diagnostic) {
	t.Helper()
	rt, ds, err := h.fenceCompile(yaml)
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if len(rt.Live.Entries) != 1 {
		t.Fatalf("entries %+v", rt.Live.Entries)
	}
	if e := rt.Live.Entries[0]; e.Value != want || e.Raw != raw {
		t.Errorf("entry value %q raw %q, want %q and %q", e.Value, e.Raw, want, raw)
	}
	r, ok := derivedRule(rt, want)
	if !ok || !r.Fence || r.ByName || r.IsDir {
		t.Errorf("exec rule for the store file: %+v (found %v), want an exact path rule of the fence", r, ok)
	}
	return rt, ds
}

// TestFenceExecNameHoldsStoreFile: on a Nix store a fence entry may be a program's name; the fence holds the store file
// the name leads to, and the name stays as written (Raw).
func TestFenceExecNameHoldsStoreFile(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	_, ds := h.fenceHolds(t, fenceYAML("bash", "", "jq"), "jq", jq)
	for _, d := range ds {
		if d.Code == CodeStorePath {
			t.Errorf("a name entry drew the store-path warning: %s", d.Message)
		}
	}
}

// TestFenceExecRootLinkHoldsStoreFile: a path through links only root changes is held as the file it reaches.
func TestFenceExecRootLinkHoldsStoreFile(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	h.fenceHolds(t, fenceYAML("bash", "", filepath.Join(h.sys, "jq")), filepath.Join(h.sys, "jq"), jq)
}

// TestFenceExecUserChainRefused: a name that leads through a link or folder the person owns (or others may write) is
// refused with words, and a later root-owned folder on PATH that has the name is not used instead.
func TestFenceExecUserChainRefused(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	mine := filepath.Join(h.f.root, "mine", "bin")
	if err := os.MkdirAll(mine, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, jq, filepath.Join(mine, "jq"))
	h.over[filepath.Join(mine, "jq")] = func(st *syscall.Stat_t) { st.Uid = 1000 }
	yaml := fenceYAML("bash", "", "jq")
	rt, ds, err := h.f.compileErr(h.f.load(yaml), WithPATH(mine+":"+h.sys+":"+h.f.bin))
	if err == nil || rt != nil || !hasLiveCode(ds, CodeLiveFenceEntry, SeverityError, "cannot be held", "is not owned by root", "before the next run", "store path it leads to now ("+jq+")") {
		t.Fatalf("a user's link was not refused with its words (or a later folder was used):\n%s", render(ds))
	}
	// A folder others may write: the system profile's own folder.
	h2 := fenceHost(t)
	h2.jq()
	h2.over[h2.sys] = func(st *syscall.Stat_t) { st.Mode |= 0o020 }
	h2.fenceRefused(t, fenceYAML("bash", "", "jq"), "is writable by its group or others")
}

// TestFenceExecDevShellFolderRefused: a name found first in a folder of the store (a dev shell's PATH) is refused, never
// skipped to a later folder, whose jq would have passed.
func TestFenceExecDevShellFolderRefused(t *testing.T) {
	h := fenceHost(t)
	h.jq()
	shell := h.file("3r5mik2q12n5qb869smq8nqhmnxfx2jb-jq/bin/jq", string(elf64("", 2)))
	yaml := fenceYAML("bash", "", "jq")
	rt, ds, err := h.f.compileErr(h.f.load(yaml), WithPATH(filepath.Dir(shell)+":"+h.sys+":"+h.f.bin))
	if err == nil || rt != nil || !hasLiveCode(ds, CodeLiveFenceEntry, SeverityError, "a dev shell", filepath.Dir(shell), "names this build only") {
		t.Fatalf("a dev shell's folder was not refused:\n%s", render(ds))
	}
}

// TestFenceExecCoreToolRefused: a name whose file is GNU's or BusyBox's one program file is refused, with the fix that
// keeps the tool blocked; the same file named by its store path is accepted whole.
func TestFenceExecCoreToolRefused(t *testing.T) {
	h := fenceHost(t)
	gnu := nixCoreutils(t, h)
	ds := h.fenceRefused(t, fenceYAML("bash", "", "ls"), "is one of the core tools", gnu, "tego block <run> exec ls")
	if !strings.Contains(render(ds), "keep it blocked") {
		t.Errorf("the fix does not say what keeps the tool blocked:\n%s", render(ds))
	}
	box := h.file("l5q3lcxh1k8nz0wrrmw0xz2ir6kkyf8b-busybox-1.37.0/bin/busybox", string(elf64("", 2))+busyboxMarkers)
	h.link("cat", box)
	h.fenceRefused(t, fenceYAML("bash", "", "cat"), "is one of the core tools", box)
	h.fenceHolds(t, fenceYAML("bash", "", gnu), gnu, gnu)
}

// TestFenceExecOptimisedStoreAccepted: with auto-optimise-store every store file has a second link, which names no
// second program: a name still holds its file (the review's condition 6), and the multi-call note stays out.
func TestFenceExecOptimisedStoreAccepted(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	if err := os.Link(jq, filepath.Join(h.f.root, "optimised-link")); err != nil {
		t.Fatal(err)
	}
	_, ds := h.fenceHolds(t, fenceYAML("bash", "", "jq"), "jq", jq)
	for _, d := range ds {
		if d.Code == CodeExecMulticall {
			t.Errorf("a store file with two links drew the multi-call note: %s", d.Message)
		}
	}
	if _, ok := MulticallOf(jq); ok {
		t.Error("MulticallOf reads a store file with two links as a multi-call program")
	}
	// Off the store the second link is a name of the program: unchanged.
	off := filepath.Join(h.f.root, "offstore-tool")
	h.f.file(off, string(elf64("", 2)), 0o755)
	if err := os.Link(off, filepath.Join(h.f.root, "offstore-other")); err != nil {
		t.Fatal(err)
	}
	if _, ok := MulticallOf(off); !ok {
		t.Error("a file with two links off the store is no longer read as a possible multi-call program")
	}
}

// TestFenceExecAlreadyGrantedByName: the contract's jq and a fence jq are one file: the fence entry is refused as already
// granted, not accepted to refuse the contract's own jq until a lift.
func TestFenceExecAlreadyGrantedByName(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	for _, entry := range []string{"jq", jq} {
		rt, ds, err := h.fenceCompile(fenceYAML("bash, jq", "", entry))
		if err == nil || rt != nil || !hasLiveCode(ds, CodeLiveFenceAllowed, SeverityError, "already grants it", "exec[jq]") {
			t.Errorf("entry %q beside the contract's jq was not refused as already granted:\n%s", entry, render(ds))
		}
	}
	_, _, err := h.fenceCompile(fenceYAML("bash", "", "jq"))
	if err != nil {
		t.Errorf("without the contract's jq the entry is refused: %v", err)
	}
}

// TestFenceExecWrapperImages: a fence entry that is a makeWrapper script holds the target it execs: refused with the
// entry, listed as its image, and granted as an exact file.
func TestFenceExecWrapperImages(t *testing.T) {
	h := fenceHost(t)
	script, target := h.gh()
	rt, ds, err := h.fenceCompile(fenceYAML("bash", "", "gh"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	e := rt.Live.Entries[0]
	if e.Value != script || !slices.Contains(e.Images, target) {
		t.Errorf("entry %+v, want value %s with image %s", e, script, target)
	}
	r, ok := derivedRule(rt, target)
	if !ok || !r.Fence || r.FenceEntry != script || r.Derived == nil || r.Derived.Entry != "gh" || r.ByName {
		t.Errorf("target rule %+v (found %v), want a derived exact file of the fence entry", r, ok)
	}
	if !strings.Contains(wrapperFindings(ds, true), "held with it") {
		t.Errorf("no note says what the fence holds with the wrapper:\n%s", render(ds))
	}
}

// TestFenceExecWrapperInterpreterImage: a fence entry whose wrapper execs an interpreter (nixpkgs' pi and its own node)
// holds that interpreter too, refused with the entry and lifted with it, when the contract names a program of its kind.
// When it does not, the interpreter is not derived and the warning names the name to add.
func TestFenceExecWrapperInterpreterImage(t *testing.T) {
	h := fenceHost(t)
	script, wrapped, node := h.pi()
	rt, ds, err := h.fenceCompile(fenceYAML("bash, node", "", "pi"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	e := rt.Live.Entries[0]
	if e.Value != script || !slices.Contains(e.Images, wrapped) || !slices.Contains(e.Images, node) {
		t.Errorf("entry %+v, want value %s with images %s and %s", e, script, wrapped, node)
	}
	r, ok := derivedRule(rt, node)
	if !ok || !r.Fence || r.FenceEntry != script || r.Derived == nil || r.Derived.Entry != "pi" || r.Derived.Level != DerivedInterpreter || r.ByName {
		t.Errorf("the package's node: %+v (found %v), want a derived exact file of the fence entry", r, ok)
	}
	if note := wrapperFindings(ds, true); !strings.Contains(note, "held with it") || !strings.Contains(note, node) {
		t.Errorf("note %q, want the node among what the fence holds", note)
	}
	if f := wrapperFindings(ds, false); f != "" {
		t.Errorf("warnings %q, want none", f)
	}

	rt, ds, err = h.fenceCompile(fenceYAML("bash", "", "pi"))
	if err != nil {
		t.Fatalf("compile with no node in exec.allow: %v\n%s", err, render(ds))
	}
	if _, ok := derivedRule(rt, node); ok || slices.Contains(rt.Live.Entries[0].Images, node) {
		t.Errorf("the package's node is held with the entry although exec.allow names no node:\n%s", render(ds))
	}
	if f := wrapperFindings(ds, false); !strings.Contains(f, node) || !strings.Contains(f, "add node to exec.allow") {
		t.Errorf("warnings %q, want one naming %s and the name to add", f, node)
	}
}

// TestFenceExecWrapperNoteNamesOnlyWhatItHolds: a file another rule of the run already grants is not held by the fence
// entry whose wrapper starts it, so the entry's note leaves it out: the node on PATH when it is the package's own file,
// and a node that an exec.allow entry's own wrapper derived. The agent can start both before any lift.
func TestFenceExecWrapperNoteNamesOnlyWhatItHolds(t *testing.T) {
	for name, tc := range map[string]struct {
		allow, rule string
		sameNode    bool
	}{
		"the node on PATH is the package's":   {"bash, node", "exec[node]", true},
		"another entry's wrapper starts it":   {"bash, node, svgo", "exec[svgo].interpreter", false},
		"both, the name's rule comes earlier": {"bash, node, svgo", "exec[node]", true},
	} {
		t.Run(name, func(t *testing.T) {
			h := fenceHost(t)
			_, wrapped, node := h.pi()
			h.link("svgo", h.makeWrapper("dddd7777dddd7777dddd7777dddd7777-svgo-4.1.0", "svgo", "exec "+node+" /nix/store/x-svgo/lib/svgo.js \"$@\"\n"))
			if tc.sameNode {
				h.unlink("node")
				h.link("node", node)
			}
			rt, ds, err := h.fenceCompile(fenceYAML(tc.allow, "", "pi"))
			if err != nil {
				t.Fatalf("compile: %v\n%s", err, render(ds))
			}
			i := slices.IndexFunc(rt.Exec, func(r ExecRule) bool { return r.Path == node || r.Resolved == node })
			if i < 0 || rt.Exec[i].Fence || rt.Exec[i].RuleName() != tc.rule {
				t.Fatalf("the package's node: rule %d of %+v, want %s, not the fence's", i, rt.Exec, tc.rule)
			}
			if e := rt.Live.Entries[0]; slices.Contains(e.Images, node) || !slices.Contains(e.Images, wrapped) {
				t.Errorf("entry %+v, want %s among its images and not %s", e, wrapped, node)
			}
			held := ""
			for _, line := range strings.Split(wrapperFindings(ds, true), "\n") {
				if strings.Contains(line, "held with it") {
					held += line
				}
			}
			if !strings.Contains(held, wrapped) || strings.Contains(held, node) {
				t.Errorf("note %q, want %s and not %s, which the entry does not hold", held, wrapped, node)
			}
		})
	}
}

// TestFenceExecSharedInterpreterIsTheFirstEntrys: an interpreter that the wrappers of two fence entries start is an
// image of the first entry in the list alone, so a lift of the second does not allow it, and only the first's note
// names it.
func TestFenceExecSharedInterpreterIsTheFirstEntrys(t *testing.T) {
	for _, order := range [][]string{{"pi", "svgo"}, {"svgo", "pi"}} {
		t.Run(strings.Join(order, " then "), func(t *testing.T) {
			h := fenceHost(t)
			_, _, node := h.pi()
			h.link("svgo", h.makeWrapper("dddd7777dddd7777dddd7777dddd7777-svgo-4.1.0", "svgo", "exec "+node+" /nix/store/x-svgo/lib/svgo.js \"$@\"\n"))
			rt, ds, err := h.fenceCompile(fenceYAML("bash, node", "", order...))
			if err != nil {
				t.Fatalf("compile: %v\n%s", err, render(ds))
			}
			if first, second := rt.Live.Entries[0], rt.Live.Entries[1]; !slices.Contains(first.Images, node) || slices.Contains(second.Images, node) {
				t.Errorf("entries %+v and %+v, want %s an image of the first alone", first, second, node)
			}
			for _, line := range strings.Split(wrapperFindings(ds, true), "\n") {
				isFirst := strings.Contains(line, `live.fence.exec "`+order[0]+`"`)
				if strings.Contains(line, "held with it") && strings.Contains(line, node) != isFirst {
					t.Errorf("note %q, want %s named for %s alone", line, node, order[0])
				}
			}
		})
	}
}

// TestFenceExecAddsNoKind: a fence entry that is a shell gives no contract entry's walk the right to derive another
// shell: kinds come from the contract's own names.
func TestFenceExecAddsNoKind(t *testing.T) {
	h := fenceHost(t)
	script, target := h.gh()
	other := h.file("7nxkyhfwv0a5cwzm0hkrqyqrhfn2vzxk-bash-5.2/bin/bash", string(elf64("", 2)))
	h.link("zsh", other) // a second shell build the fence names by a name the contract does not
	_ = script
	rt, ds, err := h.fenceCompile(fenceYAML("gh", "", "zsh"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if _, ok := derivedRule(rt, target); ok {
		t.Errorf("gh's target was derived although its shell is granted by nothing but the fence:\n%s", render(ds))
	}
	if r, ok := derivedRule(rt, other); !ok || r.Derived != nil || !r.Fence {
		t.Errorf("the fence's shell: %+v (found %v), want the fence's own rule", r, ok)
	}
	if w := wrapperFindings(ds, false); !strings.Contains(w, "granted only beside an exec.allow name of that kind") {
		t.Errorf("warnings %q", w)
	}
}

// TestFenceExecSetuidRefused: a set-id program outside the store (NixOS's /run/wrappers) and a set-id store file are
// refused: a program that changes user is no fence entry.
func TestFenceExecSetuidRefused(t *testing.T) {
	h := fenceHost(t)
	wr := filepath.Join(h.f.root, "wrappers")
	if err := os.MkdirAll(wr, 0o755); err != nil {
		t.Fatal(err)
	}
	ping := filepath.Join(wr, "ping")
	h.f.file(ping, string(elf64("", 2)), 0o755)
	if err := os.Chmod(ping, os.ModeSetuid|0o755); err != nil {
		t.Fatal(err)
	}
	yaml := fenceYAML("bash", "", "ping")
	rt, ds, err := h.f.compileErr(h.f.load(yaml), WithPATH(wr+":"+h.sys+":"+h.f.bin))
	if err == nil || rt != nil || !hasLiveCode(ds, CodeLiveFenceEntry, SeverityError, "a set-id program outside "+h.store, "run it outside Tego") {
		t.Fatalf("a set-id program outside the store was not refused:\n%s", render(ds))
	}
	suid := h.file("m0a6mqxkq0w6bi7ndq0hwv5jzk0v3b1p-su-1/bin/su", string(elf64("", 2)))
	if err := os.Chmod(suid, os.ModeSetuid|0o555); err != nil {
		t.Fatal(err)
	}
	h.link("su", suid)
	h.fenceRefused(t, fenceYAML("bash", "", "su"), "a set-id program")
}

// TestFenceExecDenyByWrittenName: an exec.deny entry that names the program as written (a name whose store file has
// another name) is taken out with the entry, and the live layer refuses that name until a lift.
func TestFenceExecDenyByWrittenName(t *testing.T) {
	h := fenceHost(t)
	tool := h.file("l1k3c1zrjw0kq1mywgwx5ynd0x7xn1kz-mytool-1.0/bin/mytool-1.0", string(elf64("", 2)))
	h.link("mytool", tool)
	rt, ds, err := h.fenceCompile(fenceYAML("bash", "mytool", "mytool"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if e := rt.Live.Entries[0]; e.Value != tool || e.Name != "mytool" || e.Source != LiveSourceDeny {
		t.Errorf("entry %+v, want the file with Name mytool from the deny", e)
	}
	if slices.Contains(rt.Contract.Exec.Deny, "mytool") != true {
		t.Error("the table's contract is no longer the contract as written")
	}
}

// TestFenceExecDenyOfAToolRefused: an exec.deny entry that refuses a whole tool (python3 refuses python3.0 and the rest) is not
// taken out by a fence, which holds one name and one file.
func TestFenceExecDenyOfAToolRefused(t *testing.T) {
	h := fenceHost(t)
	h.link("python3", h.py)
	h.fenceRefused(t, fenceYAML("bash", "python3", "python3"), "would take out exec.deny", "refuses every program of its tool", "python3.0", "more")
}

// TestFenceStorePathWordsTrue: a store path written by hand draws the fence's own warning, never the exec.allow one that
// advises a path the fence refuses; a name draws none.
func TestFenceStorePathWordsTrue(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	_, ds := h.fenceHolds(t, fenceYAML("bash", "", jq), jq, jq)
	var got []Diagnostic
	for _, d := range ds {
		if d.Code == CodeStorePath {
			got = append(got, d)
		}
	}
	if len(got) != 1 || !strings.Contains(got[0].Message, "live.fence.exec") || !strings.Contains(got[0].Message, "a lift grants the old build") ||
		strings.Contains(got[0].Message+got[0].Fix, "/run/current-system/sw/bin") || !strings.Contains(got[0].Fix, "write the program's name") {
		t.Errorf("store-path warnings %+v", got)
	}
}

// TestFenceDenyTakeOutDerivesNothingElse: a fence entry that takes an exec.deny entry out does not take it from another
// entry's wrapper walk: the dash build aws's script starts stays out (exec.deny [dash] speaks for it) although the fence
// holds another dash and took the deny out for that one alone.
func TestFenceDenyTakeOutDerivesNothingElse(t *testing.T) {
	h := fenceHost(t)
	fenced := h.file("p6f3x5p2h0xk3xq3qk5jv7vd0c2lzmhb-dash-0.5.12/bin/dash", string(elf64("", 2)))
	other := h.file("q7g4y6q3i1yl4yr4rl6kw8we1d3mandc-dash-0.5.13/bin/dash", string(elf64("", 2)))
	target := h.file("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31/bin/.aws-wrapped", "#!"+other+"\necho aws\n")
	h.link("aws", h.makeWrapper("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31", "aws", "exec -a \"$0\" \""+target+"\"  \"$@\"\n"))
	// The control, with no fence: the deny keeps the other dash out of aws.
	rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nexec:\n  allow: [bash, aws]\n  deny: [dash]\n")
	if _, ok := derivedRule(rt, other); ok {
		t.Fatalf("exec.deny [dash] did not keep dash out of aws without a fence:\n%s", render(ds))
	}
	// With the fence holding one dash (a store path, the form every build compiles), the deny is out for that file alone.
	rt, ds, err := h.fenceCompile(fenceYAML("bash, aws", "dash", fenced))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if e := rt.Live.Entries[0]; e.Name != "dash" || e.Source != LiveSourceDeny {
		t.Fatalf("entry %+v, want the deny taken out by name", e)
	}
	if r, ok := derivedRule(rt, other); ok {
		t.Errorf("the other dash was derived once the fence took the deny out: %+v\n%s", r, render(ds))
	}
	if _, ok := derivedRule(rt, target); ok {
		t.Errorf("aws's target was derived without its interpreter:\n%s", render(ds))
	}
}

// TestFenceWalkOrderKeepsContractRule: a file both a contract entry's wrapper and a fence entry's reach stays the
// contract's rule, so it is never a fence image that refuses a contract program.
func TestFenceWalkOrderKeepsContractRule(t *testing.T) {
	h := fenceHost(t)
	py := h.py
	pyOther := h.file("ffff0000ffff0000ffff0000ffff0000-python3-3.13/bin/python3.13", string(elf64("", 2)))
	h.link("python", pyOther)
	target := h.file("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31/bin/.aws-wrapped", "#!"+py+"\nimport awscli\n")
	h.link("aws", h.makeWrapper("kr3c4aa0vjwzav5dx79b0g0rfv85kyxy-awscli2-2.36.31", "aws", "exec -a \"$0\" \""+target+"\"  \"$@\"\n"))
	toolTarget := h.file("zxkv9s0c3z3sv4qk3d0sr0tqzjv1y5w4-tool-1/bin/.tool-wrapped", "#!"+py+"\nprint(1)\n")
	h.link("tool", h.makeWrapper("zxkv9s0c3z3sv4qk3d0sr0tqzjv1y5w4-tool-1", "tool", "exec -a \"$0\" \""+toolTarget+"\"  \"$@\"\n"))
	rt, ds, err := h.fenceCompile(fenceYAML("bash, python, aws", "", "tool"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	r, ok := derivedRule(rt, py)
	if !ok || r.Fence || r.FenceEntry != "" || r.Derived == nil || r.Derived.Entry != "aws" {
		t.Errorf("python3.14: %+v (found %v), want the rule derived from aws, not a fence image", r, ok)
	}
	if e := rt.Live.Entries[0]; slices.Contains(e.Images, py) || !slices.Contains(e.Images, toolTarget) {
		t.Errorf("fence images %v, want the tool's target and not the python aws derived", e.Images)
	}
}

// TestFenceExecAgentMayBeRootRefused: where "only root changes it" means nothing (the agent may run as root, or tego
// is not in the initial user namespace) a name or link entry is refused, and a store path written whole is not.
func TestFenceExecAgentMayBeRootRefused(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	restore := UseHookFacts(syscall.Stat, func() bool { return false })
	h.fenceRefused(t, fenceYAML("bash", "", "jq"), "goes through links that only root can change", "initial user namespace")
	h.fenceRefused(t, fenceYAML("bash", "", filepath.Join(h.sys, "jq")), "goes through links that only root can change")
	h.fenceHolds(t, fenceYAML("bash", "", jq), jq, jq)
	restore()
	t.Cleanup(UseHookFacts(syscall.Stat, func() bool { return true }))
	yaml := strings.Replace(fenceYAML("bash", "", "jq"), "tier: cgroup", "tier: cgroup\nsetuid: true", 1)
	h.fenceRefused(t, yaml, "goes through links that only root can change", "setuid: true")
}

// TestFenceStorePathWrapperIsNotFollowedWhereTheAgentMayBeRoot: a store path written whole that is a wrapper has what it
// starts followed and fenced with it, unless the agent may run as root (setuid: true), where a root-only chain means
// nothing: the program is held and its target is not derived, and the note says so (condition 5, at the walk).
func TestFenceStorePathWrapperIsNotFollowedWhereTheAgentMayBeRoot(t *testing.T) {
	h := fenceHost(t)
	script, target := h.gh()
	rt, _ := h.fenceHolds(t, fenceYAML("bash", "", script), script, script)
	if e := rt.Live.Entries[0]; !slices.Contains(e.Images, target) {
		t.Fatalf("control: images %v, want the wrapper's target %s", e.Images, target)
	}
	yaml := strings.Replace(fenceYAML("bash", "", script), "tier: cgroup", "tier: cgroup\nsetuid: true", 1)
	rt, ds := h.fenceHolds(t, yaml, script, script)
	if e := rt.Live.Entries[0]; slices.Contains(e.Images, target) {
		t.Errorf("images %v hold the target %s although the agent may run as root", e.Images, target)
	}
	if _, ok := derivedRule(rt, target); ok {
		t.Errorf("the target %s was derived although the agent may run as root", target)
	}
	if !hasLiveCode(ds, CodeWrapper, SeverityWarning, "what its program starts is not followed", "the agent may run as root") {
		t.Errorf("no note that the walk was not followed:\n%s", render(ds))
	}
}

// fenceOffGolden renders what a fence.exec entry of each shape compiles to with no Nix store on the machine.
func fenceOffGolden(t *testing.T) string {
	t.Helper()
	f := liveFixture(t)
	prev := wrapperStore
	t.Cleanup(func() { wrapperStore = prev })
	wrapperStore = filepath.Join(f.root, "no-nix", "store")
	mustSymlink(t, "static-tool", filepath.Join(f.bin, "st-link"))
	var out strings.Builder
	for _, tc := range []struct{ name, entry string }{
		{"path", filepath.Join(f.bin, "env")},
		{"link", filepath.Join(f.bin, "st-link")},
		{"name", "env"},
		{"name-not-on-path", "no-such-tool"},
		{"name-found-on-path", "static-tool"},
	} {
		out.WriteString("== " + tc.name + "\n")
		rt, ds, err := Compile(f.load(liveContract(f, "live:\n  mode: adjustable\n  fence:\n    exec: ["+tc.entry+"]\n")), f.machine, f.opts()...)
		out.WriteString(render(ds))
		if err == nil {
			out.WriteString("accepted:")
			for _, e := range rt.Live.Entries {
				out.WriteString(" value=" + e.Value + " raw=" + e.Raw + " name=" + e.Name + " source=" + e.Source)
			}
			out.WriteString("\n")
			for _, r := range rt.Exec {
				if r.Fence {
					out.WriteString("fence rule " + r.Path + "\n")
				}
			}
		}
	}
	return strings.ReplaceAll(out.String(), f.root, "<root>")
}

// TestFenceExecOffStoreUnchanged: with no Nix store a fence.exec entry that is a path, a link, a name, or a name not on
// PATH compiles to byte-for-byte what it compiled to before names were accepted on a store (the review's condition 8).
func TestFenceExecOffStoreUnchanged(t *testing.T) {
	got := fenceOffGolden(t)
	file := filepath.Join("testdata", "fence_off_store_golden")
	if *updateFenceOffStore {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("off-store fence output changed:\n%s", firstDiff(string(want), got))
	}
}

// fenceOffDenyYAML is a deny-list contract with exec.deny and one fence.exec entry.
func fenceOffDenyYAML(deny, entry string) string {
	return "version: 0\nname: fence\ncommand: [static-tool]\ntier: cgroup\nexec:\n  deny: [" + deny + "]\n" +
		"env: {pass: [PATH, HOME]}\nlive:\n  mode: adjustable\n  fence:\n    exec: [" + entry + "]\n"
}

// fenceOffDenyGolden renders what a fence.exec entry that is a path compiles to with no Nix store when the contract
// denies the entry's name: a tool with other names (python3.12), a name no tool covers more of, the same entries when
// the contract does not deny them (the advice differs), and the entry in an allow list.
func fenceOffDenyGolden(t *testing.T) string {
	t.Helper()
	f := liveFixture(t)
	prev := wrapperStore
	t.Cleanup(func() { wrapperStore = prev })
	wrapperStore = filepath.Join(f.root, "no-nix", "store")
	py := filepath.Join(f.bin, "python3.12")
	f.file(py, "x", 0o755)
	var out strings.Builder
	for _, tc := range []struct{ name, yaml string }{
		{"deny-of-a-tool", fenceOffDenyYAML("python3.12", py)},
		{"deny-of-one-name", fenceOffDenyYAML("static-tool", filepath.Join(f.bin, "static-tool"))},
		{"not-denied-a-tool", fenceOffDenyYAML("other-tool", py)},
		{"not-denied-one-name", fenceOffDenyYAML("other-tool", filepath.Join(f.bin, "env"))},
		{"allow-list", "version: 0\nname: fence\ncommand: [static-tool]\ntier: cgroup\nexec:\n  allow: [static-tool]\nenv: {pass: [PATH, HOME]}\n" +
			"live:\n  mode: adjustable\n  fence:\n    exec: [" + py + "]\n"},
	} {
		out.WriteString("== " + tc.name + "\n")
		rt, ds, err := Compile(f.load(tc.yaml), f.machine, f.opts()...)
		for _, d := range ds {
			if d.Severity == SeverityError {
				out.WriteString(render([]Diagnostic{d}))
			}
		}
		if err == nil {
			out.WriteString("accepted:")
			for _, e := range rt.Live.Entries {
				out.WriteString(" value=" + e.Value + " name=" + e.Name + " source=" + e.Source)
			}
			out.WriteString("\n")
		}
	}
	return strings.ReplaceAll(out.String(), f.root, "<root>")
}

// TestFenceExecOffStoreDenyOfAToolRefused: with no Nix store, a fence entry that is a path of one program of a tool does
// not take out the exec.deny entry that refuses the whole tool: the live layer holds one name and one file. The same
// refusal as on a store, whose words the golden pins.
func TestFenceExecOffStoreDenyOfAToolRefused(t *testing.T) {
	got := fenceOffDenyGolden(t)
	file := filepath.Join("testdata", "fence_off_store_deny_golden")
	if *updateFenceOffStoreDeny {
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != got {
		t.Errorf("off-store deny output changed:\n%s", firstDiff(string(want), got))
	}
	if !strings.Contains(got, "would take out exec.deny") || !strings.Contains(got, "accepted: value=<root>/bin/static-tool name=static-tool source=deny") {
		t.Errorf("the golden lost the refusal or the control:\n%s", got)
	}
}

// TestFenceExecNeedsAStoreForNames: the same contract with a Nix store present accepts a name that the golden above
// refuses, so the golden is not vacuous.
func TestFenceExecNeedsAStoreForNames(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	h.fenceHolds(t, fenceYAML("bash", "", "jq"), "jq", jq)
	prev := wrapperStore
	t.Cleanup(func() { wrapperStore = prev })
	wrapperStore = filepath.Join(h.f.root, "no-nix", "store")
	rt, ds, err := h.fenceCompile(fenceYAML("bash", "", "jq"))
	if err == nil || rt != nil || !hasLiveCode(ds, CodeLiveFenceEntry, SeverityError, "is not an absolute program path") {
		t.Fatalf("with no store a name is accepted:\n%s", render(ds))
	}
}

// TestFenceLiftKeyIsTheHeldValue: a lift, a grant and a restore name the entry by the file the fence holds. Nothing
// reads the entry as written (LiveEntry.Raw is for compile's own findings), so a name that leads to another build at
// the next run is never lifted for it.
func TestFenceLiftKeyIsTheHeldValue(t *testing.T) {
	h := fenceHost(t)
	jq := h.jq()
	rt, ds, err := h.fenceCompile(fenceYAML("bash", "", "jq"))
	if err != nil {
		t.Fatalf("compile: %v\n%s", err, render(ds))
	}
	if _, ok := rt.Live.Entry(LiveKindExec, "jq"); ok {
		t.Error("the fence's entry is found by the name as written")
	}
	if _, ok := rt.Live.Entry(LiveKindExec, jq); !ok {
		t.Error("the fence's entry is not found by the file it holds")
	}
	if _, ok := rt.Live.For(Action{Kind: ActionExec, Path: "jq"}); ok {
		t.Error("an exec of a program called jq is the fence's, by name")
	}
	if _, ok := rt.Live.For(Action{Kind: ActionExec, Path: jq}); !ok {
		t.Error("an exec of the held file is not the fence's")
	}
	if rt.Live.SHA256 != liveDigest([]LiveEntry{{Kind: LiveKindExec, Value: jq, Source: LiveSourceNew}}) {
		t.Error("the fence's digest carries more than the held value")
	}
}
