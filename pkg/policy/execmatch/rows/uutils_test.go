// SPDX-License-Identifier: AGPL-3.0-only

package rows

import (
	"maps"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// The Rust core tools decided by every name a start could run under (ADR 0174 D17; uutils.go). Facts below are the ones
// the supervisor reads of a start: the pathname as passed, the walked file's name, its identity and link count, argv.

var (
	// uuID is the identity of the recognised file; other is a copy a user made (a different inode).
	uuID  = execmatch.ID{Dev: 1, Ino: 100}
	other = execmatch.ID{Dev: 1, Ino: 200}
)

// ubuntuNames are the 114 names rust-coreutils 0.2.2 links in /usr/lib/cargo/bin/coreutils (every key but the five its
// map has no link for, plus relpath) and the dispatcher's own name in /usr/bin.
func ubuntuNames() []string {
	var out []string
	for _, k := range uutilsKeys {
		if !slices.Contains([]string{"b3sum", "hostname", "kill", "more", "uptime"}, k) {
			out = append(out, k)
		}
	}
	return append(out, "relpath", "coreutils")
}

// nixNames are what the no-prefix package's bin/ holds: the file and one symlink per tool.
func nixNames() []string { return append(slices.Clone(uutilsKeys), "coreutils") }

// uutilsIndex is an index over entries with the file recognised under uuID; Ubuntu's build (checked) is 26.04's 0.10.0,
// a build whose reading of a script's name was read.
func uutilsIndex(t testing.TB, checked bool, names []string, entries ...string) *execmatch.Index {
	t.Helper()
	build := ""
	if checked {
		build = "0.10.0"
	}
	return uutilsIndexOf(t, execmatch.UutilsFile{Checked: checked, Build: build, Names: names}, entries...)
}

// uutilsIndexOf is an index over entries with the file f recognised under uuID.
func uutilsIndexOf(t testing.TB, f execmatch.UutilsFile, entries ...string) *execmatch.Index {
	t.Helper()
	var ps []*execmatch.Pattern
	for _, e := range entries {
		list, body, _ := strings.Cut(e, ": ")
		l := map[string]execmatch.List{"allow": execmatch.ListAllow, "deny": execmatch.ListDeny, "ask": execmatch.ListAsk}[list]
		p, err := execmatch.Parse(body, l, Builtin())
		if err != nil {
			t.Fatalf("Parse(%q): %v", body, err)
		}
		ps = append(ps, p)
	}
	return execmatch.NewIndex(Builtin(), ps, execmatch.IndexOptions{Uutils: map[execmatch.ID]execmatch.UutilsFile{uuID: f}})
}

// uuStart is a start of the recognised file: requested pathname, walked name, argv. The run's facts say hard links are
// protected, as on Ubuntu 25.10 and NixOS.
func uuStart(requested, image string, argv ...string) execmatch.Facts {
	f := facts(requested, image, argv...)
	f.ID, f.HasID, f.Links = uuID, true, 115
	f.HardlinksProtected = true
	return f
}

// verdict is a result as "none" or "refused <rule>".
func verdict(r execmatch.Result) string {
	if r.Outcome == execmatch.OutcomeNone {
		return "none"
	}
	return decided(r)
}

// TestUutilsResolve: what a program name picks, read with deny: cat on a file no narrowing applies to. A name that picks
// another tool is admitted (none); one that picks cat, or none the file is known to hold, is refused.
func TestUutilsResolve(t *testing.T) {
	ix := uutilsIndex(t, false, nixNames(), "deny: cat")
	for _, c := range []struct {
		name string
		want string // "tool" (picks a tool that is not cat), "refused" (cat, or picks none)
	}{
		{"ls", "tool"}, {"uutils-ls", "tool"}, {"uu_rm", "tool"}, {"rm.x", "tool"}, {"rm.", "tool"},
		{"rm/.", "tool"}, {"é-rm", "tool"}, {"sha3-256sum", "tool"}, {"[", "tool"}, {"x-sha3-256sum", "tool"}, {"dir", "tool"},
		{"x-dircolors", "tool"},
		{"cat", "refused"}, {"uutils-cat", "refused"},
		{"farm", "refused"}, {"xls", "refused"}, {"alarm", "refused"}, {"..rm", "refused"}, {"érm", "refused"}, {"x/", "refused"},
		{"x.y_rm", "refused"}, {"relpath", "refused"}, {"3", "refused"}, {"z", "refused"}, {"-rm", "tool"}, {".rm", "tool"},
		{"", "refused"}, {"..", "refused"}, {"rm\xff", "refused"}, {"xsha3-256sum", "refused"},
	} {
		f := uuStart("./"+c.name, "coreutils", c.name, "-l")
		if c.name == "" || c.name == ".." {
			f = uuStart(c.name, "coreutils", c.name, "-l")
		}
		got := "tool"
		if r := ix.Decide(&f); r.Outcome == execmatch.OutcomeRefused {
			got = "refused"
		}
		// A name no file of ours holds (b3sum, hashsum) is outside L: unresolved.
		if got != c.want {
			t.Errorf("name %q: %s, want %s", c.name, got, c.want)
		}
	}
	// A key no root link holds (Ubuntu links neither b3sum nor hostname) is outside L: unresolved.
	ubuntu := uutilsIndex(t, false, ubuntuNames(), "deny: cat")
	for _, name := range []string{"b3sum", "hostname", "uptime"} {
		f := uuStart("./"+name, "coreutils", name, "-l")
		if r := ubuntu.Decide(&f); r.Outcome != execmatch.OutcomeRefused {
			t.Errorf("%s with no link of it: %s, want refused", name, verdict(r))
		}
	}
	for _, name := range []string{"coreutils", "uutils-coreutils", "myutils", "xbox", "box", "utils"} {
		f := uuStart("/x/"+name, "coreutils", name, "ls", "-l")
		if r := ix.Decide(&f); r.Outcome != execmatch.OutcomeNone {
			t.Errorf("%s ls: %s, want none (the tool argv[1] names)", name, decided(r))
		}
		f = uuStart("/x/"+name, "coreutils", name, "cat", "x")
		if r := ix.Decide(&f); verdict(r) != "refused exec.deny[cat]" {
			t.Errorf("%s cat: %s, want refused", name, verdict(r))
		}
		f = uuStart("/x/"+name, "coreutils", name, "--coreutils-prog=cat", "x")
		if r := ix.Decide(&f); verdict(r) != "refused exec.deny[cat]" {
			t.Errorf("%s --coreutils-prog=cat: %s, want refused", name, verdict(r))
		}
	}
}

// TestUutilsKeysHaveNoSeparator holds the table of keys to what the resolve rule's soundness rests on: a key with a byte
// outside a-z and 0-9 is `[` or one of 0.2.2's four sha3-*sum names, and no key is a suffix of another one that
// follows a separator in it (so the longest key a name ends with is the one every version runs). A key that breaks
// either must be argued in the table's comment before this test is changed. Proven able to fail by
// TestUutilsKeyGuardCanFail.
func TestUutilsKeysHaveNoSeparator(t *testing.T) {
	if bad := keyGuardFindings(uutilsKeys); len(bad) > 0 {
		t.Errorf("keys outside the proof: %v", bad)
	}
}

// keyGuardFindings are the keys of keys that break the soundness conditions above.
func keyGuardFindings(keys []string) []string {
	allowed := map[string]bool{"[": true, "sha3-224sum": true, "sha3-256sum": true, "sha3-384sum": true, "sha3-512sum": true}
	var bad []string
	for _, k := range keys {
		if strings.IndexFunc(k, func(r rune) bool { return !('a' <= r && r <= 'z' || '0' <= r && r <= '9') }) >= 0 && !allowed[k] {
			bad = append(bad, k)
		}
	}
	for _, long := range keys {
		for i := 1; i < len(long); i++ {
			if !('a' <= long[i-1] && long[i-1] <= 'z' || '0' <= long[i-1] && long[i-1] <= '9') && slices.Contains(keys, long[i:]) {
				bad = append(bad, long+" ends with the key "+long[i:])
			}
		}
	}
	return bad
}

func TestUutilsKeyGuardCanFail(t *testing.T) {
	if len(keyGuardFindings(append(slices.Clone(uutilsKeys), "uu-rm"))) == 0 {
		t.Error("a key with a hyphen passed the guard")
	}
	if len(keyGuardFindings(append(slices.Clone(uutilsKeys), "x_sha3-256sum", "256sum"))) == 0 {
		t.Error("a key that follows a separator inside another key passed the guard")
	}
	if len(keyGuardFindings(uutilsKeys)) != 0 {
		t.Error("the table itself is outside the proof")
	}
}

// TestUutilsKeysCoverTheBuildsRead: every name the Ubuntu packages link and every name already in the applet list is a key.
func TestUutilsKeysCoverTheBuildsRead(t *testing.T) {
	for _, n := range append(slices.Clone(uutilsApplets), uutilsLinkNames...) {
		if n != "relpath" && !slices.Contains(uutilsKeys, n) { // relpath is a link of Ubuntu's, no key
			t.Errorf("%q is an applet or link name but no key", n)
		}
	}
	if slices.Contains(uutilsKeys, "relpath") {
		t.Error("relpath is no key of any build read")
	}
	if len(uutilsKeys) != 118 {
		t.Errorf("%d keys, want 118 (0.2.2's map, which holds the keys of the other builds read)", len(uutilsKeys))
	}
}

// TestUutilsUbuntuBuildIsReadByEveryName: Ubuntu's build (0.2.2 on 25.10, 0.10.0 on 26.04) under deny: rm. A start is
// decided by every name it could run under, AT_EXECFN's, argv[0]'s and the walked link's, whatever the build checks of
// them: a name that picks rm, or picks no tool, refuses; a start whose every name picks a tool other than rm is admitted.
// The facts are the ones the supervisor reads of a start there: the walked link is /usr/lib/cargo/bin/coreutils/ls.
func TestUutilsUbuntuBuildIsReadByEveryName(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	desc := func(f execmatch.Facts, mut func(*execmatch.Facts)) execmatch.Facts { mut(&f); return f }
	plain := uuStart("/usr/bin/ls", "ls", "ls", "-l")
	for _, c := range []struct {
		name  string
		facts execmatch.Facts
		want  string
	}{
		{"plain ls", plain, "none"},
		{"ls by its folder's own link", uuStart("/usr/lib/cargo/bin/coreutils/ls", "ls", "/usr/lib/cargo/bin/coreutils/ls", "-l"), "none"},
		{"coreutils ls", uuStart("/usr/bin/coreutils", "coreutils", "coreutils", "ls"), "none"},
		{"coreutils rm", uuStart("/usr/bin/coreutils", "coreutils", "coreutils", "rm", "x"), "refused exec.deny[rm]"},
		// another tool by argv[0]: both names pick a tool, neither is rm
		{"exec -a cat of ls", uuStart("/usr/bin/ls", "ls", "cat", "f"), "none"},
		{"exec -a dir of ls", uuStart("/usr/bin/ls", "ls", "dir", "f"), "none"},
		// relpath is no key of any build: it runs argv[1]'s tool in 0.2.2 and nothing in 0.10.0, and a build that reads a
		// link's text could run any tool, so it is read as every ruled tool (the design's reading), not as a dispatcher.
		{"relpath echo", uuStart("/usr/lib/cargo/bin/coreutils/relpath", "relpath", "relpath", "echo", "hi"), "refused exec.deny[rm]"},
		{"relpath rm", uuStart("/usr/lib/cargo/bin/coreutils/relpath", "relpath", "relpath", "rm", "x"), "refused exec.deny[rm]"},
		// no pathname read (TestUutilsStartByDescriptorOrUnderProc has the starts by descriptor, whose filename is read)
		{"no pathname read, argv0 foo", desc(uuStart("", "ls", "foo", "-l"), func(f *execmatch.Facts) { f.Path, f.Requested = "", "" }), "refused exec.deny[rm]"},
		{"no pathname read, argv0 ls", desc(uuStart("", "ls", "ls", "-l"), func(f *execmatch.Facts) { f.Path, f.Requested = "", "" }), "refused exec.deny[rm]"},
		// argv[0] picks no tool (0.2.2 runs argv[1]'s) or rm itself after a separator or with an extension
		{"exec -a foo of ls", uuStart("/usr/bin/ls", "ls", "foo", "-l"), "refused exec.deny[rm]"},
		{"exec -a farm of ls, argv1 rm", uuStart("/usr/bin/ls", "ls", "farm", "rm", "-rf", "t"), "refused exec.deny[rm]"},
		{"exec -a zz of ls, argv1 rm", uuStart("/usr/bin/ls", "ls", "zz", "rm", "-rf", "t"), "refused exec.deny[rm]"},
		{"exec -a x-rm of ls", uuStart("/usr/bin/ls", "ls", "x-rm", "-rf", "t"), "refused exec.deny[rm]"},
		{"exec -a rm.x of ls", uuStart("/usr/bin/ls", "ls", "rm.x", "-rf", "t"), "refused exec.deny[rm]"},
		{"empty argv0 of ls, argv1 rm", uuStart("/usr/bin/ls", "ls", "", "rm", "-rf", "t"), "refused exec.deny[rm]"},
		// AT_EXECFN picks rm or no tool (0.10.0 takes it when its last component is not argv[0]'s)
		{"link farm to ls, argv0 ls", uuStart("./src/w/farm", "ls", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"link rm.x to ls, argv0 ls", uuStart("./src/w/rm.x", "ls", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"link x-rm to ls, argv0 ls", uuStart("./src/w/x-rm", "ls", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"link xbox to ls, argv0 ls, argv1 rm", uuStart("./src/w/xbox", "ls", "ls", "rm", "-r", "t"), "refused exec.deny[rm]"},
		{"link farm to ls, empty argv0", uuStart("./src/w/farm", "ls", "", "-r", "t"), "refused exec.deny[rm]"},
		// the walked link's own name: a start of the rm link under ls's names
		{"walked rm, requested and argv0 ls", uuStart("/usr/bin/ls", "rm", "ls", "-r", "t"), "refused exec.deny[rm]"},
		// A deleted link, Requested 3, argv0 "ls (deleted)", argv1 rm: read as every ruled tool.
		{"deleted ls, argv0 'ls (deleted)', argv1 rm", desc(uuStart("/dev/fd/3", "ls", "ls (deleted)", "rm", "-r", "x"),
			func(f *execmatch.Facts) { f.Requested, f.ImageDeleted = "3", true }), "refused exec.deny[rm]"},
		{"argv0 'ls (deleted)' of the walked ls", uuStart("/usr/bin/ls", "ls", "ls (deleted)", "rm", "-rf", "t"), "refused exec.deny[rm]"},
		{"argv0 'x (deleted)' of the walked ls", uuStart("/usr/bin/ls", "ls", "x (deleted)", "-l"), "refused exec.deny[rm]"},
		{"/proc/<pid>/exe of a deleted sleep", desc(uuStart("/proc/1234/exe", "sleep", "sleep (deleted)", "rm", "-r", "x"),
			func(f *execmatch.Facts) { f.Requested, f.ImageDeleted = "exe", true }), "refused exec.deny[rm]"},
		{"deleted ls by its name", desc(plain, func(f *execmatch.Facts) { f.ImageDeleted = true }), "none"},
	} {
		if got := verdict(ix.Decide(&c.facts)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if !ix.Guarded(&c.facts) {
			t.Errorf("%s: not guarded", c.name)
		}
	}
}

// TestUutilsUnlinkedKeyIsHeld: Ubuntu's file holds kill, hostname, more, uptime and b3sum with no link of their own (0.2.2's
// map). A deny of one of them reads the file as holding it: a start whose names pick no tool is refused under it, one whose
// names pick another tool runs, and every start of the file is guarded.
func TestUutilsUnlinkedKeyIsHeld(t *testing.T) {
	for _, tool := range []string{"kill", "hostname", "b3sum"} {
		ix := uutilsIndex(t, true, ubuntuNames(), "deny: "+tool)
		rule := "refused exec.deny[" + tool + "]"
		for _, c := range []struct {
			name  string
			facts execmatch.Facts
			want  string
		}{
			{"plain ls", uuStart("/usr/bin/ls", "ls", "ls", "-l"), "none"},
			{"exec -a cat of ls", uuStart("/usr/bin/ls", "ls", "cat", "f"), "none"},
			{"exec -a zz of ls, argv1 the tool", uuStart("/usr/bin/ls", "ls", "zz", tool, "1"), rule},
			{"exec -a the tool of ls", uuStart("/usr/bin/ls", "ls", tool, "1"), rule},
			{"link xbox to ls, argv1 the tool", uuStart("./src/w/xbox", "ls", "ls", tool, "1"), rule},
			{"link x" + tool + " to ls", uuStart("./src/w/x"+tool, "ls", "ls", "1"), rule},
			{"coreutils and the tool", uuStart("/usr/bin/coreutils", "coreutils", "coreutils", tool, "1"), rule},
		} {
			if got := verdict(ix.Decide(&c.facts)); got != c.want {
				t.Errorf("deny %s, %s: %s, want %s", tool, c.name, got, c.want)
			}
			if !ix.Guarded(&c.facts) {
				t.Errorf("deny %s, %s: not guarded", tool, c.name)
			}
		}
	}
}

// TestUutilsStartByDescriptorOrUnderProc: AT_EXECFN of a start by descriptor (fexecve, execveat of an empty path) is
// /dev/fd/<n>, and of a start through /proc/self/fd/<n> or /proc/<pid>/exe a name under /proc/. No build takes a tool from
// either: 0.2.2 reads argv[0], 0.10.0 and 0.12.0 read argv[0] under /proc/ and exit on /dev/fd/<n> (its stem is digits,
// which no key ends with), and 0.13.0 and main read argv[0] for both. So such a start is decided by argv[0], and on
// Ubuntu's build by the walked link too; /dev/fd/<n>/<path>, an execveat of a relative path, is still read by its stem,
// which 0.10.0 takes. A start whose pathname was not read (Filename and Path empty) still picks no tool.
func TestUutilsStartByDescriptorOrUnderProc(t *testing.T) {
	byFD := func(filename, path, walked string, argv ...string) execmatch.Facts {
		f := uuStart(path, walked, argv...)
		f.Filename, f.Requested = filename, ""
		if path != "" {
			f.Requested = path
		}
		return f
	}
	checked := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	unchecked := uutilsIndex(t, false, nixNames(), "deny: rm")
	script := env(byFD("/dev/fd/3", "", "build.py", "build.py", "out"))
	for _, c := range []struct {
		name  string
		ix    *execmatch.Index
		facts execmatch.Facts
		want  string
	}{
		{"fexecve of ls, argv0 ls", checked, byFD("/dev/fd/3", "", "ls", "ls", "-l"), "none"},
		{"fexecve of ls, argv0 foo", checked, byFD("/dev/fd/3", "", "ls", "foo", "-l"), "refused exec.deny[rm]"},
		{"fexecve of ls, empty argv0", checked, byFD("/dev/fd/3", "", "ls", "", "rm", "x"), "refused exec.deny[rm]"},
		{"fexecve of the rm link, argv0 ls", checked, byFD("/dev/fd/3", "", "rm", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"/proc/self/fd/3, argv0 ls", checked, uuStart("/proc/self/fd/3", "ls", "ls", "-l"), "none"},
		{"/proc/self/exe, argv0 ls", checked, uuStart("/proc/self/exe", "ls", "ls", "-l"), "none"},
		{"/proc/self/fd/3, argv0 rm", checked, uuStart("/proc/self/fd/3", "ls", "rm", "-r", "t"), "refused exec.deny[rm]"},
		{"execveat of farm relative to a descriptor, argv0 ls", checked, byFD("/dev/fd/3/farm", "farm", "ls", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"execveat of ls relative to a descriptor, argv0 ls", checked, byFD("/dev/fd/3/ls", "ls", "ls", "ls", "-l"), "none"},
		{"a #!/usr/bin/env script by descriptor", checked, script, "none"},
		{"no pathname read, argv0 ls", checked, byFD("", "", "ls", "ls", "-l"), "refused exec.deny[rm]"},
		{"NixOS fexecve, argv0 ls", unchecked, byFD("/dev/fd/3", "", "coreutils", "ls", "-l"), "none"},
		{"NixOS fexecve, argv0 x", unchecked, byFD("/dev/fd/3", "", "coreutils", "x", "-r"), "refused exec.deny[rm]"},
		{"NixOS /proc/self/fd/3, argv0 ls", unchecked, uuStart("/proc/self/fd/3", "coreutils", "ls", "-l"), "none"},
		{"NixOS execveat of x relative to a descriptor", unchecked, byFD("/dev/fd/3/x", "x", "coreutils", "ls", "-l"), "refused exec.deny[rm]"},
	} {
		if got := verdict(c.ix.Decide(&c.facts)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if !c.ix.Guarded(&c.facts) {
			t.Errorf("%s: not guarded", c.name)
		}
	}
}

// env is the interpreter stage of a #!/usr/bin/env script: Ubuntu's /usr/bin/env is a link of the recognised file.
func env(f execmatch.Facts) execmatch.Facts {
	f.Form = execmatch.FormScript
	f.Interp = []execmatch.Stage{{Path: "/usr/bin/env", Arg: "python3", Image: "env", ID: uuID, HasID: true, Links: 115}}
	f.ID, f.HasID, f.Links, f.Image = execmatch.ID{}, false, 1, "build.py"
	return f
}

// TestUutilsScriptsThroughEnv: a #!/usr/bin/env script under deny: [rm]. Its interpreter runs under the #! path (env) and,
// on Ubuntu's 0.10.0 when it cannot open the script, under the script's own name by the longest key that name ends with,
// exiting on a name that ends with none. So on Ubuntu's build a script whose name ends with no key runs (guarded), and one
// whose name ends with rm is refused; a build without the check reads the script's name as any other name, which picks no
// tool there.
func TestUutilsScriptsThroughEnv(t *testing.T) {
	script := env(uuStart("./build.py", "build.py", "./build.py", "out"))
	checked := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	if got := verdict(checked.Decide(&script)); got != "none" {
		t.Errorf("checked build: %s, want none", got)
	}
	if !checked.Guarded(&script) {
		t.Error("an env script of a file that holds rm is not guarded")
	}
	unchecked := uutilsIndex(t, false, nixNames(), "deny: rm")
	if got := verdict(unchecked.Decide(&script)); got != "refused exec.deny[rm]" {
		t.Errorf("build without the check: %s, want refused (the script's name picks no tool)", got)
	}
	deleted := env(uuStart("./build.py", "build.py", "./build.py", "out"))
	deleted.Interp[0].Deleted = true
	if got := verdict(checked.Decide(&deleted)); got != "none" {
		t.Errorf("checked build, deleted interpreter: %s, want none (the names are the same)", got)
	}
	for _, name := range []string{"rm.py", "rm", "farm", "xrm.sh", "x-rm"} {
		named := env(uuStart("./"+name, name, "./"+name, "out"))
		if got := verdict(checked.Decide(&named)); got != "refused exec.deny[rm]" {
			t.Errorf("script %s through env on the checked build: %s, want refused (0.10.0 may run rm by that name)", name, got)
		}
	}
	// the #! path itself picks the tool: a link of the file under a name that picks no tool is read as every ruled tool
	odd := env(uuStart("./build.py", "build.py", "./build.py", "out"))
	odd.Interp[0].Path = "/w/farm"
	if got := verdict(checked.Decide(&odd)); got != "refused exec.deny[rm]" {
		t.Errorf("#!/w/farm on the checked build: %s, want refused", got)
	}
}

// TestUutilsScriptNameRuleIsTiedToABuildRead: the suffix reading of a #! script's own name holds only for the versions of
// Ubuntu's build it was read from (0.2.2, 0.10.0, 0.12.0), named by the file's package note. Ubuntu's build of another
// version, 0.13.0 here (which reads a link's text for a name that picks no tool), or of a version not known, reads the
// script's name by the full rule, as every other name: a script named build.py is then refused under deny: [rm].
func TestUutilsScriptNameRuleIsTiedToABuildRead(t *testing.T) {
	script := env(uuStart("./build.py", "build.py", "./build.py", "out"))
	for _, c := range []struct {
		build string
		want  string
	}{
		{"0.2.2", "none"}, {"0.10.0", "none"}, {"0.12.0", "none"},
		{"0.13.0", "refused exec.deny[rm]"}, {"0.10.1", "refused exec.deny[rm]"}, {"", "refused exec.deny[rm]"},
	} {
		ix := uutilsIndexOf(t, execmatch.UutilsFile{Checked: true, Build: c.build, Names: ubuntuNames()}, "deny: rm")
		f := script
		if got := verdict(ix.Decide(&f)); got != c.want {
			t.Errorf("Ubuntu's build %q, a #!/usr/bin/env script build.py: %s, want %s", c.build, got, c.want)
		}
		named := env(uuStart("./rm.py", "rm.py", "./rm.py", "out"))
		if got := verdict(ix.Decide(&named)); got != "refused exec.deny[rm]" {
			t.Errorf("Ubuntu's build %q, a script rm.py: %s, want refused", c.build, got)
		}
	}
}

// TestUutilsRustCoreToolsOnNixOS: the unpatched build (0.13.0) with deny: [rm]: rm is refused by every route the review and
// the owner's rounds found, and the other tools of the file run.
func TestUutilsRustCoreToolsOnNixOS(t *testing.T) {
	ix := uutilsIndex(t, false, nixNames(), "deny: rm")
	for _, c := range []struct {
		name  string
		facts execmatch.Facts
		want  string
	}{
		{"ls", uuStart("ls", "coreutils", "ls", "-l"), "none"},
		{"mkdir", uuStart("/run/current-system/sw/bin/mkdir", "coreutils", "mkdir", "d"), "none"},
		{"cat", uuStart("cat", "coreutils", "cat", "f"), "none"},
		{"uutils-ls", uuStart("uutils-ls", "uutils-coreutils", "uutils-ls"), "none"},
		{"rm", uuStart("rm", "coreutils", "rm", "-r", "x"), "refused exec.deny[rm]"},
		{"uutils-rm", uuStart("uutils-rm", "uutils-coreutils", "uutils-rm", "-r", "x"), "refused exec.deny[rm]"},
		{"coreutils rm", uuStart("coreutils", "coreutils", "coreutils", "rm", "x"), "refused exec.deny[rm]"},
		{"link x to rm", uuStart("./work/x", "coreutils", "./work/x", "-r", "t"), "refused exec.deny[rm]"},
		{"exec -a ls of a link x", uuStart("./work/x", "coreutils", "ls", "-r", "t"), "refused exec.deny[rm]"},
		{"no pathname read, argv0 ls", func() execmatch.Facts {
			f := uuStart("", "coreutils", "ls", "-l")
			f.Path, f.Requested = "", ""
			return f
		}(), "refused exec.deny[rm]"},
		{"/dev/fd/3 argv0 x", uuStart("/dev/fd/3", "coreutils", "x", "-r"), "refused exec.deny[rm]"},
		{"exec -a foo of ls, argv1 rm", uuStart("ls", "coreutils", "foo", "rm", "x"), "refused exec.deny[rm]"},
		{"a link farm", uuStart("./farm", "coreutils", "farm", "x"), "refused exec.deny[rm]"},
	} {
		if got := verdict(ix.Decide(&c.facts)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
	// The worded deny: deny: ["rm -r"] reads an unresolved start as rm with argv[1:] and with argv[2:].
	worded := uutilsIndex(t, false, nixNames(), "deny: rm -r")
	for _, c := range []struct {
		name  string
		facts execmatch.Facts
		want  string
	}{
		{"x -f v", uuStart("./work/x", "coreutils", "./work/x", "-f", "v"), "none"},
		{"x -r t", uuStart("./work/x", "coreutils", "./work/x", "-r", "t"), "refused exec.deny[rm -r]"},
		{"foo rm -r t (argv1 names the tool)", uuStart("ls", "coreutils", "foo", "rm", "-r", "t"), "refused exec.deny[rm -r]"},
		{"foo rm -f v", uuStart("ls", "coreutils", "foo", "rm", "-f", "v"), "none"},
		{"relpath rm -r (unchecked: unresolved)", uuStart("relpath", "coreutils", "relpath", "rm", "-r", "t"), "refused exec.deny[rm -r]"},
		{"ls -r", uuStart("ls", "coreutils", "ls", "-r", "t"), "none"},
	} {
		if got := verdict(worded.Decide(&c.facts)); got != c.want {
			t.Errorf("deny rm -r, %s: %s, want %s", c.name, got, c.want)
		}
	}
}

// TestUutilsGateIsByIdentity: review condition 4. A file compile recognised is read whatever the walked name, its link
// count or its folder; another file under the same names is not (a copy: the rule's stated limit, R2).
func TestUutilsGateIsByIdentity(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	oneLink := uuStart("./w/x", "x", "./w/x", "-r", "t")
	oneLink.Links = 1
	if got := verdict(ix.Decide(&oneLink)); got != "refused exec.deny[rm]" {
		t.Errorf("recognised inode under the name x, one link: %s, want refused", got)
	}
	copyOf := uuStart("./w/x", "x", "./w/x", "-r", "t")
	copyOf.ID = other
	if got := verdict(ix.Decide(&copyOf)); got != "none" {
		t.Errorf("a copy (another inode) under the name x: %s, want none (not recognised: R2)", got)
	}
}

// TestUutilsUnprotectedHardLinks: with fs.protected_hardlinks off, an agent can link the recognised inode under any name;
// a start of it under a walked name root did not link is read as every ruled tool (condition 4).
func TestUutilsUnprotectedHardLinks(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	for _, protected := range []bool{true, false} {
		own := uuStart("./w/x-ls", "x-ls", "x-ls", "-l") // resolves to ls by its prefix
		own.HardlinksProtected = protected
		want := "none"
		if !protected {
			want = "refused exec.deny[rm]"
		}
		if got := verdict(ix.Decide(&own)); got != want {
			t.Errorf("protected_hardlinks %v, a link named x-ls: %s, want %s", protected, got, want)
		}
		roots := uuStart("/usr/bin/ls", "ls", "ls", "-l")
		roots.HardlinksProtected = protected
		if got := verdict(ix.Decide(&roots)); got != "none" {
			t.Errorf("protected_hardlinks %v, root's own name ls: %s, want none", protected, got)
		}
	}
}

// TestUutilsUnlinkedOldCopy: an image whose inode has no link left (a package update replaced the file while a process
// kept it) has no identity; known by a core tool's name and its " (deleted)" link, it is read as the file.
func TestUutilsUnlinkedOldCopy(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	f := uuStart("/proc/1234/exe", "sleep", "sleep (deleted)", "rm", "-r", "x")
	f.ID, f.HasID, f.Links, f.ImageDeleted = execmatch.ID{}, false, 0, true
	if got := verdict(ix.Decide(&f)); got != "refused exec.deny[rm]" {
		t.Errorf("unlinked old sleep, argv0 'sleep (deleted)', argv1 rm: %s, want refused", got)
	}
	g := uuStart("/proc/1234/exe", "sleep", "sleep", "5")
	g.ID, g.HasID, g.Links, g.ImageDeleted = execmatch.ID{}, false, 0, true
	if got := verdict(ix.Decide(&g)); got != "none" {
		t.Errorf("unlinked old sleep started through /proc/1234/exe: %s, want none (every build takes argv[0], sleep, under /proc/)", got)
	}
	h := uuStart("./job", "job", "./job", "x")
	h.ID, h.HasID, h.Links, h.ImageDeleted = execmatch.ID{}, false, 0, true
	if got := verdict(ix.Decide(&h)); got != "none" {
		t.Errorf("an unlinked program that is no core tool: %s, want none", got)
	}
}

// TestUutilsLoaderRoute: ld.so started under a link's name with the recognised file as its operand: the exec's own
// pathname is a candidate of the program (0.13.0 takes AT_EXECFN's stem).
func TestUutilsLoaderRoute(t *testing.T) {
	ix := uutilsIndex(t, false, nixNames(), "deny: rm")
	run := func(requested string) execmatch.Facts {
		return execmatch.Facts{Requested: requested, Path: "./" + requested, Image: "ld-linux-x86-64.so.2", Argv0: requested,
			Argv: []string{requested, "/store/bin/ls", "-l"}, ArgvComplete: true, HardlinksProtected: true,
			Loaded: &execmatch.Loaded{Path: "/store/bin/ls", Image: "coreutils", ID: uuID, HasID: true, Links: 2,
				Argv: []string{"/store/bin/ls", "-l"}}}
	}
	for _, requested := range []string{"farm", "x", "ld-linux-x86-64.so.2"} {
		// The operand is ls, but AT_EXECFN's stem (the loader's link) picks no tool.
		f := run(requested)
		if got := verdict(ix.Decide(&f)); got != "refused exec.deny[rm]" {
			t.Errorf("loader named %s: %s, want refused", requested, got)
		}
	}
	f := run("ls")
	if got := verdict(ix.Decide(&f)); got != "none" {
		t.Errorf("loader linked as ls running ls: %s, want none", got)
	}
}

// TestUutilsNotInTheRecognisedFile: with no file recognised, or an entry that names none of the keys, nothing changes.
func TestUutilsNotInTheRecognisedFile(t *testing.T) {
	ix := uutilsIndex(t, false, nixNames(), "deny: git push")
	for _, f := range []execmatch.Facts{
		uuStart("./work/x", "coreutils", "./work/x", "-r", "t"),
		uuStart("rm", "coreutils", "rm", "-r", "x"),
	} {
		if got := verdict(ix.Decide(&f)); got != "none" {
			t.Errorf("deny git push, %v: %s, want none", f.Argv, got)
		}
	}
}

// rustStem is Rust's Path::new(p).file_name().file_stem() written again here, apart from the matcher's: the last
// component that is not empty or ".", none for "..", then the name before its last '.' unless it starts with its only one.
func rustStem(p string) string {
	parts := strings.Split(p, "/")
	name := ""
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" && parts[i] != "." {
			name = parts[i]
			break
		}
	}
	if name == "" || name == ".." {
		return ""
	}
	if i := strings.LastIndexByte(name, '.'); i > 0 {
		return name[:i]
	}
	return name
}

// The model of what each build runs, written from uutils' own sources and Ubuntu's patches, not from the matcher. A
// build's own check of the name is never assumed: the oracle reads a start as the build would with that check off. It
// shares the key table uutilsKeys with the matcher (Row.Keys), so a key missing from the table is a mistake neither can
// see; TestUutilsKeysCoverTheBuildsRead and the guest rows hold the table to the builds read.

// tools022 are the tools 0.2.2 could run for a program name's stem: the key the stem is, or the first key after a
// separator, else argv[1]'s.
func tools022(stem string, argv1 []string) map[string]bool {
	out := map[string]bool{}
	if slices.Contains(uutilsKeys, stem) {
		out[stem] = true
		return out
	}
	for _, k := range uutilsKeys {
		if len(stem) > len(k) && strings.HasSuffix(stem, k) {
			if b := stem[len(stem)-len(k)-1]; b < 0x80 && !('a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' || '0' <= b && b <= '9') {
				out[k] = true
				return out
			}
		}
	}
	if len(argv1) > 0 {
		out[argv1[0]] = true
	}
	return out
}

// tools010 are the tools 0.10.0 and later could run for a stem: the longest key it ends with unless it ends utils, else
// argv[1]'s for utils and box; picked is false when they run nothing (0.10.0 and 0.12.0 exit) and 0.13.0 or main would
// read a link's text or the executable's name instead.
func tools010(stem string, argv1 []string) (out map[string]bool, picked bool) {
	out = map[string]bool{}
	longest := ""
	if !strings.HasSuffix(stem, "utils") {
		for _, k := range uutilsKeys {
			if strings.HasSuffix(stem, k) && len(k) > len(longest) {
				longest = k
			}
		}
	}
	switch {
	case longest != "":
		out[longest] = true
	case strings.HasSuffix(stem, "utils") || strings.HasSuffix(stem, "box"):
		if len(argv1) > 0 {
			out[argv1[0]] = true
			out[strings.TrimPrefix(argv1[0], "--coreutils-prog=")] = true
		}
	default:
		return out, false
	}
	return out, true
}

// possibleTools are the tools the uutils builds read could run for a program path p with argv[1:] as given, over every
// version at once: 0.2.2's, 0.10.0's, and for a name that picks nothing there 0.13.0's link text or main's executable
// name, which is any key.
func possibleTools(p string, argv1 []string) map[string]bool {
	stem := rustStem(p)
	out := tools022(stem, argv1)
	more, picked := tools010(stem, argv1)
	if !picked {
		for _, k := range uutilsKeys {
			more[k] = true
		}
	}
	maps.Copy(out, more)
	return out
}

// ubuntuTools are the tools Ubuntu's builds could run for a program path p: 0.2.2 where it reads p (v022), 0.10.0 and
// 0.12.0 where they do (v010). Neither reads a link's text.
func ubuntuTools(p string, argv1 []string, v022, v010 bool) map[string]bool {
	stem := rustStem(p)
	out := map[string]bool{}
	if v022 {
		maps.Copy(out, tools022(stem, argv1))
	}
	if v010 {
		more, _ := tools010(stem, argv1)
		maps.Copy(out, more)
	}
	return out
}

// uuCand is a program name a start's binary may take its tool from, and which of Ubuntu's builds read it there. only010
// says only 0.10.0 and 0.12.0 read it, so no later build falls back from it on a link's text or the executable's name.
type uuCand struct {
	p                   string
	v022, v010, only010 bool
}

// execfnCands are the program names AT_EXECFN gives: none under /proc/, where 0.10.0 and every later build take argv[0];
// under /dev/fd/ only 0.10.0 and 0.12.0 read it (they have no /dev/fd/ arm), while 0.13.0 and main take argv[0]; else
// AT_EXECFN itself, for 0.10.0 and later.
func execfnCands(execfn string) []uuCand {
	switch {
	case strings.HasPrefix(execfn, "/proc/"):
		return nil
	case strings.HasPrefix(execfn, "/dev/fd/"):
		return []uuCand{{p: execfn, v010: true, only010: true}}
	}
	return []uuCand{{p: execfn, v010: true}}
}

// directCands are the program names of a start of the file itself: AT_EXECFN's (execfnCands), argv[0] (every build), and
// for an empty argv[0] the executable's own name (0.2.2's current_exe) where 0.10.0 still takes AT_EXECFN.
func directCands(execfn, a0, walked string) []uuCand {
	if a0 == "" {
		return append(execfnCands(execfn), uuCand{p: walked, v022: true})
	}
	return append(execfnCands(execfn), uuCand{p: a0, v022: true, v010: true})
}

// couldRunRuled is a ruled tool the file could run for a start whose program names are cands: by Ubuntu's builds for
// the checked file, by every build read for the other.
func couldRunRuled(checked bool, cands []uuCand, argv1 []string, ruled map[string]bool) (p, tool string, ok bool) {
	for _, c := range cands {
		tools := possibleTools(c.p, argv1)
		switch {
		case checked:
			tools = ubuntuTools(c.p, argv1, c.v022, c.v010)
		case c.only010:
			tools, _ = tools010(rustStem(c.p), argv1)
		}
		for tool := range tools {
			if ruled[tool] {
				return c.p, tool, true
			}
		}
	}
	return "", "", false
}

// uuBuilds are the recognised files the properties run on, each with the oracle it is held to: a build without Ubuntu's
// check, held to every version read; Ubuntu's build of a version read, held to Ubuntu's builds; and Ubuntu's build of a
// version not read, held to every version read, since it may read a script's name as 0.13.0 does.
var uuBuilds = []struct {
	name string
	file execmatch.UutilsFile
	// ubuntu says the oracle reads Ubuntu's builds only (ubuntuTools), else every version read (possibleTools).
	ubuntu bool
}{
	{"no check", execmatch.UutilsFile{Names: nixNames()}, false},
	{"Ubuntu 0.10.0", execmatch.UutilsFile{Checked: true, Build: "0.10.0", Names: ubuntuNames()}, true},
	{"Ubuntu 0.13.0", execmatch.UutilsFile{Checked: true, Build: "0.13.0", Names: ubuntuNames()}, false},
}

// uuRules are the contracts the properties run under, with the tools each rules: a deny and an ask of tools Ubuntu's
// file links, and a deny of kill, a key Ubuntu's file holds with no link of its own.
var uuRules = []struct {
	entries []string
	ruled   map[string]bool
}{
	{[]string{"deny: rm", "ask: cat"}, map[string]bool{"rm": true, "cat": true}},
	{[]string{"deny: kill"}, map[string]bool{"kill": true}},
}

// fuzzBuild is one of uuBuilds under one of uuRules, with its index, for the fuzz targets.
type fuzzBuild struct {
	name   string
	ubuntu bool
	ruled  map[string]bool
	ix     *execmatch.Index
}

// fuzzBuilds are every build of uuBuilds under every rule of uuRules.
func fuzzBuilds(f *testing.F) []fuzzBuild {
	var out []fuzzBuild
	for _, rule := range uuRules {
		for _, b := range uuBuilds {
			out = append(out, fuzzBuild{b.name, b.ubuntu, rule.ruled, uutilsIndexOf(f, b.file, rule.entries...)})
		}
	}
	return out
}

// TestUutilsAdmitImpliesNoRuledToolCouldRun is the property the rule stands on (review: "for every start, admitted by the
// new rule implies no ruled tool is among the names the file could run as"): over a vocabulary of pathnames, argv[0],
// argv[1] and walked names, every start the matcher admits under each of uuRules could run, in no uutils version read, a
// ruled tool by the program path the binary may take (AT_EXECFN, argv[0], the executable's name when argv[0] is empty),
// whatever the build checks of that name; and every start of the file, which holds every ruled tool, is guarded.
func TestUutilsAdmitImpliesNoRuledToolCouldRun(t *testing.T) {
	execfns := []string{"/usr/bin/ls", "/usr/bin/rm", "./x", "/dev/fd/3", "/proc/self/fd/3", "/proc/9/exe", "./farm", "./uu-rm", "uutils-cat",
		"/w/rm.", "/w/rm/.", "/w/..rm", "/w/é-rm", "/w/érm", "/usr/bin/coreutils", "./myutils", "./xbox", "./relpath", "", "/w/x/", "./b3sum", "./xls",
		"./xkill"}
	argv0s := []string{"ls", "rm", "cat", "x", "farm", "uu-rm", "xbox", "myutils", "coreutils", "relpath", "", "rm.x", "ls (deleted)", "érm", "sha3-256sum",
		"kill", "zz"}
	argv1s := [][]string{nil, {"ls"}, {"rm", "x"}, {"cat"}, {"--coreutils-prog=rm", "x"}, {"-r"}, {"kill", "1"}}
	walkeds := []string{"ls", "coreutils", "relpath", "x", "rm", "env"}
	starts := directStarts(execfns, argv0s, argv1s, walkeds)
	for _, rule := range uuRules {
		for _, b := range uuBuilds {
			ix := uutilsIndexOf(t, b.file, rule.entries...)
			admitted := 0
			for _, s := range starts {
				f := s.f
				if !ix.Guarded(&f) {
					t.Fatalf("%v %s: %+v is not guarded", rule.entries, b.name, f)
				}
				if r := ix.Decide(&f); r.Outcome != execmatch.OutcomeNone {
					continue
				}
				admitted++
				if p, tool, bad := couldRunRuled(b.ubuntu, s.cands, s.argv1, rule.ruled); bad {
					t.Fatalf("%v %s: admitted %+v (program path %q) but the file could run %s", rule.entries, b.name, f, p, tool)
				}
			}
			if admitted == 0 {
				t.Fatalf("%v %s: no start was admitted, the vocabulary tests nothing", rule.entries, b.name)
			}
			t.Logf("%v %s: %d starts admitted, none could run a ruled tool", rule.entries, b.name, admitted)
		}
	}
}

// uuDirect is one start of the recognised file itself, with the program names the oracle reads of it.
type uuDirect struct {
	f     execmatch.Facts
	cands []uuCand
	argv1 []string
}

// directStarts are the starts of the recognised file itself over a vocabulary of pathnames, argv[0], argv[1:] and walked
// names, with the walked link deleted or not and hard links protected or not.
func directStarts(execfns, argv0s []string, argv1s [][]string, walkeds []string) []uuDirect {
	var out []uuDirect
	for _, execfn := range execfns {
		for _, a0 := range argv0s {
			for _, a1 := range argv1s {
				for _, walked := range walkeds {
					for _, deleted := range []bool{false, true} {
						for _, protected := range []bool{false, true} {
							f := execmatch.Facts{Requested: path.Base(execfn), Path: execfn, Image: walked, Argv0: a0, Argv: append([]string{a0}, a1...),
								ArgvComplete: true, ID: uuID, HasID: true, Links: 115, ImageDeleted: deleted, HardlinksProtected: protected}
							if execfn == "" {
								f.Requested = ""
							}
							out = append(out, uuDirect{f: f, cands: directCands(execfn, a0, exeName(walked, deleted)), argv1: a1})
						}
					}
				}
			}
		}
	}
	return out
}

// FuzzUutilsAdmitted holds the same property for pathnames and names the vocabulary above does not hold: whatever the start,
// one the matcher admits could run no ruled tool in any version read and is guarded, and none panics.
func FuzzUutilsAdmitted(f *testing.F) {
	f.Add("/usr/bin/ls", "ls", "", byte(0), byte(3))
	f.Add("./x", "x", "rm", byte(3), byte(3))
	f.Add("/dev/fd/3", "rm", "", byte(2), byte(1))
	f.Add("/w/é-rm", "érm", "cat", byte(1), byte(2))
	f.Add("/w/rm.", "rm.", "", byte(4), byte(3))
	f.Add("./xbox", "xbox", "--coreutils-prog=rm", byte(5), byte(3))
	f.Add("/usr/bin/ls", "zz", "kill", byte(0), byte(2))
	walkeds := []string{"ls", "coreutils", "relpath", "x", "rm", "env"}
	builds := fuzzBuilds(f)
	f.Fuzz(func(t *testing.T, execfn, a0, a1 string, w, flags byte) {
		if len(execfn) > 200 || len(a0) > 200 || len(a1) > 200 {
			return
		}
		walked := walkeds[int(w)%len(walkeds)]
		deleted, protected := flags&1 != 0, flags&2 != 0
		var argv1 []string
		if a1 != "" {
			argv1 = []string{a1, "x"}
		}
		argv := append([]string{a0}, argv1...)
		for _, b := range builds {
			fx := execmatch.Facts{Requested: path.Base(execfn), Path: execfn, Image: walked, Argv0: a0, Argv: argv, ArgvComplete: true,
				ID: uuID, HasID: true, Links: 115, ImageDeleted: deleted, HardlinksProtected: protected}
			if b.ix.Decide(&fx).Outcome != execmatch.OutcomeNone {
				continue
			}
			if !b.ix.Guarded(&fx) {
				t.Fatalf("%s %v: admitted %+v is not guarded", b.name, b.ruled, fx)
			}
			if p, tool, bad := couldRunRuled(b.ubuntu, directCands(execfn, a0, exeName(walked, deleted)), argv1, b.ruled); bad {
				t.Fatalf("%s %v: admitted %+v (program path %q) but the file could run %s", b.name, b.ruled, fx, p, tool)
			}
		}
	})
}

// exeName is the executable's own name as the program reads it: the walked link's, with the suffix the kernel adds to a
// file whose link was removed.
func exeName(walked string, deleted bool) string {
	if deleted {
		return walked + " (deleted)"
	}
	return walked
}
