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

// An allow of one Rust core tool admits that tool only (ADR 0174 D23; uutils.go). The facts are the ones the supervisor
// reads of a start, as in uutils_test.go; the constrained file is uuID.

// rustAllow is an index over entries ("allow: cat -n", "deny: rm") whose recognised file f starts only as tools.
func rustAllow(t testing.TB, f execmatch.UutilsFile, tools []string, entries ...string) *execmatch.Index {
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
	return execmatch.NewIndex(Builtin(), ps, execmatch.IndexOptions{
		Uutils:      map[execmatch.ID]execmatch.UutilsFile{uuID: f},
		UutilsTools: map[execmatch.ID][]string{uuID: tools},
	})
}

// rustFiles are the recognised files the allow tests run on: Ubuntu's build of the two versions read, where the walked
// link is the tool's own, and a build without Ubuntu's check, where every name walks to coreutils.
var rustFiles = []struct {
	name string
	file execmatch.UutilsFile
	// walked is the walked name of a start of tool by its packaged name.
	walked func(tool string) string
}{
	{"Ubuntu 0.2.2", execmatch.UutilsFile{Checked: true, Build: "0.2.2", Names: ubuntuNames()}, func(tool string) string { return tool }},
	{"Ubuntu 0.10.0", execmatch.UutilsFile{Checked: true, Build: "0.10.0", Names: ubuntuNames()}, func(tool string) string { return tool }},
	{"no check", execmatch.UutilsFile{Names: nixNames()}, func(string) string { return "coreutils" }},
}

// TestRustAllowAdmitsOnlyGrantedTools: grants of ls and env, and no other command rule. A start whose every name picks
// ls or env runs; every other start of the file is refused under the tool no grant named, or under the file's own name
// when its names pick no one tool.
func TestRustAllowAdmitsOnlyGrantedTools(t *testing.T) {
	const noTool = "refused exec.args[coreutils]"
	for _, b := range rustFiles {
		ix := rustAllow(t, b.file, []string{"ls", "env"})
		if ix.Empty() || !ix.HasApplets() {
			t.Fatalf("%s: an index whose only rule is the constrained file reads as empty", b.name)
		}
		ls, rm := b.walked("ls"), b.walked("rm")
		byFD := uuStart("", ls, "ls", "-l")
		byFD.Filename = "/dev/fd/3"
		byFDAsX := uuStart("", ls, "x", "-l")
		byFDAsX.Filename = "/dev/fd/3"
		for _, c := range []struct {
			name string
			f    execmatch.Facts
			want string
		}{
			{"ls", uuStart("ls", ls, "ls", "-l"), "none"},
			{"/usr/bin/ls", uuStart("/usr/bin/ls", ls, "/usr/bin/ls", "-l"), "none"},
			{"a link x-ls", uuStart("./x-ls", ls, "./x-ls"), "none"},
			{"uutils-ls", uuStart("/s/bin/uutils-ls", ls, "uutils-ls"), "none"},
			{"env", uuStart("/usr/bin/env", b.walked("env"), "env", "X=1", "true"), "none"},
			{"by descriptor, argv[0] ls", byFD, "none"},
			{"rm", uuStart("/usr/bin/rm", rm, "rm", "-r", "t"), "refused exec.args[rm]"},
			{"mkdir", uuStart("mkdir", b.walked("mkdir"), "mkdir", "d"), "refused exec.args[mkdir]"},
			{"ls under argv[0] rm", uuStart("/usr/bin/ls", ls, "rm", "-r", "t"), "refused exec.args[rm]"},
			{"rm under argv[0] ls", uuStart("/usr/bin/rm", rm, "ls", "-r", "t"), "refused exec.args[rm]"},
			{"a link x", uuStart("./x", ls, "./x", "rm", "-r", "t"), noTool},
			{"a link x under argv[0] ls", uuStart("./x", ls, "ls", "-r", "t"), noTool},
			{"a link farm", uuStart("./farm", ls, "farm", "t"), noTool},
			{"by descriptor, argv[0] x", byFDAsX, noTool},
			{"coreutils ls", uuStart("/usr/bin/coreutils", "coreutils", "coreutils", "ls"), noTool},
			{"relpath ls", uuStart("/usr/bin/relpath", b.walked("relpath"), "relpath", "ls"), noTool},
			{"a name ending box", uuStart("./xbox", ls, "xbox", "ls"), noTool},
			{"an empty argv[0]", uuStart("/usr/bin/rm", rm, "", "-r", "t"), noTool},
			{"a key with no link of its own", uuStart("/usr/bin/ls", ls, "b3sum"), noTool},
		} {
			if b.name == "no check" && c.name == "a key with no link of its own" {
				continue // the no-prefix package links every key
			}
			if !ix.Guarded(&c.f) {
				t.Errorf("%s, %s: not guarded", b.name, c.name)
			}
			r := ix.Decide(&c.f)
			if got := verdict(r); got != c.want {
				t.Errorf("%s, %s: %s, want %s", b.name, c.name, got, c.want)
			}
			if r.Outcome == execmatch.OutcomeRefused && (r.ListName() != "unlisted" || r.Via != execmatch.ViaMulticall || !r.Final || !r.Guarded) {
				t.Errorf("%s, %s: refused as list %q via %s final %v guarded %v, want unlisted via multicall, final and guarded",
					b.name, c.name, r.ListName(), r.Via, r.Final, r.Guarded)
			}
		}
	}
}

// TestRustAllowOutsideTheRule: what the constraint does not read, and what it refuses whatever the names. A file granted
// whole and a copy (another inode) are not constrained; a walked name root did not link is refused where hard links are
// not protected; a file whose folder could not be listed, a constrained file compile did not describe, and an image
// known only by a core tool's name whose inode has no link left are refused under every name.
func TestRustAllowOutsideTheRule(t *testing.T) {
	ubuntu := execmatch.UutilsFile{Checked: true, Build: "0.2.2", Names: ubuntuNames()}
	whole := uutilsIndexOf(t, ubuntu)
	rm := uuStart("/usr/bin/rm", "rm", "rm", "-r", "t")
	if got := verdict(whole.Decide(&rm)); got != "none" || whole.Guarded(&rm) || whole.HasApplets() {
		t.Errorf("a file no grant constrains, rm: %s (guarded %v), want none and not guarded", got, whole.Guarded(&rm))
	}
	ix := rustAllow(t, ubuntu, []string{"ls"})
	copyOf := uuStart("./rm", "rm", "rm", "-r", "t")
	copyOf.ID = other
	if got := verdict(ix.Decide(&copyOf)); got != "none" {
		t.Errorf("a copy (another inode) named rm: %s, want none (not the file: R2)", got)
	}
	for _, protected := range []bool{true, false} {
		own := uuStart("./w/x-ls", "x-ls", "x-ls", "-l")
		own.HardlinksProtected = protected
		want := "none"
		if !protected {
			want = "refused exec.args[coreutils]"
		}
		if got := verdict(ix.Decide(&own)); got != want {
			t.Errorf("protected_hardlinks %v, a hard link named x-ls: %s, want %s", protected, got, want)
		}
		roots := uuStart("/usr/bin/ls", "ls", "ls", "-l")
		roots.HardlinksProtected = protected
		if got := verdict(ix.Decide(&roots)); got != "none" {
			t.Errorf("protected_hardlinks %v, root's own link ls: %s, want none", protected, got)
		}
	}
	ls := uuStart("/usr/bin/ls", "ls", "ls", "-l")
	unlisted := rustAllow(t, execmatch.UutilsFile{Checked: true, Build: "0.2.2"}, []string{"ls"})
	if got := verdict(unlisted.Decide(&ls)); got != "refused exec.args[coreutils]" {
		t.Errorf("a file whose folder could not be listed, ls: %s, want refused", got)
	}
	undescribed := execmatch.NewIndex(Builtin(), nil, execmatch.IndexOptions{UutilsTools: map[execmatch.ID][]string{uuID: {"ls"}}})
	if got := verdict(undescribed.Decide(&ls)); got != "refused exec.args[coreutils]" {
		t.Errorf("a constrained file compile did not describe, ls: %s, want refused", got)
	}
	noRow := execmatch.NewIndex(execmatch.NewRows(), nil, execmatch.IndexOptions{
		Uutils:      map[execmatch.ID]execmatch.UutilsFile{uuID: ubuntu},
		UutilsTools: map[execmatch.ID][]string{uuID: {"ls"}},
	})
	if got := verdict(noRow.Decide(&ls)); got != "refused exec.args[coreutils]" {
		t.Errorf("a row set without the coreutils row, ls: %s, want refused (no key is known)", got)
	}
	old := uuStart("/proc/1234/exe", "ls", "ls", "-l")
	old.ID, old.HasID, old.Links, old.ImageDeleted = execmatch.ID{}, false, 0, true
	if got := verdict(ix.Decide(&old)); got != "refused exec.args[coreutils]" || !ix.Guarded(&old) {
		t.Errorf("an unlinked old copy named ls: %s (guarded %v), want refused and guarded", got, ix.Guarded(&old))
	}
	job := uuStart("./job", "job", "./job", "x")
	job.ID, job.HasID, job.Links, job.ImageDeleted = execmatch.ID{}, false, 0, true
	if got := verdict(ix.Decide(&job)); got != "none" {
		t.Errorf("an unlinked program that is no core tool: %s, want none", got)
	}
}

// TestRustAllowScriptsAndLoaders: a #! script whose interpreter is the constrained file, and a program a loader runs.
// On Ubuntu's build of a version read the script's own name is no name unless it ends with a core tool's name; on any
// other build it is a name like every other, so the script is refused. A loader's own pathname is a name of its program.
func TestRustAllowScriptsAndLoaders(t *testing.T) {
	script := func(name string) execmatch.Facts { return env(uuStart("./"+name, name, "./"+name, "out")) }
	for _, c := range []struct {
		build, name, want string
	}{
		{"0.2.2", "build.py", "none"}, {"0.10.0", "build.py", "none"}, {"0.12.0", "build.py", "none"},
		{"0.10.0", "rm.py", "refused exec.args[rm]"}, {"0.10.0", "form.py", "refused exec.args[rm]"},
		{"0.10.0", "printenv.py", "refused exec.args[printenv]"}, {"0.10.0", "env.py", "none"},
		{"0.10.0", "xbox", "refused exec.args[coreutils]"},
		{"0.13.0", "build.py", "refused exec.args[coreutils]"}, {"", "build.py", "refused exec.args[coreutils]"},
		{"0.13.0", "env.py", "none"},
	} {
		ix := rustAllow(t, execmatch.UutilsFile{Checked: true, Build: c.build, Names: ubuntuNames()}, []string{"env"})
		f := script(c.name)
		if got := verdict(ix.Decide(&f)); got != c.want {
			t.Errorf("Ubuntu's build %q, a #!/usr/bin/env script %s: %s, want %s", c.build, c.name, got, c.want)
		}
		if !ix.Guarded(&f) {
			t.Errorf("Ubuntu's build %q, a #!/usr/bin/env script %s: not guarded", c.build, c.name)
		}
	}
	// The interpreter must be granted: a script whose #! line names ls, under a grant of env alone.
	ix := rustAllow(t, execmatch.UutilsFile{Checked: true, Build: "0.10.0", Names: ubuntuNames()}, []string{"env"})
	viaLs := env(uuStart("./build.py", "build.py", "./build.py", "out"))
	viaLs.Interp[0].Path, viaLs.Interp[0].Image = "/usr/bin/ls", "ls"
	if got := verdict(ix.Decide(&viaLs)); got != "refused exec.args[ls]" {
		t.Errorf("a #!/usr/bin/ls script under a grant of env: %s, want refused exec.args[ls]", got)
	}

	const ld = "/lib64/ld-linux-x86-64.so.2"
	ls := rustAllow(t, execmatch.UutilsFile{Checked: true, Build: "0.2.2", Names: ubuntuNames()}, []string{"ls"})
	for _, c := range []struct {
		name string
		f    execmatch.Facts
		want string
	}{
		{"the loader by its own name", loaderStart(ld, "", "/usr/bin/ls", "ls", uuID, true), "refused exec.args[coreutils]"},
		{"the loader by its own name, --argv0 ls", loaderStart(ld, "ls", "/usr/bin/ls", "ls", uuID, true), "refused exec.args[coreutils]"},
		{"a link ls to the loader", loaderStart("./ls", "", "/usr/bin/ls", "ls", uuID, true), "none"},
		{"a link ls to the loader, --argv0 rm", loaderStart("./ls", "rm", "/usr/bin/ls", "ls", uuID, true), "refused exec.args[rm]"},
		{"a link ls to the loader, the operand rm", loaderStart("./ls", "ls", "/usr/bin/rm", "rm", uuID, true), "refused exec.args[rm]"},
	} {
		if got := verdict(ls.Decide(&c.f)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
		if !ls.Guarded(&c.f) {
			t.Errorf("%s: not guarded", c.name)
		}
	}
}

// TestRustAllowGuardsEveryStart: with no deny or ask entry and no other rule, every start whose image, #! interpreter or
// loader's program is the constrained file is guarded, admitted or not, so the pin carries the guard and, where the
// kernel holds it, a tracer of the run cannot change the names after the decision. A start of another file is not.
func TestRustAllowGuardsEveryStart(t *testing.T) {
	for _, b := range rustFiles {
		ix := rustAllow(t, b.file, []string{"ls", "env"})
		for name, f := range map[string]execmatch.Facts{
			"the image, admitted":   uuStart("/usr/bin/ls", b.walked("ls"), "ls", "-l"),
			"the image, refused":    uuStart("/usr/bin/rm", b.walked("rm"), "rm", "x"),
			"a #! interpreter":      env(uuStart("./build.py", "build.py", "./build.py", "out")),
			"a loader's program":    loaderStart("/lib64/ld-linux-x86-64.so.2", "ls", "/usr/bin/ls", b.walked("ls"), uuID, true),
			"a loader under a tool": loaderStart("./ls", "", "/usr/bin/ls", b.walked("ls"), uuID, true),
		} {
			if !ix.Guarded(&f) {
				t.Errorf("%s, %s: not guarded", b.name, name)
			}
		}
		git := facts("/usr/bin/git", "git", "git", "status")
		git.ID, git.HasID, git.Links = other, true, 1
		if ix.Guarded(&git) {
			t.Errorf("%s: a start of another file is guarded", b.name)
		}
	}
}

// TestRustAllowWordsReadTheToolAlone: under allow: [ls, "cat -n"] the worded entry reads the one tool the start runs, by
// its name: cat -n runs under any name that picks cat, cat with other words is unlisted, and a start whose names pick
// two granted tools is refused, since the words of one would admit the other.
func TestRustAllowWordsReadTheToolAlone(t *testing.T) {
	for _, b := range rustFiles {
		ix := rustAllow(t, b.file, []string{"ls", "cat"}, "allow: ls", "allow: cat -n")
		cat, ls := b.walked("cat"), b.walked("ls")
		for _, c := range []struct {
			name string
			f    execmatch.Facts
			want string
		}{
			{"cat -n f", uuStart("/usr/bin/cat", cat, "cat", "-n", "f"), "allowed exec.allow[cat -n]"},
			{"uutils-cat -n f", uuStart("/s/bin/uutils-cat", cat, "uutils-cat", "-n", "f"), "allowed exec.allow[cat -n]"},
			{"cat f", uuStart("/usr/bin/cat", cat, "cat", "f"), "refused exec.args[cat]"},
			{"uutils-cat f", uuStart("/s/bin/uutils-cat", cat, "uutils-cat", "f"), "refused exec.args[cat]"},
			{"ls -l", uuStart("/usr/bin/ls", ls, "ls", "-l"), "none"},
			{"rm -n", uuStart("/usr/bin/rm", b.walked("rm"), "rm", "-n"), "refused exec.args[rm]"},
			{"ls under argv[0] cat", uuStart("/usr/bin/ls", ls, "cat", "f"), "refused exec.args[coreutils]"},
			{"cat under argv[0] ls, -n", uuStart("/usr/bin/cat", cat, "ls", "-n", "f"), "refused exec.args[coreutils]"},
		} {
			if got := verdict(ix.Decide(&c.f)); got != c.want {
				t.Errorf("%s, %s: %s, want %s", b.name, c.name, got, c.want)
			}
		}
	}
}

// couldRun are the tools the file could run for a start whose program names are cands: by Ubuntu's builds (ubuntu), else
// by every build read, whatever a build checks of the name (the oracle of uutils_test.go).
func couldRun(ubuntu bool, cands []uuCand, argv1 []string) map[string]bool {
	out := map[string]bool{}
	for _, c := range cands {
		tools := possibleTools(c.p, argv1)
		switch {
		case ubuntu:
			tools = ubuntuTools(c.p, argv1, c.v022, c.v010)
		case c.only010:
			tools, _ = tools010(rustStem(c.p), argv1)
		}
		maps.Copy(out, tools)
	}
	return out
}

// rustGranted are the tools the property tests grant.
var rustGranted = []string{"cat", "env", "ls"}

// outsideGrant says why a start the matcher admitted breaks the rule: the file could run a tool no grant named, or more
// than one tool. "" when it could run one granted tool, or none at all.
func outsideGrant(ubuntu bool, cands []uuCand, argv1 []string) string {
	tools := slices.Sorted(maps.Keys(couldRun(ubuntu, cands, argv1)))
	for _, tool := range tools {
		if !slices.Contains(rustGranted, tool) {
			return "the file could run " + tool
		}
	}
	if len(tools) > 1 {
		return "the file could run any of " + strings.Join(tools, ", ")
	}
	return ""
}

// TestRustAllowAdmitImpliesGranted is the property the rule stands on: over a vocabulary of pathnames, argv[0], argv[1:]
// and walked names, every start the matcher admits under grants of cat, env and ls could run, in no uutils version
// read and by no program path the binary may take, any tool but one, and that one is granted, whatever the build
// checks of the name; and every start of the file is guarded.
func TestRustAllowAdmitImpliesGranted(t *testing.T) {
	execfns := []string{"/usr/bin/ls", "/usr/bin/rm", "/usr/bin/cat", "./x", "/dev/fd/3", "/proc/self/fd/3", "/proc/9/exe", "./farm", "./uu-rm",
		"uutils-cat", "./x-ls", "/w/ls.", "/w/ls/.", "/w/..ls", "/w/é-ls", "/w/éls", "/usr/bin/coreutils", "./myutils", "./xbox", "./relpath", "",
		"/w/x/", "./b3sum", "./xls", "./printenv"}
	argv0s := []string{"ls", "rm", "cat", "env", "x", "farm", "x-ls", "xbox", "myutils", "coreutils", "relpath", "", "ls.x", "ls (deleted)", "éls",
		"sha3-256sum", "kill", "zz", "printenv"}
	argv1s := [][]string{nil, {"ls"}, {"rm", "x"}, {"cat"}, {"--coreutils-prog=rm", "x"}, {"-r"}}
	walkeds := []string{"ls", "coreutils", "relpath", "x", "rm", "env", "cat"}
	starts := directStarts(execfns, argv0s, argv1s, walkeds)
	for _, b := range uuBuilds {
		ix := rustAllow(t, b.file, rustGranted)
		admitted := 0
		for _, s := range starts {
			f := s.f
			if !ix.Guarded(&f) {
				t.Fatalf("%s: %+v is not guarded", b.name, f)
			}
			if r := ix.Decide(&f); r.Outcome != execmatch.OutcomeNone {
				continue
			}
			admitted++
			if why := outsideGrant(b.ubuntu, s.cands, s.argv1); why != "" {
				t.Fatalf("%s: admitted %+v but %s", b.name, f, why)
			}
		}
		if admitted == 0 {
			t.Fatalf("%s: no start was admitted, the vocabulary tests nothing", b.name)
		}
		t.Logf("%s: %d of %d starts admitted, each could run one granted tool only", b.name, admitted, len(starts))
	}
}

// TestRustAllowAdmitImpliesGrantedByLoaderAndScript is that property for every form of start: the file itself, a program
// a loader runs, a script whose interpreter is the file, and a script whose interpreter is the loader.
func TestRustAllowAdmitImpliesGrantedByLoaderAndScript(t *testing.T) {
	execfns := []string{"/usr/lib/cargo/bin/coreutils/ls", "/usr/bin/ls", "./ld-linux-x86-64.so.2.z", "./x", "./farm", "/usr/bin/coreutils", "./rm",
		"./relpath", "./cat", "./ls.py", "./printenv"}
	a0s := []string{"ld-linux-x86-64.so.2.z", "ld-linux-x86-64.so.2", "ls", "rm", "cat", "x", "farm", "", "/usr/bin/ls", "coreutils", "kill", "zz"}
	a1s := []string{"", "ls", "rm", "cat", "--coreutils-prog=rm", "/usr/bin/ls"}
	walkeds := []string{"ls", "coreutils", "rm", "x", "cat"}
	for _, b := range uuBuilds {
		ix := rustAllow(t, b.file, rustGranted)
		admitted := map[string]int{}
		for _, execfn := range execfns {
			for _, a0 := range a0s {
				for _, a1 := range a1s {
					for _, walked := range walkeds {
						forms, facts, models := uuForms(execfn, a0, a1, walked)
						for i := range facts {
							if !ix.Guarded(&facts[i]) {
								t.Fatalf("%s %s: %+v is not guarded", b.name, forms[i], facts[i])
							}
							if ix.Decide(&facts[i]).Outcome != execmatch.OutcomeNone {
								continue
							}
							admitted[forms[i]]++
							if why := outsideGrant(b.ubuntu, models[i].cands, models[i].argv1); why != "" {
								t.Fatalf("%s %s: admitted %+v (argv[1:] %v) but %s", b.name, forms[i], facts[i], models[i].argv1, why)
							}
						}
					}
				}
			}
		}
		for _, form := range []string{"direct", "loader", "script-interpreter", "script-loader"} {
			if admitted[form] == 0 {
				t.Errorf("%s: no %s start was admitted, the vocabulary tests nothing of it", b.name, form)
			}
		}
		t.Logf("%s: admitted starts by form %v, each could run one granted tool only", b.name, admitted)
	}
}

// rustFuzzBuild is one of uuBuilds constrained to rustGranted, for the fuzz targets.
type rustFuzzBuild struct {
	name   string
	ubuntu bool
	ix     *execmatch.Index
}

func rustFuzzBuilds(f *testing.F) []rustFuzzBuild {
	var out []rustFuzzBuild
	for _, b := range uuBuilds {
		out = append(out, rustFuzzBuild{b.name, b.ubuntu, rustAllow(f, b.file, rustGranted)})
	}
	return out
}

// FuzzRustAllowAdmitted holds the property for pathnames and names the vocabulary does not hold: whatever the start of the
// file, it is guarded, one the matcher admits could run one granted tool only, and none panics.
func FuzzRustAllowAdmitted(f *testing.F) {
	f.Add("/usr/bin/ls", "ls", "", byte(0), byte(3))
	f.Add("./x", "x", "rm", byte(3), byte(3))
	f.Add("/dev/fd/3", "ls", "", byte(0), byte(1))
	f.Add("/w/é-ls", "éls", "cat", byte(1), byte(2))
	f.Add("/w/ls.", "ls.", "", byte(4), byte(3))
	f.Add("./xbox", "xbox", "--coreutils-prog=rm", byte(5), byte(3))
	f.Add("/usr/bin/ls", "rm", "-r", byte(0), byte(2))
	f.Add("/usr/bin/cat", "ls", "", byte(6), byte(2))
	walkeds := []string{"ls", "coreutils", "relpath", "x", "rm", "env", "cat"}
	builds := rustFuzzBuilds(f)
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
			if !b.ix.Guarded(&fx) {
				t.Fatalf("%s: %+v is not guarded", b.name, fx)
			}
			if b.ix.Decide(&fx).Outcome != execmatch.OutcomeNone {
				continue
			}
			if why := outsideGrant(b.ubuntu, directCands(execfn, a0, exeName(walked, deleted)), argv1); why != "" {
				t.Fatalf("%s: admitted %+v but %s", b.name, fx, why)
			}
		}
	})
}

// FuzzRustAllowAdmittedForms is FuzzRustAllowAdmitted over the forms uuForms builds: a start through a loader and through a
// #! line as well as the direct one.
func FuzzRustAllowAdmittedForms(f *testing.F) {
	f.Add("/usr/bin/ls", "ld-linux-x86-64.so.2.z", "rm", byte(0))
	f.Add("./x", "ls", "", byte(1))
	f.Add("/usr/lib/cargo/bin/coreutils/ls", "", "cat", byte(2))
	f.Add("./ld-linux-x86-64.so.2.z", "x", "--coreutils-prog=rm", byte(3))
	f.Add("/usr/bin/ls", "ls", "/usr/bin/ls", byte(0))
	f.Add("./ls.py", "cat", "ls", byte(4))
	walkeds := []string{"ls", "coreutils", "rm", "x", "cat"}
	builds := rustFuzzBuilds(f)
	f.Fuzz(func(t *testing.T, execfn, a0, a1 string, w byte) {
		if len(execfn) > 200 || len(a0) > 200 || len(a1) > 200 {
			return
		}
		for _, b := range builds {
			forms, facts, models := uuForms(execfn, a0, a1, walkeds[int(w)%len(walkeds)])
			for j := range facts {
				if !b.ix.Guarded(&facts[j]) {
					t.Fatalf("%s %s: %+v is not guarded", b.name, forms[j], facts[j])
				}
				if b.ix.Decide(&facts[j]).Outcome != execmatch.OutcomeNone {
					continue
				}
				if why := outsideGrant(b.ubuntu, models[j].cands, models[j].argv1); why != "" {
					t.Fatalf("%s %s: admitted %+v but %s", b.name, forms[j], facts[j], why)
				}
			}
		}
	})
}

// TestRustAllowNeverLoosensDeny: the constraint only adds refusals. Over the starts of both property tests, under a deny
// of rm and an ask of cat, a start the contract refused without the constraint is refused with it under the same rule,
// and a start admitted with it was admitted without it.
func TestRustAllowNeverLoosensDeny(t *testing.T) {
	entries := []string{"deny: rm", "ask: cat"}
	var all []execmatch.Facts
	for _, s := range directStarts(
		[]string{"/usr/bin/ls", "/usr/bin/rm", "/usr/bin/cat", "./x", "/dev/fd/3", "./farm", "./x-ls", "/usr/bin/coreutils", "./xbox", ""},
		[]string{"ls", "rm", "cat", "env", "x", "farm", "coreutils", "", "zz"},
		[][]string{nil, {"ls"}, {"rm", "x"}, {"cat"}, {"--coreutils-prog=rm", "x"}},
		[]string{"ls", "coreutils", "rm", "cat", "x"}) {
		all = append(all, s.f)
	}
	for _, execfn := range []string{"/usr/bin/ls", "./x", "./rm", "./cat", "/usr/bin/coreutils"} {
		for _, a0 := range []string{"ls", "rm", "cat", "", "zz"} {
			for _, a1 := range []string{"", "ls", "rm", "cat"} {
				for _, walked := range []string{"ls", "coreutils", "rm", "cat"} {
					_, facts, _ := uuForms(execfn, a0, a1, walked)
					all = append(all, facts...)
				}
			}
		}
	}
	for _, b := range uuBuilds {
		without := uutilsIndexOf(t, b.file, entries...)
		with := rustAllow(t, b.file, rustGranted, entries...)
		kept, added := 0, 0
		for i := range all {
			before, after := verdict(without.Decide(&all[i])), verdict(with.Decide(&all[i]))
			switch {
			case before != "none" && after != before:
				t.Fatalf("%s: %+v was %s and is %s with the constraint", b.name, all[i], before, after)
			case before != "none":
				kept++
			case after != "none":
				added++
			}
		}
		if kept == 0 || added == 0 {
			t.Fatalf("%s: %d refusals kept and %d added: the vocabulary tests nothing", b.name, kept, added)
		}
		t.Logf("%s: %d refusals kept under their own rule, %d added, of %d starts", b.name, kept, added, len(all))
	}
}
