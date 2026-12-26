// SPDX-License-Identifier: AGPL-3.0-only

package rows

import (
	"path"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
)

// loaderStart is `ld.so [--argv0 A0] OPERAND rm -rf t` as the supervisor reads it: the loader's own exec, with the program it
// runs as Loaded. loader is the loader's pathname; walkedOperand is the operand's walked name (the link the walk ended on).
func loaderStart(loader, a0, operand, walkedOperand string, id execmatch.ID, hasID bool) execmatch.Facts {
	largv := []string{loader}
	prog := []string{operand, "rm", "-rf", "t"}
	if a0 != "" {
		largv = append(largv, "--argv0", a0)
		prog[0] = a0
	}
	largv = append(largv, operand, "rm", "-rf", "t")
	return execmatch.Facts{Requested: path.Base(loader), Path: loader, Image: path.Base(loader), Argv0: loader, Argv: largv,
		ArgvComplete: true, HardlinksProtected: true, Links: 1,
		Loaded: &execmatch.Loaded{Path: operand, Image: walkedOperand, ID: id, HasID: hasID, Links: 115, Argv: prog}}
}

// TestUutilsLoaderRouteOnCheckedBuild: a program a loader runs is read by every name it could run under, and no narrowing
// applies: every start through the loader that names no tool by the loader's own pathname is read as every ruled tool and
// guarded.
func TestUutilsLoaderRouteOnCheckedBuild(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	const ld = "/lib64/ld-linux-x86-64.so.2"
	for _, operand := range []string{"/usr/lib/cargo/bin/coreutils/ls", "/usr/bin/ls"} {
		for _, a0 := range []string{"ld-linux-x86-64.so.2.z", "ls", ""} {
			f := loaderStart(ld, a0, operand, "ls", uuID, true)
			if got := verdict(ix.Decide(&f)); got != "refused exec.deny[rm]" {
				t.Errorf("loader --argv0 %q %s rm -rf t: %s, want refused exec.deny[rm]", a0, operand, got)
			}
			if !ix.Guarded(&f) {
				t.Errorf("loader --argv0 %q %s rm -rf t: not guarded", a0, operand)
			}
		}
	}
	// the #! form: the interpreter line is the loader with --argv0, the script's own name has the loader's stem, and the
	// agent's argv[1] is the operand
	script := "./ld-linux-x86-64.so.2.z"
	f := execmatch.Facts{Requested: path.Base(script), Path: script, Image: path.Base(script), Argv0: script,
		Argv: []string{script, "/usr/lib/cargo/bin/coreutils/ls", "rm", "-rf", "t"}, ArgvComplete: true,
		HardlinksProtected: true, Form: execmatch.FormScript,
		Interp: []execmatch.Stage{{Path: ld, Arg: "--argv0", Image: "ld-linux-x86-64.so.2"}},
		Loaded: &execmatch.Loaded{Path: "/usr/lib/cargo/bin/coreutils/ls", Image: "ls", ID: uuID, HasID: true, Links: 115,
			Argv: []string{script, "rm", "-rf", "t"}}}
	if got := verdict(ix.Decide(&f)); got != "refused exec.deny[rm]" {
		t.Errorf("#! loader --argv0 script: %s, want refused exec.deny[rm]", got)
	}
	if !ix.Guarded(&f) {
		t.Errorf("#! loader --argv0 script: not guarded")
	}
}

// TestUutilsLoaderOfAFileNotRecognised: the loader forms of a file of several names that is not the recognised one are read
// as before, by the program's argv[0] and walked name.
func TestUutilsLoaderOfAFileNotRecognised(t *testing.T) {
	ix := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	other := execmatch.ID{Dev: 9, Ino: 9}
	f := loaderStart("/lib64/ld-linux-x86-64.so.2", "rm", "/opt/tools/ls", "ls", other, true)
	if got := verdict(ix.Decide(&f)); got != "refused exec.deny[rm]" {
		t.Errorf("unrecognised file, loader --argv0 rm: %s, want refused exec.deny[rm]", got)
	}
	g := loaderStart("/lib64/ld-linux-x86-64.so.2", "ls", "/opt/tools/ls", "ls", other, true)
	if got := verdict(ix.Decide(&g)); got != "none" {
		t.Errorf("unrecognised file, loader --argv0 ls: %s, want none", got)
	}
}

// uuModel is what the oracle knows of a start without reading the matcher: the program names the binary may take its tool
// from (AT_EXECFN's path and argv[0], or the executable's own name when argv[0] is empty), with the builds that read each,
// and the arguments after argv[0].
type uuModel struct {
	cands []uuCand
	argv1 []string
}

// ruledTool is a ruled tool the binary could run for the start, with the program name it takes it from, whatever the
// build checks of that name.
func (m uuModel) ruledTool(checked bool, ruled map[string]bool) (p, tool string, ok bool) {
	return couldRunRuled(checked, m.cands, m.argv1, ruled)
}

// uuForms are the starts of the recognised file a program of the run can arrange from a pathname, an argv[0] and the words
// after it: the file started directly, a program a loader runs (with and without --argv0), a script whose interpreter is
// the file, and a script whose interpreter is the loader. Each comes with the oracle's model of it.
func uuForms(execfn, a0, a1 string, walked string) (names []string, facts []execmatch.Facts, models []uuModel) {
	var rest []string
	if a1 != "" {
		rest = []string{a1, "x"}
	}
	add := func(name string, f execmatch.Facts, m uuModel) {
		names, facts, models = append(names, name), append(facts, f), append(models, m)
	}
	const ld = "/lib64/ld-linux-x86-64.so.2"
	base := execmatch.Facts{ArgvComplete: true, HardlinksProtected: true}

	d := base
	d.Requested, d.Path, d.Image, d.Argv0, d.Argv = path.Base(execfn), execfn, walked, a0, append([]string{a0}, rest...)
	d.ID, d.HasID, d.Links = uuID, true, 115
	add("direct", d, uuModel{cands: directCands(execfn, a0, walked), argv1: rest})

	// the loader by its own path, and as a link named after a tool: /proc/self/exe is the loader's real file either way
	for _, ldp := range []string{ld, "./ls"} {
		for _, hasA0 := range []bool{true, false} {
			l := base
			l.Requested, l.Path, l.Image, l.Links = path.Base(ldp), ldp, path.Base(ld), 1
			l.Argv0 = ldp
			prog := []string{execfn}
			l.Argv = []string{ldp}
			if hasA0 {
				l.Argv = append(l.Argv, "--argv0", a0)
				prog = []string{a0}
			}
			l.Argv = append(l.Argv, execfn)
			l.Argv = append(l.Argv, rest...)
			prog = append(prog, rest...)
			l.Loaded = &execmatch.Loaded{Path: execfn, Image: walked, ID: uuID, HasID: true, Links: 115, Argv: prog}
			// AT_EXECFN is the loader's pathname; an empty argv[0] makes 0.2.2 read the executable, the loader's file
			c := []uuCand{{p: ldp, v022: true, v010: true}, {p: prog[0], v022: true, v010: true}}
			if prog[0] == "" {
				c[1].p = path.Base(ld)
			}
			add("loader", l, uuModel{cands: c, argv1: rest})
		}
	}

	s := base
	s.Requested, s.Path, s.Image, s.Argv0, s.Argv, s.Form = path.Base(execfn), execfn, path.Base(execfn), execfn, append([]string{execfn}, rest...), execmatch.FormScript
	interp := "/usr/lib/cargo/bin/" + "coreutils/" + walked
	s.Interp = []execmatch.Stage{{Path: interp, Image: walked, ID: uuID, HasID: true, Links: 115}}
	// the interpreter's argv[0] is the #! path (every build); 0.10.0 takes the script's pathname when it cannot open it
	add("script-interpreter", s, uuModel{cands: append(execfnCands(execfn), uuCand{p: interp, v022: true, v010: true}),
		argv1: append([]string{execfn}, rest...)})

	if a1 != "" {
		sl := base
		sl.Requested, sl.Path, sl.Image, sl.Argv0, sl.Argv, sl.Form = path.Base(execfn), execfn, path.Base(ld), execfn, append([]string{execfn}, rest...), execmatch.FormScript
		sl.Interp = []execmatch.Stage{{Path: ld, Arg: "--argv0", Image: path.Base(ld), Links: 1}}
		sl.Loaded = &execmatch.Loaded{Path: a1, Image: walked, ID: uuID, HasID: true, Links: 115, Argv: append([]string{execfn}, rest[1:]...)}
		add("script-loader", sl, uuModel{cands: []uuCand{{p: execfn, v022: true, v010: true}}, argv1: rest[1:]})
	}
	return names, facts, models
}

// TestUutilsAdmitImpliesNoRuledToolCouldRunByLoaderAndScript is the property of TestUutilsAdmitImpliesNoRuledToolCouldRun for
// every form of start: the file itself, a program a loader runs, a script whose interpreter is the file, and a script whose
// interpreter is the loader. A start the matcher admits could run no ruled tool in any version read, whatever the build
// checks of the name, and is guarded.
func TestUutilsAdmitImpliesNoRuledToolCouldRunByLoaderAndScript(t *testing.T) {
	execfns := []string{"/usr/lib/cargo/bin/coreutils/ls", "/usr/bin/ls", "./ld-linux-x86-64.so.2.z", "./x", "./farm", "/usr/bin/coreutils", "./rm", "./relpath", "./xkill"}
	a0s := []string{"ld-linux-x86-64.so.2.z", "ld-linux-x86-64.so.2", "ls", "rm", "cat", "x", "farm", "", "/usr/bin/ls", "coreutils", "kill", "zz"}
	a1s := []string{"", "ls", "rm", "cat", "--coreutils-prog=rm", "kill"}
	walkeds := []string{"ls", "coreutils", "rm", "x"}
	for _, rule := range uuRules {
		for _, b := range uuBuilds {
			ix := uutilsIndexOf(t, b.file, rule.entries...)
			admitted := map[string]int{}
			for _, execfn := range execfns {
				for _, a0 := range a0s {
					for _, a1 := range a1s {
						for _, walked := range walkeds {
							forms, facts, models := uuForms(execfn, a0, a1, walked)
							for i := range facts {
								if ix.Decide(&facts[i]).Outcome != execmatch.OutcomeNone {
									continue
								}
								admitted[forms[i]]++
								if !ix.Guarded(&facts[i]) {
									t.Fatalf("%v %s %s: admitted %+v is not guarded", rule.entries, b.name, forms[i], facts[i])
								}
								if p, tool, bad := models[i].ruledTool(b.ubuntu, rule.ruled); bad {
									t.Fatalf("%v %s %s: admitted %+v (program name %q, argv[1:] %v) but the file could run %s",
										rule.entries, b.name, forms[i], facts[i], p, models[i].argv1, tool)
								}
							}
						}
					}
				}
			}
			for _, form := range []string{"direct", "loader", "script-interpreter", "script-loader"} {
				if admitted[form] == 0 {
					t.Errorf("%v %s: no %s start was admitted, the vocabulary tests nothing of it", rule.entries, b.name, form)
				}
			}
			t.Logf("%v %s: admitted starts by form %v, none could run a ruled tool", rule.entries, b.name, admitted)
		}
	}
}

// FuzzUutilsAdmittedForms is FuzzUutilsAdmitted over the forms uuForms builds: a start through a loader and through a #!
// line as well as the direct one, for pathnames and names the vocabulary above does not hold.
func FuzzUutilsAdmittedForms(f *testing.F) {
	f.Add("/usr/bin/ls", "ld-linux-x86-64.so.2.z", "rm", byte(0))
	f.Add("./x", "ls", "", byte(1))
	f.Add("/usr/lib/cargo/bin/coreutils/ls", "", "cat", byte(2))
	f.Add("./ld-linux-x86-64.so.2.z", "x", "--coreutils-prog=rm", byte(3))
	f.Add("/usr/bin/ls", "zz", "kill", byte(0))
	walkeds := []string{"ls", "coreutils", "rm", "x"}
	builds := fuzzBuilds(f)
	f.Fuzz(func(t *testing.T, execfn, a0, a1 string, w byte) {
		if len(execfn) > 200 || len(a0) > 200 || len(a1) > 200 {
			return
		}
		for _, b := range builds {
			forms, facts, models := uuForms(execfn, a0, a1, walkeds[int(w)%len(walkeds)])
			for j := range facts {
				if b.ix.Decide(&facts[j]).Outcome != execmatch.OutcomeNone {
					continue
				}
				if !b.ix.Guarded(&facts[j]) {
					t.Fatalf("%s %v %s: admitted %+v is not guarded", b.name, b.ruled, forms[j], facts[j])
				}
				if p, tool, bad := models[j].ruledTool(b.ubuntu, b.ruled); bad {
					t.Fatalf("%s %v %s: admitted %+v (program name %q) but the file could run %s", b.name, b.ruled, forms[j], facts[j], p, tool)
				}
			}
		}
	})
}

// TestUutilsEveryStartOfARuledFileIsGuarded: every start of a recognised file that holds a ruled tool is guarded, admitted
// or not, on either build and in every form (the file itself, a #! interpreter, a program a loader runs), so where the
// kernel holds the exec pin a traced start of it is refused and no tracer changes its names after the decision. A file
// that holds no ruled tool has nothing to guard.
func TestUutilsEveryStartOfARuledFileIsGuarded(t *testing.T) {
	unchecked := uutilsIndex(t, false, nixNames(), "deny: rm")
	checked := uutilsIndex(t, true, ubuntuNames(), "deny: rm")
	// kill is a key Ubuntu's file holds with no link of its own: the file holds it all the same.
	checkedKill := uutilsIndex(t, true, ubuntuNames(), "deny: kill")
	for _, c := range []struct {
		name string
		ix   *execmatch.Index
		f    execmatch.Facts
	}{
		{"NixOS uutils-ls", unchecked, uuStart("/run/current-system/sw/bin/uutils-ls", "uutils-coreutils", "uutils-ls", "-l")},
		{"NixOS ls", unchecked, uuStart("/run/current-system/sw/bin/ls", "ls", "ls", "-l")},
		{"NixOS ls through the file", unchecked, uuStart("/s/bin/ls", "coreutils", "ls", "-l")},
		{"Ubuntu ls", checked, uuStart("/usr/bin/ls", "ls", "ls", "-l")},
		{"Ubuntu ls, exec -a cat", checked, uuStart("/usr/bin/ls", "ls", "cat", "f")},
		{"Ubuntu env script", checked, env(uuStart("./build.py", "build.py", "./build.py", "out"))},
		{"Ubuntu ls under deny kill", checkedKill, uuStart("/usr/bin/ls", "ls", "ls", "-l")},
		{"Ubuntu ls, exec -a cat, under deny kill", checkedKill, uuStart("/usr/bin/ls", "ls", "cat", "f")},
		{"Ubuntu env script under deny kill", checkedKill, env(uuStart("./build.py", "build.py", "./build.py", "out"))},
	} {
		if got := verdict(c.ix.Decide(&c.f)); got != "none" {
			t.Errorf("%s: %s, want none (admitted)", c.name, got)
		}
		if !c.ix.Guarded(&c.f) {
			t.Errorf("%s: an admitted start of a file that holds the ruled tool is not guarded", c.name)
		}
	}
	for name, ix := range map[string]*execmatch.Index{"deny rm": checked, "deny kill": checkedKill} {
		l := loaderStart("/lib64/ld-linux-x86-64.so.2", "ls", "/usr/bin/ls", "ls", uuID, true)
		if !ix.Guarded(&l) {
			t.Errorf("Ubuntu's build, %s, a program a loader runs: not guarded", name)
		}
	}
	other := uutilsIndex(t, true, ubuntuNames(), "deny: git push")
	f := uuStart("/usr/bin/ls", "ls", "ls", "-l")
	if other.Guarded(&f) {
		t.Errorf("no ruled tool in the file: guarded")
	}
}
