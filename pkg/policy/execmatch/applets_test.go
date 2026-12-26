// SPDX-License-Identifier: AGPL-3.0-only

package execmatch_test

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/policy/execmatch"
	"github.com/attention-span-ai/tego/pkg/policy/execmatch/rows"
)

// coreID is the identity of a GNU single-binary coreutils file in these tests.
var coreID = execmatch.ID{Dev: 7, Ino: 4242}

// appletIndex is an index whose entries are written "allow: ls" and whose GNU file coreID may start only under names.
func appletIndex(t *testing.T, entries []string, names ...string) *execmatch.Index {
	t.Helper()
	var ps []*execmatch.Pattern
	for _, e := range entries {
		list, body, _ := strings.Cut(e, ": ")
		l := map[string]execmatch.List{"allow": execmatch.ListAllow, "deny": execmatch.ListDeny, "ask": execmatch.ListAsk}[list]
		p, err := execmatch.Parse(body, l, rows.Builtin())
		if err != nil {
			t.Fatalf("Parse(%q): %v", body, err)
		}
		ps = append(ps, p)
	}
	return execmatch.NewIndex(rows.Builtin(), ps, execmatch.IndexOptions{Applets: map[execmatch.ID][]string{coreID: names}})
}

// coreStart is a start of the GNU file as the supervisor reads it: requested under a name, walked to coreutils.
func coreStart(requested string, argv ...string) *execmatch.Facts {
	f := &execmatch.Facts{Requested: requested, Path: "/run/current-system/sw/bin/" + requested, Image: "coreutils", ID: coreID, HasID: true,
		Links: 1, Argv: argv, ArgvComplete: true}
	if len(argv) > 0 {
		f.Argv0 = argv[0]
	}
	return f
}

// TestGNUProgram is gnulib's last_component, which GNU's coreutils.c reads argv[0] with, and its one mapping of install
// to ginstall: trailing slashes are kept, nothing is stripped.
func TestGNUProgram(t *testing.T) {
	for argv0, want := range map[string]string{
		"rm": "rm", "/run/current-system/sw/bin/rm": "rm", "a//b": "b", "ls/": "ls/", "/a/b/": "b/", "///": "",
		"": "", "-rm": "-rm", "lt-rm": "lt-rm", "install": "ginstall", "/usr/bin/install": "ginstall", "ginstall": "ginstall",
		"[": "[", "xcoreutils": "xcoreutils", "./rm": "rm",
	} {
		if got := execmatch.GNUProgram(argv0); got != want {
			t.Errorf("GNUProgram(%q) = %q, want %q", argv0, got, want)
		}
	}
}

// TestAllowOfGNUFileIsByName is ADR 0174 D18, the review's conditions 3 and 4: every start of a constrained GNU file is
// admitted only when the name GNU runs it as, argv[0]'s last component exactly, is one its grants named. Routes 1 to 8
// and 10 of the design, and the refused forms of the review, each as the supervisor reads them.
func TestAllowOfGNUFileIsByName(t *testing.T) {
	ix := appletIndex(t, []string{"allow: bash", "allow: ls", "allow: cat", "allow: env", "allow: install"}, "ls", "cat", "env", "install")
	script := func(interp string, argv ...string) *execmatch.Facts {
		return &execmatch.Facts{Requested: "build.sh", Path: "./build.sh", Image: "build.sh", ID: execmatch.ID{Dev: 7, Ino: 1}, HasID: true,
			Form: execmatch.FormScript, Interp: []execmatch.Stage{{Path: interp, Image: "coreutils", ID: coreID, HasID: true, Links: 1}},
			Argv: argv, Argv0: argv[0], ArgvComplete: true}
	}
	loader := func(argv0 string) *execmatch.Facts {
		f := &execmatch.Facts{Requested: "ld-linux-x86-64.so.2", Image: "ld-linux-x86-64.so.2", ID: execmatch.ID{Dev: 7, Ino: 2}, HasID: true,
			Argv: []string{"ld-linux-x86-64.so.2", "--argv0", argv0, "/nix/store/x-coreutils/bin/coreutils", "x"}, ArgvComplete: true}
		f.Argv0 = f.Argv[0]
		f.Loaded = &execmatch.Loaded{Path: "/nix/store/x-coreutils/bin/coreutils", Image: "coreutils", ID: coreID, HasID: true, Links: 1,
			Argv: []string{argv0, "x"}}
		return f
	}
	for name, tc := range map[string]struct {
		f    *execmatch.Facts
		want bool // admitted
	}{
		"ls":                                   {coreStart("ls", "ls", "x"), true},
		"cat":                                  {coreStart("cat", "cat", "x"), true},
		"ls of a file named rm":                {coreStart("ls", "ls", "rm"), true},
		"a full path as argv[0]":               {coreStart("ls", "/run/current-system/sw/bin/ls", "x"), true},
		"install":                              {coreStart("install", "install", "-m", "644", "a", "b"), true},
		"ginstall, which GNU reads as install": {coreStart("install", "ginstall", "a", "b"), true},
		"rm":                                   {coreStart("rm", "rm", "-rf", "src"), false},
		"exec -a rm ls":                        {coreStart("ls", "rm", "x"), false},
		"exec -a ls rm runs ls":                {coreStart("rm", "ls", "x"), true},
		"the agent's own link x, argv rm":      {coreStart("x", "rm", "x"), false},
		"coreutils rm":                         {coreStart("coreutils", "coreutils", "rm", "x"), false},
		"coreutils ls":                         {coreStart("coreutils", "coreutils", "ls"), false},
		"--coreutils-prog=ls":                  {coreStart("coreutils", "coreutils", "--coreutils-prog=ls"), false},
		"ls/ --coreutils-prog=rm":              {coreStart("ls", "ls/", "--coreutils-prog=rm", "x"), false},
		"xcoreutils --coreutils-prog=rm":       {coreStart("ls", "xcoreutils", "--coreutils-prog=rm", "x"), false},
		"-rm":                                  {coreStart("ls", "-rm", "x"), false},
		"-ls":                                  {coreStart("ls", "-ls", "x"), false},
		"lt-rm":                                {coreStart("ls", "lt-rm", "x"), false},
		"lt-ls":                                {coreStart("ls", "lt-ls", "x"), false},
		"empty argv[0]":                        {coreStart("ls", ""), false},
		"no argv":                              {coreStart("ls"), false},
		"by descriptor, argv rm":               {&execmatch.Facts{Image: "coreutils", ID: coreID, HasID: true, Links: 1, Argv: []string{"rm", "x"}, Argv0: "rm", ArgvComplete: true}, false},
		"by descriptor, argv ls":               {&execmatch.Facts{Image: "coreutils", ID: coreID, HasID: true, Links: 1, Argv: []string{"ls", "x"}, Argv0: "ls", ArgvComplete: true}, true},
		"#!.../env bash":                       {script("/run/current-system/sw/bin/env", "./build.sh"), true},
		"#!.../rm":                             {script("/run/current-system/sw/bin/rm", "./build.sh"), false},
		"#!coreutils --coreutils-prog-shebang=rm": {func() *execmatch.Facts {
			f := script("/nix/store/x-coreutils/bin/coreutils", "./build.sh")
			f.Interp[0].Arg = "--coreutils-prog-shebang=rm"
			return f
		}(), false},
		"ld.so --argv0 rm coreutils": {loader("rm"), false},
		"ld.so --argv0 ls coreutils": {loader("ls"), true},
		"ld.so --argv0 '' coreutils": {loader(""), false},
	} {
		if !ix.Guarded(tc.f) {
			t.Errorf("%s: not guarded: every start of a constrained GNU file is", name)
		}
		res := ix.Decide(tc.f)
		if admitted := res.Outcome != execmatch.OutcomeRefused; admitted != tc.want {
			t.Errorf("%s: %v (rule %q via %v), want admitted %v", name, res.Outcome, res.Rule(), res.Via, tc.want)
		}
		if res.Outcome == execmatch.OutcomeRefused && (!res.Final || !res.Guarded || !res.Unlisted || res.ListName() != "unlisted") {
			t.Errorf("%s: refusal %+v: want a final, guarded, unlisted refusal", name, res)
		}
	}
	if r := ix.Decide(coreStart("rm", "rm", "x")); r.Rule() != "exec.args[rm]" || r.Via != execmatch.ViaArgv0 {
		t.Errorf("rm: rule %q via %v, want exec.args[rm] via argv0", r.Rule(), r.Via)
	}
	if r := ix.Decide(script("/run/current-system/sw/bin/rm", "./build.sh")); r.Rule() != "exec.args[rm]" || r.Via != execmatch.ViaShebang {
		t.Errorf("#!.../rm: rule %q via %v, want exec.args[rm] via shebang", r.Rule(), r.Via)
	}
	if r := ix.Decide(loader("rm")); r.Rule() != "exec.args[rm]" || r.Via != execmatch.ViaLoader {
		t.Errorf("ld.so --argv0 rm: rule %q via %v, want exec.args[rm] via loader", r.Rule(), r.Via)
	}
}

// TestGNUFileAllowReadsOneName is condition 4: the allow side of a start of a constrained GNU file reads the name GNU
// runs and nothing else, so an allow entry with words constrains its own applet only (ls runs, cat runs only with -n),
// and no other reading of the start (its requested name, its walked name coreutils and argv[1] as an applet) admits or
// refuses it. Deny and ask entries keep every reading.
func TestGNUFileAllowReadsOneName(t *testing.T) {
	ix := appletIndex(t, []string{"allow: ls", `allow: cat -n`}, "ls", "cat")
	for name, tc := range map[string]struct {
		f    *execmatch.Facts
		want bool
	}{
		"ls":                     {coreStart("ls", "ls", "x"), true},
		"cat -n":                 {coreStart("cat", "cat", "-n", "x"), true},
		"cat":                    {coreStart("cat", "cat", "x"), false},
		"exec -a ls cat":         {coreStart("cat", "ls", "x"), true},
		"exec -a cat ls":         {coreStart("ls", "cat", "x"), false},
		"ls of a file named cat": {coreStart("ls", "ls", "cat"), true},
	} {
		res := ix.Decide(tc.f)
		if admitted := res.Outcome != execmatch.OutcomeRefused; admitted != tc.want {
			t.Errorf("%s: %v (rule %q via %v), want admitted %v", name, res.Outcome, res.Rule(), res.Via, tc.want)
		}
	}
	deny := appletIndex(t, []string{"allow: ls", "deny: rm"}, "ls")
	if res := deny.Decide(coreStart("ls", "ls", "rm")); res.Outcome != execmatch.OutcomeRefused || res.Rule() != "exec.deny[rm]" {
		t.Errorf("deny rm, ls rm: %+v; want the deny's superset of readings to refuse it under exec.deny[rm]", res)
	}
}

// TestGNUFileNotConstrainedIsWhole: a file no Applets entry names (coreutils itself listed) runs any name, as before.
func TestGNUFileNotConstrainedIsWhole(t *testing.T) {
	ix := mcIndex(t, []string{"allow: bash", "allow: coreutils"})
	if res := ix.Decide(coreStart("rm", "rm", "x")); res.Outcome == execmatch.OutcomeRefused {
		t.Errorf("rm under a whole file: %+v", res)
	}
}

// TestAppletsAloneMakeAnIndex: an index whose only rule is a constrained GNU file is not empty and decides its starts.
func TestAppletsAloneMakeAnIndex(t *testing.T) {
	ix := execmatch.NewIndex(rows.Builtin(), nil, execmatch.IndexOptions{Applets: map[execmatch.ID][]string{coreID: {"env"}}})
	if ix.Empty() {
		t.Fatal("an index with a constrained GNU file is empty")
	}
	if res := ix.Decide(coreStart("rm", "rm", "x")); res.Outcome != execmatch.OutcomeRefused {
		t.Errorf("rm: %+v", res)
	}
	if res := ix.Decide(coreStart("env", "env", "node")); res.Outcome == execmatch.OutcomeRefused {
		t.Errorf("env: %+v", res)
	}
}
