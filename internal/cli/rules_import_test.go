// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const importRules = "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\n"

// importWorld is a registry world with a rules file to import, written outside the user registry.
func importWorld(t *testing.T, name, body string) (registryWorld, string) {
	t.Helper()
	w := newRegistryWorld(t)
	src := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(src, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return w, src
}

func saved(t *testing.T, w registryWorld, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.user, registry.AgentsDir, name+".yaml"))
	if err != nil {
		return ""
	}
	return string(b)
}

func TestRulesImportFile(t *testing.T) {
	w, src := importWorld(t, "anything.yaml", importRules)
	code, out, errs := run(t, "rules", "import", src)
	if code != identity.ExitOK || !strings.Contains(out, "✓ Imported lab into ") {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if saved(t, w, "lab") != importRules {
		t.Errorf("saved rules:\n%s", saved(t, w, "lab"))
	}
}

// TestRulesImportNamesTheRunThatFollows: the next: line starts the agent under the rules just saved. Setup makes rules
// of its own, so it is no next step after an import.
func TestRulesImportNamesTheRunThatFollows(t *testing.T) {
	prev := selfAnswer
	selfAnswer = answerOutside
	t.Cleanup(func() { selfAnswer = prev })
	_, src := importWorld(t, "lab.yaml", importRules)
	hintsAt(t, false, "on")
	const want = "\nnext: start the agent under these rules, from your project's folder:\n  tego run lab\n"
	code, out, errs := run(t, "rules", "import", src)
	if code != identity.ExitOK || errs != want {
		t.Fatalf("exit %d\n%s\nstderr %q\nwant   %q", code, out, errs, want)
	}
}

// TestRulesImportNamesFromTheFile: rules with no name: line are named after their file, and the name is written in.
func TestRulesImportNamesFromTheFile(t *testing.T) {
	w, src := importWorld(t, "sre-agent.yaml", "version: 0\ncommand: [\"/bin/sh\"]\n")
	if code, out, errs := run(t, "rules", "import", src); code != identity.ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if got := saved(t, w, "sre-agent"); !strings.HasPrefix(got, "name: sre-agent\n") {
		t.Errorf("saved rules:\n%s", got)
	}
	_, src = importWorld(t, "My Rules.yaml", "version: 0\ncommand: [\"/bin/sh\"]\n")
	if code, _, errs := run(t, "rules", "import", src); code != identity.ExitFinding || !strings.Contains(errs, "has no name: line") {
		t.Errorf("an unusable file name: exit %d %s", code, errs)
	}
}

// TestRulesImportTakenName: without a terminal saved rules of the same name are kept, and --force replaces them.
func TestRulesImportTakenName(t *testing.T) {
	w, src := importWorld(t, "lab.yaml", importRules)
	if code, _, _ := run(t, "rules", "import", src); code != identity.ExitOK {
		t.Fatal("first import")
	}
	changed := importRules + "# changed\n"
	if err := os.WriteFile(src, []byte(changed), 0o644); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "rules", "import", src)
	if code != identity.ExitFinding || !strings.Contains(errs, "give --force to replace it") || saved(t, w, "lab") != importRules {
		t.Errorf("no terminal: exit %d %s\n%s", code, errs, saved(t, w, "lab"))
	}
	if code, out, errs := run(t, "rules", "import", "--force", src); code != identity.ExitOK || saved(t, w, "lab") != changed {
		t.Errorf("--force: exit %d %s%s\n%s", code, out, errs, saved(t, w, "lab"))
	}
}

// TestRulesImportTheProjectsOwnRules: importing, inside a project, the file that already is the project's rules of
// that name says so and writes nothing; another file of the name is still refused.
func TestRulesImportTheProjectsOwnRules(t *testing.T) {
	for name, file := range map[string]string{"agent.yaml": "agent.yaml", "the project registry's entry": ".tego/agents/lab.yaml"} {
		t.Run(name, func(t *testing.T) {
			w, other := importWorld(t, "lab.yaml", importRules)
			own := filepath.Join(w.project, file)
			if err := os.MkdirAll(filepath.Dir(own), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(own, []byte(importRules), 0o600); err != nil {
				t.Fatal(err)
			}
			for _, args := range [][]string{{"rules", "import", file}, {"rules", "import", "--force", own}} {
				code, out, errs := run(t, args...)
				if code != identity.ExitOK || !strings.Contains(out, "is already this project's rules for lab") || !strings.Contains(out, "Nothing was changed.") {
					t.Errorf("%v: exit %d:\n%s%s", args, code, out, errs)
				}
				if got := saved(t, w, "lab"); got != "" {
					t.Errorf("%v saved rules:\n%s", args, got)
				}
			}
			code, out, errs := run(t, "rules", "import", other)
			if code != identity.ExitFinding || !strings.Contains(errs, "the agent name is already the contract") || saved(t, w, "lab") != "" {
				t.Errorf("another file of the name: exit %d:\n%s%s", code, out, errs)
			}
		})
	}
}

func TestRulesImportRefusesBrokenRules(t *testing.T) {
	w, src := importWorld(t, "lab.yaml", "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\nnot_a_key: 1\n")
	code, out, _ := run(t, "rules", "import", src)
	if code != identity.ExitFinding || !strings.Contains(out, "✗ Not imported") || saved(t, w, "lab") != "" {
		t.Errorf("exit %d %s, saved %q", code, out, saved(t, w, "lab"))
	}
}

// TestRulesImportBeforeTheProgramIsInstalled: rules naming a program not installed yet are imported, and the program
// is named with the check to run once it is.
func TestRulesImportBeforeTheProgramIsInstalled(t *testing.T) {
	_, src := importWorld(t, "lab.yaml", "version: 0\nname: lab\ncommand: [\"nosuchprogram\"]\n")
	code, out, errs := run(t, "rules", "import", src)
	if code != identity.ExitOK || !strings.Contains(out, "! nosuchprogram isn't installed: install it, then check with tego rules check lab") {
		t.Errorf("exit %d:\n%s%s", code, out, errs)
	}
}

// TestRulesImportSaysWhichProgramsAreNotInstalled: the rules are saved, and each program an exec.allow entry names
// (a bare name, or package:<tool>) that is not on PATH is named with the check to run once it is, as tego rules edit
// does; tego rules check refuses until then.
func TestRulesImportSaysWhichProgramsAreNotInstalled(t *testing.T) {
	_, src := importWorld(t, "lab.yaml", "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\nexec:\n  allow: [\"package:nosuchcompiler\", nosuchprogram]\n")
	code, out, errs := run(t, "rules", "import", src)
	if code != identity.ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	for _, want := range []string{"! nosuchcompiler isn't installed: install it, then check with tego rules check lab", "! nosuchprogram isn't installed: install it, then check with tego rules check lab"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in:\n%s", want, out)
		}
	}
}

func TestRulesImportLinks(t *testing.T) {
	w := newRegistryWorld(t)
	if code, _, errs := run(t, "rules", "import", "http://example.com/lab.yaml"); code != identity.ExitFinding || !strings.Contains(errs, "use an https link") {
		t.Errorf("http: exit %d %s", code, errs)
	}
	old := importFetch
	t.Cleanup(func() { importFetch = old })
	importFetch = func(_ context.Context, url string) ([]byte, error) {
		if strings.HasSuffix(url, "/missing.yaml") {
			return nil, errors.New("curl stopped with status 22")
		}
		return []byte(importRules), nil
	}
	if code, out, errs := run(t, "rules", "import", "https://example.com/rules/lab.yaml"); code != identity.ExitOK || saved(t, w, "lab") != importRules {
		t.Errorf("https: exit %d %s%s", code, out, errs)
	}
	if code, _, errs := run(t, "rules", "import", "https://example.com/missing.yaml"); code != identity.ExitFinding || !strings.Contains(errs, "could not download") {
		t.Errorf("a failed download: exit %d %s", code, errs)
	}
}

// TestImportFetchUsesCurlSafely: the download asks curl for https only, through redirects too, at most 5, 30 seconds
// and the contract size, and an answer larger than that is refused.
func TestImportFetchUsesCurlSafely(t *testing.T) {
	bin := t.TempDir()
	argsFile := filepath.Join(t.TempDir(), "args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argsFile + "\nif [ -n \"$BIG\" ]; then /usr/bin/head -c 1100000 /dev/zero; else printf 'version: 0\\n'; fi\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
	if _, err := importFetch(context.Background(), "https://example.com/x.yaml"); err != nil {
		t.Fatal(err)
	}
	args, _ := os.ReadFile(argsFile)
	for _, want := range []string{"--proto\n=https", "--proto-redir\n=https", "--max-redirs\n5", "--max-time\n30", "--max-filesize\n1048576"} {
		if !strings.Contains(string(args), want) {
			t.Errorf("curl is not given %q:\n%s", want, args)
		}
	}
	t.Setenv("BIG", "1")
	if _, err := importFetch(context.Background(), "https://example.com/x.yaml"); err == nil || !strings.Contains(err.Error(), "larger than rules may be") {
		t.Errorf("a too large answer: %v", err)
	}
}

// TestRulesImportNamesProjectPaths: rules naming folders and programs inside their project import away from it; the
// paths are checked where tego setup links them.
func TestRulesImportNamesProjectPaths(t *testing.T) {
	body := "version: 0\nname: lab\ncommand: [\"./bin/agent\"]\ntier: landlock\nfs:\n  write: [\"./src/gen\"]\n" +
		"  ask: [\"./live/\"]\n  ask_read: [\"./key.txt\"]\n  deny_write: [\"./src/gen/kept.txt\"]\n"
	w, src := importWorld(t, "lab.yaml", body)
	if code, out, errs := run(t, "rules", "import", src); code != identity.ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if saved(t, w, "lab") != body {
		t.Errorf("saved rules:\n%s", saved(t, w, "lab"))
	}
}

// TestRulesImportIsCheckedAsTheSavedFile: the copy lies in the user registry, so a rules file in the very folder its
// rules let the agent write imports however it is named, and so does a link. A name typed from that folder used to be
// looked for in the empty folder the check stands in, which ./ then seemed to hold.
func TestRulesImportIsCheckedAsTheSavedFile(t *testing.T) {
	old := importFetch
	t.Cleanup(func() { importFetch = old })
	for _, entry := range []string{"./", "THE PROJECT"} {
		for _, src := range []string{"shop.yaml", "./shop.yaml", "../proj/shop.yaml", "THE PROJECT/shop.yaml", "https://example.com/shop.yaml"} {
			t.Run(entry+" from "+src, func(t *testing.T) {
				w := newRegistryWorld(t)
				put := strings.NewReplacer("THE PROJECT", w.project)
				body := put.Replace("version: 0\nname: shop\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"" + entry + "\"]\n")
				if err := os.WriteFile(filepath.Join(w.project, "shop.yaml"), []byte(body), 0o664); err != nil {
					t.Fatal(err)
				}
				importFetch = func(context.Context, string) ([]byte, error) { return []byte(body), nil }
				code, out, errs := run(t, "rules", "import", put.Replace(src))
				if code != identity.ExitOK || saved(t, w, "shop") != body {
					t.Fatalf("exit %d:\n%s%s", code, out, errs)
				}
				if code, out, errs := run(t, "rules", "check", "shop"); code != identity.ExitOK {
					t.Errorf("the saved rules, checked in the project: exit %d:\n%s%s", code, out, errs)
				}
			})
		}
	}
}

// TestRulesImportSaysWhatIsWrongOfTheFileGiven: rules that would let the agent write the saved copy itself are refused
// before anything is saved, and a fault is named in the file the person has to change.
func TestRulesImportSaysWhatIsWrongOfTheFileGiven(t *testing.T) {
	w := newRegistryWorld(t)
	for name, c := range map[string]struct{ rules, want, fix string }{
		"the saved rules' own folder": {"fs:\n  write: [\"" + w.user + "\"]\n", "error: shop.yaml:5:11: fs.write \"" + w.user + "\" contains the ",
			"fix: narrow the entry: the saved rules must stay out of the agent's reach\n"},
		"a key no rules have": {"not_a_key: 1\n", "error: shop.yaml:4:1: ", ""},
		"no YAML":             {"fs: [\n", "error: shop.yaml:", ""},
	} {
		if err := os.WriteFile("shop.yaml", []byte("version: 0\nname: shop\ncommand: [\"/bin/sh\"]\n"+c.rules), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(t, "rules", "import", "shop.yaml")
		if code != identity.ExitFinding || !strings.Contains(errs, c.want) || !strings.Contains(errs, c.fix) || !strings.Contains(out, "✗ Not imported") ||
			saved(t, w, "shop") != "" {
			t.Errorf("%s: exit %d, want 1, %q and %q:\n%s%s", name, code, c.want, c.fix, out, errs)
		}
	}
}

// TestRulesImportNameForms: a comment after the name, and a file that starts with the document marker.
func TestRulesImportNameForms(t *testing.T) {
	w, src := importWorld(t, "x.yaml", "version: 0\nname: lab # the lab\ncommand: [\"/bin/sh\"]\n")
	if code, out, errs := run(t, "rules", "import", src); code != identity.ExitOK || saved(t, w, "lab") == "" {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	w, src = importWorld(t, "lab2.yaml", "---\nversion: 0\ncommand: [\"/bin/sh\"]\n")
	if code, out, errs := run(t, "rules", "import", src); code != identity.ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if got := saved(t, w, "lab2"); !strings.HasPrefix(got, "---\nname: lab2\n") {
		t.Errorf("saved rules:\n%s", got)
	}
}

// TestRulesImportSaysTheVM: from a Mac the rules land in Tego's VM, and the line says so.
func TestRulesImportSaysTheVM(t *testing.T) {
	_, src := importWorld(t, "lab.yaml", importRules)
	t.Setenv("TEGO_HOST_KIND", "")
	t.Setenv("TEGO_ON_MAC", "1")
	code, out, errs := run(t, "rules", "import", src)
	if code != identity.ExitOK || !strings.Contains(out, "✓ Imported lab into Tego's VM: ") {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
}

func TestCurlWhy(t *testing.T) {
	if got := curlWhy(22); !strings.Contains(got, "no such file") {
		t.Errorf("22: %q", got)
	}
	if got := curlWhy(99); got != "curl stopped with status 99" {
		t.Errorf("99: %q", got)
	}
}
