// SPDX-License-Identifier: Apache-2.0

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
	if code != identity.ExitOK || strings.Contains(out, "isn't installed") {
		t.Errorf("exit %d:\n%s%s", code, out, errs)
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
	body := "version: 0\nname: lab\ncommand: [\"./bin/agent\"]\nfs:\n  write: [\"./src/gen\"]\n"
	w, src := importWorld(t, "lab.yaml", body)
	if code, out, errs := run(t, "rules", "import", src); code != identity.ExitOK {
		t.Fatalf("exit %d:\n%s%s", code, out, errs)
	}
	if saved(t, w, "lab") != body {
		t.Errorf("saved rules:\n%s", saved(t, w, "lab"))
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
