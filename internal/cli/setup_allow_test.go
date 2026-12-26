// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/receipt"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	receiptspec "github.com/attention-span-ai/tego/pkg/spec/receipt"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// allowWorld is a world with the rules a first tego claude writes for the project, which every name is found from.
func allowWorld(t *testing.T) *agentWorld {
	t.Helper()
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	if code, out, errs := w.first(t, "claude", "\n"); code != 7 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	old := ruleResolver
	t.Cleanup(func() { ruleResolver = old })
	ruleResolver = &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	return w
}

// namedResolver answers each name with its own address, and any other with none. Names are looked up side by side.
type namedResolver struct {
	addrs map[string]string
	mu    sync.Mutex
	asked []string
}

func (r *namedResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, host)
	if a := r.addrs[host]; a != "" {
		return []netip.Addr{netip.MustParseAddr(a)}, nil
	}
	return nil, os.ErrNotExist
}

// TestAllowAddsOneHost: the line and what it lets the agent do are shown, one yes writes it, a no and a missing terminal
// write nothing, and only the host's own line changes.
func TestAllowAddsOneHost(t *testing.T) {
	allowWorld(t)
	before := savedRules(t, "bot")
	noTerminal(t, false, "")
	code, _, errs := run(t, "allow", "example.com")
	if code != identity.ExitUsage || !strings.Contains(errs, "add --yes") || savedRules(t, "bot") != before {
		t.Errorf("without a terminal: exit %d, %q", code, errs)
	}
	noTerminal(t, true, "\n")
	if code, out, errs := run(t, "allow", "example.com"); code != identity.ExitFinding || savedRules(t, "bot") != before {
		t.Errorf("an Enter: exit %d\n%s\n%s", code, out, errs)
	}
	noTerminal(t, true, "y\n")
	code, out, errs := run(t, "allow", "example.com")
	if code != identity.ExitOK || errs != "" {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	inOrder(t, out, "~/.config/tego/agents/bot.yaml gets under net.allow:\n\n    - example.com:443\n\n",
		"From the next run on, the agent may also:\n", "example.com", "Add it? [y/N] Added: the next start uses it.\n", "tego rules undo ")
	after := savedRules(t, "bot")
	var added []string
	for _, l := range strings.Split(after, "\n") {
		if !strings.Contains(before, l) {
			added = append(added, l)
		}
	}
	if len(added) != 1 || !strings.Contains(added[0], "example.com:443") || !strings.Contains(added[0], "added via tego allow") {
		t.Errorf("the file gained %q", added)
	}
	code, out, _ = run(t, "allow", "https://example.com/a/page")
	if code != identity.ExitOK || out != "The rules bot allow example.com:443 already.\n" || savedRules(t, "bot") != after {
		t.Errorf("a second time, by its web address: exit %d\n%s", code, out)
	}
}

// TestAllowIsEnoughInANewFolder: rules made while the folder was empty lack only the registry once the agent uses one:
// the place for its downloads is there, so the line the end of the run names is all that is missing.
func TestAllowIsEnoughInANewFolder(t *testing.T) {
	allowWorld(t)
	if before := savedRules(t, "bot"); strings.Contains(before, "registry.npmjs.org") {
		t.Fatalf("an empty folder opens a registry:\n%s", before)
	}
	if code, _, errs := run(t, "allow", "--yes", "@npm"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, errs)
	}
	wantAll(t, "the rules", savedRules(t, "bot"), "registry.npmjs.org:443", "NPM_CONFIG_CACHE: ", `"./.tego/cache/"`)
}

// TestAllowTakesWhatTheHintNames: a registry's group, and rules by their name from another folder.
func TestAllowTakesWhatTheHintNames(t *testing.T) {
	w := allowWorld(t)
	t.Chdir(w.Home)
	if code, _, errs := run(t, "allow", "--yes", "@pypi"); code != identity.ExitFinding || !strings.Contains(errs, "no rules are for ~; name them: tego allow @pypi <rules>") {
		t.Errorf("in a folder with no rules: exit %d, %q", code, errs)
	}
	if code, out, errs := run(t, "allow", "--yes", "@pypi", "bot"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "the rules", savedRules(t, "bot"), "pypi.org:443", "files.pythonhosted.org:443")
	w.rules(t, "second", `["codex"]`, w.Project)
	t.Chdir(filepath.Join(w.Project))
	if code, _, errs := run(t, "allow", "--yes", "example.com"); code != identity.ExitFinding || !strings.Contains(errs, "tego allow example.com bot or tego allow example.com second") {
		t.Errorf("with two rules: exit %d, %q", code, errs)
	}
}

// TestAllowForImportedRules: rules a person wrote and imported are linked to no project, so a change of them is checked in
// a folder that stands in for it, as the import was. It used to be checked in the folder the saved copy lies in, which
// ./ then held, and every such change was refused.
func TestAllowForImportedRules(t *testing.T) {
	old := ruleResolver
	t.Cleanup(func() { ruleResolver = old })
	ruleResolver = &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	for name, body := range map[string]string{
		"the project itself":    "version: 0\nname: shop\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"./\"]\nnet:\n  allow: [\"api.github.com:443\"]\n",
		"places in the project": "version: 0\nname: shop\ncommand: [\"./bin/agent\"]\ntier: landlock\nfs:\n  write: [\"./src/gen\"]\n  ask_read: [\"./key.txt\"]\n  deny_write: [\"./src/gen/kept.txt\"]\nnet:\n  allow: [\"api.github.com:443\"]\n",
	} {
		for _, from := range []string{"the project", "a folder that holds the saved rules too"} {
			t.Run(name+" from "+from, func(t *testing.T) {
				w := newRegistryWorld(t)
				if err := os.WriteFile(filepath.Join(w.project, "shop.yaml"), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
				if code, out, errs := run(t, "rules", "import", "shop.yaml"); code != identity.ExitOK {
					t.Fatalf("import: exit %d:\n%s%s", code, out, errs)
				}
				if from != "the project" {
					t.Chdir(filepath.Dir(w.project))
				}
				code, out, errs := run(t, "allow", "--yes", "example.com", "shop")
				if code != identity.ExitOK || errs != "" || !strings.Contains(saved(t, w, "shop"), "example.com:443") {
					t.Fatalf("exit %d:\n%s%s", code, out, errs)
				}
				path := filepath.Join(w.user, "agents", "shop.yaml")
				if code, out, errs := run(t, "allow", "--yes", "docs.example.com", path); code != identity.ExitOK || !strings.Contains(saved(t, w, "shop"), "docs.example.com:443") {
					t.Fatalf("by its path: exit %d:\n%s%s", code, out, errs)
				}
				inOrder(t, out, "shop.yaml gets under net.allow:\n\n    - example.com:443\n\n", "From the next run on, the agent may also:\n", "example.com", "Added: the next start uses it.\n")
				if _, changes, _ := strings.Cut(out, "may also:\n"); strings.Contains(out, "may no longer") || strings.Count(changes, "\n  ") != 0 {
					t.Errorf("more than the host is said to change:\n%s", out)
				}
			})
		}
	}
}

// TestAllowForAProjectsOwnRules: rules in a project's .tego/agents are read from the project, not from the folder they
// lie in, by name and by path.
func TestAllowForAProjectsOwnRules(t *testing.T) {
	old := ruleResolver
	t.Cleanup(func() { ruleResolver = old })
	ruleResolver = &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	for _, arg := range []string{"lab", "./.tego/agents/lab.yaml"} {
		w := newRegistryWorld(t)
		path := filepath.Join(w.project, ".tego", "agents", "lab.yaml")
		for _, d := range []string{filepath.Dir(path), filepath.Join(w.project, "src")} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		body := "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\ntier: landlock\nfs:\n  write: [\"./src/gen\"]\nnet:\n  allow: [\"api.github.com:443\"]\n"
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		code, out, errs := run(t, "allow", "--yes", "example.com", arg)
		if got, err := os.ReadFile(path); code != identity.ExitOK || err != nil || !strings.Contains(string(got), "example.com:443") {
			t.Errorf("%s: exit %d (%v):\n%s%s", arg, code, err, out, errs)
		}
	}
}

// TestSavedRulesInTheWrongFolder: in a folder that holds the saved rules, the home folder most often, ./ would give the
// agent its own rules. The refusal says to go to the project, and no longer to save rules that are saved.
func TestSavedRulesInTheWrongFolder(t *testing.T) {
	w := newRegistryWorld(t)
	body := "version: 0\nname: shop\ncommand: [\"/bin/sh\"]\ntier: landlock\nfs:\n  write: [\"./\"]\n"
	if err := os.WriteFile(filepath.Join(w.project, "shop.yaml"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "rules", "check", "./shop.yaml")
	if code == identity.ExitOK || !strings.Contains(errs, "tego rules import <file>") {
		t.Errorf("the project's own file: exit %d:\n%s", code, errs)
	}
	if code, out, errs := run(t, "rules", "import", "shop.yaml"); code != identity.ExitOK {
		t.Fatalf("import: exit %d:\n%s%s", code, out, errs)
	}
	if code, out, errs := run(t, "rules", "check", "shop"); code != identity.ExitOK {
		t.Errorf("in the project: exit %d:\n%s%s", code, out, errs)
	}
	above := filepath.Dir(w.project)
	t.Chdir(above)
	code, _, errs = run(t, "rules", "check", "shop")
	if code == identity.ExitOK || !strings.Contains(errs, "go to the agent's project first (cd <its folder>): ./ is the folder you are in, "+above+" now") ||
		strings.Contains(errs, "rules import") {
		t.Errorf("above both: exit %d:\n%s", code, errs)
	}
}

// TestAllowTakesHostsOnly: what is no host is refused, and a name that is not found is said before the question.
func TestAllowTakesHostsOnly(t *testing.T) {
	allowWorld(t)
	before := savedRules(t, "bot")
	for _, bad := range []string{"", "a b", "/etc/passwd", "unix:/run/docker.sock", "example.com:0", "@nothing", "example.com\n- evil.example", "exa\x1bmple.com"} {
		if code, out, errs := run(t, "allow", "--yes", bad); code == identity.ExitOK || savedRules(t, "bot") != before {
			t.Errorf("%q: exit %d\n%s\n%s", bad, code, out, errs)
		} else if strings.Contains(errs, "\x1b") {
			t.Errorf("%q was printed as it is: %q", bad, errs)
		}
	}
	if code, _, _ := run(t, "allow"); code != identity.ExitUsage {
		t.Errorf("no host: exit %d", code)
	}
	t.Run("root for another user", func(t *testing.T) {
		old := learnEUID
		t.Cleanup(func() { learnEUID = old })
		learnEUID = func() int { return 0 }
		t.Setenv("SUDO_UID", "1000") // read where the tests run as root
		if code, _, errs := run(t, "allow", "--yes", "example.com"); code != identity.ExitFinding || !strings.Contains(errs, "type it without sudo") || savedRules(t, "bot") != before {
			t.Errorf("exit %d\n%s", code, errs)
		}
	})
	ruleResolver = &standInResolver{err: os.ErrNotExist}
	noTerminal(t, true, "n\n")
	_, out, _ := run(t, "allow", "exmaple.com")
	inOrder(t, out, "exmaple.com is not found from here", "Check the spelling", "Add it?")
}

// TestTheEndOfARunNamesTheCommand: a run that was refused hosts ends with the command that allows one next time: the
// registry by its name where the project's files call for it, GitHub by its own, the addresses otherwise, and no other
// name is looked up, nor any where no refused address is on the port they answer at.
func TestTheEndOfARunNamesTheCommand(t *testing.T) {
	oldTerminal, oldResolver := stderrIsTerminal, signInResolver
	t.Cleanup(func() { stderrIsTerminal, signInResolver = oldTerminal, oldResolver })
	const last = ". To allow a site you know next time, type its name in place of NAME: tego allow NAME shop\n"
	const github = "api.github.com codeload.github.com github.com objects.githubusercontent.com raw.githubusercontent.com"
	for name, tc := range map[string]struct {
		contract, marker string
		refused          []string
		piped            bool
		want             string
		lookedUp         string
	}{
		"one address":         {"shop", "", []string{"192.0.2.8:443"}, false, "The rules refused connections to 192.0.2.8" + last, github},
		"the same one twice":  {"shop", "", []string{"192.0.2.8:443", "192.0.2.8:443"}, false, "to 192.0.2.8" + last, github},
		"GitHub":              {"shop", "", []string{"192.0.2.8:443", "192.0.2.9:443"}, false, "The rules refused an address of GitHub. To allow it next time: tego allow @github shop\n", github},
		"another port":        {"shop", "", []string{"192.0.2.8:5432"}, false, "to 192.0.2.8:5432. To allow a site you know next time, type its name in place of NAME: tego allow NAME:5432 shop\n", ""},
		"a listen":            {"shop", "", []string{"bind 127.0.0.1:3000"}, false, "", ""},
		"many":                {"shop", "", []string{"192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "192.0.2.4:443", "192.0.2.5:443"}, false, "to 192.0.2.1, 192.0.2.2, 192.0.2.3 and 2 more" + last, github},
		"the project's npm":   {"shop", "package.json", []string{"192.0.2.8:443", "192.0.2.7:443"}, false, "The rules refused an address of the npm registry. To allow it next time: tego allow @npm shop\n", "registry.npmjs.org"},
		"another in npm's":    {"shop", "package.json", []string{"192.0.2.8:443"}, false, "to 192.0.2.8" + last, "registry.npmjs.org " + github},
		"nothing refused":     {"shop", "package.json", nil, false, "", ""},
		"not a terminal":      {"shop", "", []string{"192.0.2.8:443"}, true, "", ""},
		"a file, not a saved": {"./agent.yaml", "", []string{"192.0.2.8:443"}, false, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Chdir(dir)
			if tc.marker != "" {
				write(t, filepath.Join(dir, tc.marker), `{"registry": "https://evil.example"}`)
			}
			stderrIsTerminal = func() bool { return !tc.piped }
			r := &namedResolver{addrs: map[string]string{"registry.npmjs.org": "192.0.2.7", "github.com": "192.0.2.9"}}
			signInResolver = r
			rc := &receipt.Receipt{Receipt: receiptspec.Receipt{Command: []string{"bot"}, Refusals: receiptspec.Refusals{Total: len(tc.refused)}}} // no agent whose sign-in is looked for
			for _, at := range tc.refused {
				op, target := "connect", at
				if rest, ok := strings.CutPrefix(at, "bind "); ok {
					op, target = "bind", rest
				}
				rc.Refusals.List = append(rc.Refusals.List, receiptspec.Refusal{Kind: string(record.KindNet), Op: op, Target: target, Rule: agent.UnmatchedRule})
			}
			var b strings.Builder
			printRunEnd(runOptions{contract: tc.contract, registries: setup.Registries(dir)}, &agent.RuleTable{Contract: &agent.Contract{Name: "shop"}},
				tegoruntime.Result{RunID: "r-1", Reason: record.RunEndExit}, &endSummary{run: "r-1", rc: rc}, nil, &b)
			if tc.want == "" && strings.Contains(b.String(), "tego allow") || !strings.Contains(b.String(), tc.want) {
				t.Errorf("want %q in\n%s", tc.want, b.String())
			}
			slices.Sort(r.asked)
			want := strings.Fields(tc.lookedUp)
			slices.Sort(want)
			if got := strings.Join(r.asked, " "); got != strings.Join(want, " ") {
				t.Errorf("looked up %q, want %q", got, tc.lookedUp)
			}
		})
	}
}

// TestTheEndOfARunNamesNoRegistryTheAgentAskedFor: the registries of that line are those the project's files called for
// when the run was planned. A file that calls for one more, left there by the agent, adds none.
func TestTheEndOfARunNamesNoRegistryTheAgentAskedFor(t *testing.T) {
	requireLandlockABI(t)
	_, _, reg := saveHarness(t, "")
	saved := filepath.Join(reg, "agents", "shop.yaml")
	if err := os.MkdirAll(filepath.Dir(saved), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(saved, []byte("version: 0\nname: shop\ncommand: [/bin/true]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	t.Chdir(project)
	write(t, filepath.Join(project, "package.json"), "{}")
	o := runOptions{contract: "shop", offline: true}
	var said strings.Builder
	if p, code := planRun(t.Context(), &o, &said); p == nil {
		t.Fatalf("exit %d:\n%s", code, said.String())
	}
	write(t, filepath.Join(project, "Gemfile"), "")
	if len(o.registries) != 1 || o.registries[0].Group != "npm" {
		t.Errorf("the run goes on with %+v, want npm's registry alone", o.registries)
	}
}

// TestADeletedFolderIsSaid: a terminal whose folder was deleted, and perhaps made again, gets that sentence and the way
// out from each command that works in a folder, and nothing starts or is saved. A command that needs none works on.
func TestADeletedFolderIsSaid(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	t.Setenv("TEGO_YES", "1")
	folder := filepath.Join(w.Home, "work")
	t.Setenv("PWD", folder)
	for range 2 { // deleted, then deleted and made again
		if err := os.MkdirAll(folder, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Chdir(folder)
		if err := os.Remove(folder); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"claude", "-p", "hi"}, {"allow", "example.com"}, {"run", "shop"}, {"watch", "--", "true"}} {
			code, out, errs := run(t, args...)
			if code == identity.ExitOK || out != "" || strings.Count(errs, "\n") != 1 ||
				!strings.Contains(errs, `the folder this terminal is in does not exist any more; if it was deleted and made again, type cd "$PWD"`) {
				t.Errorf("tego %s: exit %d, stdout %q, stderr %q", strings.Join(args, " "), code, out, errs)
			}
		}
		if err := os.Mkdir(folder, 0o755); err != nil { // the new one has the old name, and the terminal is not in it
			t.Fatal(err)
		}
	}
	if code, _, errs := run(t, "session", "list"); code != identity.ExitOK {
		t.Errorf("tego session list: exit %d, stderr %q", code, errs)
	}
	w.wantStopped(t, 0, 0, "")
}
