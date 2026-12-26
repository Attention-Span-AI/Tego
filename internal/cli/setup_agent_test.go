// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/guide/guidetest"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// agentWorld is a home with a project folder, the test's working directory, and a stand-in claude and codex on PATH.
// ran collects what tego run would have been given; nothing starts.
type agentWorld struct {
	*guidetest.Fixture
	ran *[][]string
	dir string // the working directory of the last run
}

func newAgentWorld(t *testing.T) *agentWorld {
	t.Helper()
	w := &agentWorld{Fixture: onFixture(t, guidetest.Fresh), ran: new([][]string)}
	noLogins(t)
	bin := filepath.Join(w.Home, ".local/bin") // where their own installers put them
	writeExecutable(t, filepath.Join(bin, "claude"), "#!/bin/sh\nexit 0\n")
	writeExecutable(t, filepath.Join(bin, "codex"), "#!/bin/sh\nexit 0\n")
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	old, oldResolver := agentRun, ruleResolver
	t.Cleanup(func() { agentRun, ruleResolver = old, oldResolver })
	ruleResolver = failingHosts{}
	agentRun = func(ctx context.Context, args []string, _, _ io.Writer) int {
		if in, _ := ctx.Value(scopeKey{}).(scopeInvocation); !slices.Equal(in.argv, append([]string{"tego", "run"}, args...)) {
			t.Errorf("a user scope would start %q, not tego run %q", in.argv, args)
		}
		m, _, err := loadMachine(config.TrustWarn)
		if err != nil {
			t.Fatal(err)
		}
		name := args[len(args)-1]
		if i := slices.Index(args, "--"); i > 0 {
			name = args[i-1]
		}
		ref, rerr := resolveContract(name, false, m)
		broken := rerr != nil && strings.HasPrefix(rerr.Path, m.Registry.Value) // tego run says what is wrong with the person's own file
		if !broken && (rerr != nil || ref.entry.Registry != registry.User) {
			t.Errorf("tego run %s would refuse the name or take other rules: %+v, %v", name, ref.entry, rerr)
		}
		var said bytes.Buffer
		if _, refused := rulesBeforeScope(runOptions{contract: name}, &said); refused && !broken {
			t.Errorf("tego run %s refuses the rules: %s", name, &said)
		}
		*w.ran = append(*w.ran, args)
		w.dir, _ = os.Getwd()
		return 7 // the agent's own exit code
	}
	return w
}

// rules saves rules named name that start command, linked to dir unless it is "".
func (w *agentWorld) rules(t *testing.T, name, command, dir string) string {
	t.Helper()
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	path, err := registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: name,
		Text: []byte("version: 0\nname: " + name + "\ncommand: " + command + "\nnet: {mode: open}\n")}.Write()
	if err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		if err := registry.WriteProject(m.Registry.Value, name, dir); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// folder makes a folder under the home and returns it.
func (w *agentWorld) folder(t *testing.T, rel string) string {
	t.Helper()
	dir := filepath.Join(w.Home, rel)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// wantRun checks that the last command started exactly tego run args, in dir.
func (w *agentWorld) wantRun(t *testing.T, code int, errs, dir string, args ...string) {
	t.Helper()
	if code != 7 || len(*w.ran) != 1 || !slices.Equal((*w.ran)[0], args) || !sameDir(w.dir, dir) {
		t.Fatalf("exit %d, ran %q in %s, want tego run %q in %s\n%s", code, *w.ran, w.dir, args, dir, errs)
	}
	*w.ran = nil
}

// wantRefused checks that nothing started and that stderr says each of the words.
func (w *agentWorld) wantRefused(t *testing.T, code int, errs string, words ...string) {
	t.Helper()
	if code != identity.ExitError || len(*w.ran) != 0 {
		t.Fatalf("exit %d, ran %q, want 125 and nothing started\n%s", code, *w.ran, errs)
	}
	wantAll(t, "stderr", errs, words...)
}

// TestTheAgentsNameStartsItUnderTheFoldersRules: tego claude in a folder with rules asks nothing: it says one line and
// runs those rules, and every word after the name goes to the agent, -h too.
func TestTheAgentsNameStartsItUnderTheFoldersRules(t *testing.T) {
	w := newAgentWorld(t)
	shop := w.folder(t, "shop/src/deep")
	shop = filepath.Dir(filepath.Dir(shop))
	w.rules(t, "shop", `["claude"]`, shop)
	w.rules(t, "elsewhere", `["claude"]`, w.folder(t, "other"))
	t.Chdir(shop)

	code, out, errs := run(t, "claude")
	w.wantRun(t, code, errs, shop, "shop")
	if want := "Claude Code in ~/shop, under the rules shop. Change them: tego setup\n"; errs != want || out != "" {
		t.Errorf("stdout %q, stderr %q, want only %q", out, errs, want)
	}

	code, _, errs = run(t, "claude", "--resume", "-h", "--", "--tier", "x y")
	w.wantRun(t, code, errs, shop, "shop", "--", "claude", "--resume", "-h", "--", "--tier", "x y")

	t.Chdir(filepath.Join(shop, "src", "deep"))
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, shop, "shop")
	if !strings.HasSuffix(errs, " Change them: tego setup, typed there\nFor this folder alone: tego setup\n") {
		t.Errorf("below the project it says %q", errs)
	}
}

// TestAHostThatIsNotFoundStopsNoStart: in a network that answers for no package registry, or for nothing, one line says so
// and the agent starts as tego run --offline, the first time too, with the registry in its rules.
func TestAHostThatIsNotFoundStopsNoStart(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	if err := os.WriteFile(filepath.Join(w.Project, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	const npm = "registry.npmjs.org is not found from here: the agent starts without it."
	ruleResolver = failingHosts{"registry.npmjs.org": true}
	code, out, errs := w.first(t, "claude", "\n", "--resume")
	w.wantRun(t, code, errs, w.Project, "--offline", "bot", "--", "claude", "--resume")
	wantAll(t, "the screen", out, "the npm registry")
	wantAll(t, "stderr", errs, npm)
	if !strings.Contains(savedRules(t, "bot"), "registry.npmjs.org:443") {
		t.Error("the rules do not name the registry")
	}
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "--offline", "bot")
	wantAll(t, "stderr", errs, npm)

	ruleResolver = failingHosts{"registry.npmjs.org": true, "api.anthropic.com": true}
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "--offline", "bot")
	if !strings.HasSuffix(errs, "\napi.anthropic.com is not found from here. Is this computer online?\n") {
		t.Errorf("stderr %q", errs)
	}

	ruleResolver = failingHosts{}
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "bot")
	if strings.Contains(errs, "not found") {
		t.Errorf("stderr %q", errs)
	}
}

// TestAProjectBelowAnotherFolder: rules taken once in a folder of many projects are not those of each project in it, and
// a package of a monorepo keeps the monorepo's.
func TestAProjectBelowAnotherFolder(t *testing.T) {
	for name, tc := range map[string]struct {
		above, below string // the file that is in the folder with rules, and in the one below it
		own          bool
	}{
		"a repository in a plain folder":  {"", ".git", true},
		"a package in a plain folder":     {"", "package.json", true},
		"a plain folder in a plain one":   {"", "notes.txt", false},
		"a package of a repository":       {".git", "package.json", false},
		"a package of a package":          {"package.json", "go.mod", false},
		"a repository inside another one": {".git", ".git", true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t)
			above, here := w.folder(t, "docs"), w.folder(t, "docs/shop/src")
			for dir, f := range map[string]string{above: tc.above, filepath.Dir(here): tc.below} {
				if f == "" {
					continue
				}
				if err := os.WriteFile(filepath.Join(dir, f), nil, 0o600); err != nil {
					t.Fatal(err)
				}
			}
			w.rules(t, "docs", `["claude"]`, above)
			for _, dir := range []string{filepath.Dir(here), here} {
				t.Chdir(dir)
				_, _, allow := run(t, "allow", "192.0.2.7:443")
				t.Chdir(dir) // each command goes to its project
				code, _, errs := run(t, "claude")
				if tc.own {
					w.wantRefused(t, code, errs, "there are no rules for Claude Code in")
					wantAll(t, "tego allow", allow, "no rules are for ~/docs/shop")
					continue
				}
				w.wantRun(t, code, errs, above, "docs")
				wantAll(t, "the line", errs, "For this folder alone: tego setup")
				if strings.Contains(allow, "no rules are for") {
					t.Errorf("tego allow finds no rules: %s", allow)
				}
			}
		})
	}
}

// TestAProgramNamedLikeTheFolder: go build in shop writes the program shop, tego rules create names its agent.yaml shop,
// and the person's rules are named shop too. The first start, the later ones, tego run's own, and tego allow from a
// folder inside take the person's rules. The later starts go through tego run itself, up to the launch.
func TestAProgramNamedLikeTheFolder(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	shop := w.folder(t, "shop")
	put := func(rel, text string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(shop, rel), []byte(text), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const theirs = "version: 0\nname: shop\ncommand: [\"theirs\"]\nnet: {mode: open}\n"
	w.folder(t, "shop/.tego/agents")
	put("shop", "\x7fELF")
	put("agent.yaml", theirs)
	put(".tego/agents/shop.yaml", theirs)
	t.Chdir(shop)
	code, _, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, shop, "shop")

	inside := w.folder(t, "shop/src")
	if err := os.WriteFile(filepath.Join(inside, "shop"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(inside)
	old := ruleResolver
	t.Cleanup(func() { ruleResolver = old })
	ruleResolver = &standInResolver{addrs: []netip.Addr{netip.MustParseAddr("192.0.2.7")}}
	noTerminal(t, true, "y\n")
	if code, out, errs := run(t, "allow", "example.com"); code != identity.ExitOK || !strings.Contains(savedRules(t, "shop"), "example.com:443") {
		t.Errorf("tego allow: exit %d\n%s\n%s", code, out, errs)
	}

	// Rules that look up no host, for the run itself.
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(m.Registry.Value, "agents", "shop.yaml")
	if err := os.WriteFile(mine, []byte("version: 0\nname: shop\ncommand: [\"claude\"]\nnet: {mode: open}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := sandboxedLaunch(t)
	agentRun = nil
	place := scopePlacement
	t.Cleanup(func() { scopePlacement = place })
	scopePlacement = func() error { return nil }
	for i, words := range [][]string{{"claude"}, {"run", "shop"}, {"claude"}} {
		if i == 2 {
			put("agent.yaml", "agents: [writer]\n") // another tool's
		}
		t.Chdir(shop)
		code, _, errs := run(t, words...)
		if code != identity.ExitOK || len(*calls) != 1 || (*calls)[0].source == nil || (*calls)[0].source.Path != mine {
			t.Fatalf("tego %q: exit %d, launched %+v, want the rules in %s\n%s", words, code, *calls, mine, errs)
		}
		*calls = nil
	}
}

// TestAnAgentsWordsFollowItsOwnOptions: Codex is started with options of its own under Tego, and the person's words come
// after them. Rules that start the agent through a shell line have no place for words, and say so.
func TestAnAgentsWordsFollowItsOwnOptions(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "shop", `["codex", "--no-daemon", "--sandbox", "danger-full-access"]`, w.Project)
	w.rules(t, "line", `["/bin/sh", "-c", "claude --verbose | tee log"]`, w.Project)
	code, _, errs := run(t, "codex", "exec", "fix it")
	w.wantRun(t, code, errs, w.Project, "shop", "--", "codex", "--no-daemon", "--sandbox", "danger-full-access", "exec", "fix it")

	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "line")
	code, _, errs = run(t, "claude", "--resume")
	if code != identity.ExitUsage || len(*w.ran) != 0 {
		t.Errorf("exit %d, ran %q, want 2 and nothing started", code, *w.ran)
	}
	wantAll(t, "stderr", errs, "the rules line start Claude Code in a shell line", "tego run line -- claude --resume", "[usage]")
}

// TestWhichRulesTheAgentsNameTakes: the closest folder's rules for this agent; the home's own rules are not those of
// every folder in it; among several the ones named after the folder; rules that no longer load are still the folder's.
func TestWhichRulesTheAgentsNameTakes(t *testing.T) {
	w := newAgentWorld(t)
	outer, inner := w.folder(t, "work"), w.folder(t, "work/app")
	w.rules(t, "outer", `["claude"]`, outer)
	w.rules(t, "inner-codex", `["codex"]`, inner)
	w.rules(t, "everything", `["claude"]`, w.Home)
	t.Chdir(inner)
	code, _, errs := run(t, "claude")
	w.wantRun(t, code, errs, outer, "outer") // the inner folder's rules start another agent
	t.Chdir(inner)
	w.rules(t, "zeta", `["claude"]`, inner)
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, inner, "zeta")
	w.rules(t, "alpha", `["claude"]`, inner)
	code, _, errs = run(t, "claude")
	w.wantRefused(t, code, errs, "several rules start Claude Code in ~/work/app", "tego run alpha", "tego run zeta")
	w.rules(t, "app", `["claude"]`, inner)
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, inner, "app")

	link := filepath.Join(w.Home, "short")
	if err := os.Symlink(inner, link); err != nil {
		t.Fatal(err)
	}
	t.Chdir(link)
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, inner, "app")

	t.Chdir(w.folder(t, "unrelated"))
	code, _, errs = run(t, "claude")
	w.wantRefused(t, code, errs, "no rules for Claude Code in ~/unrelated yet")

	broken := w.folder(t, "broken")
	path := w.rules(t, "broken", `["claude"]`, broken)
	if err := os.WriteFile(path, []byte("version: 0\nname: broken\ncommand: [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(broken)
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, broken, "broken") // tego run says what is wrong with them
}

// TestARepositorysOwnRulesAreNotUsed: rules a folder brings with it do not decide what the agent may do there.
func TestARepositorysOwnRulesAreNotUsed(t *testing.T) {
	w := newAgentWorld(t)
	text := []byte("version: 0\nname: claude\ncommand: [\"claude\"]\nnet: {mode: open}\n")
	agents := filepath.Join(w.Project, registry.ProjectDir, registry.AgentsDir)
	if err := os.MkdirAll(agents, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{filepath.Join(w.Project, registry.ProjectFile), filepath.Join(agents, "claude.yaml")} {
		if err := os.WriteFile(p, text, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := registry.WriteProject(filepath.Join(w.Project, registry.ProjectDir), "claude", w.Project); err != nil {
		t.Fatal(err)
	}
	code, _, errs := run(t, "claude")
	w.wantRefused(t, code, errs, "no rules for Claude Code in")
}

// TestAProgramOfTheProjectIsNotStarted: when the first claude on the PATH is one the project brings, by its path, through
// a link, by a relative folder on the PATH or by an empty part of it, which is the folder the run is in, nothing starts,
// and the sentence names it.
func TestAProgramOfTheProjectIsNotStarted(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "shop", `["claude"]`, w.Project)
	bin := filepath.Join(w.Project, "node_modules", ".bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "claude"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(filepath.Join(bin, "claude"), filepath.Join(outside, "claude")); err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	for _, first := range []string{bin, outside, "node_modules/.bin"} {
		t.Setenv("PATH", first+":"+path)
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "belongs to this project", "nothing was started", "["+config.CodeUntrusted+"]")
	}
	t.Setenv("PATH", path+":"+bin)
	code, _, errs := run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "shop")

	if err := os.WriteFile(filepath.Join(w.Project, "claude"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{":" + path, "/nowhere::" + path, ".:" + path} {
		t.Setenv("PATH", p)
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "belongs to this project", "nothing was started", "["+config.CodeUntrusted+"]")
	}
	t.Setenv("PATH", path+":")
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "shop")
}

// TestTheAgentsNameIsRefusedWhereARunIs: inside a run, and as root for another user, nothing starts.
func TestTheAgentsNameIsRefusedWhereARunIs(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "shop", `["claude"]`, w.Project)
	t.Run("root for another user", func(t *testing.T) {
		old := learnEUID
		t.Cleanup(func() { learnEUID = old })
		learnEUID = func() int { return 0 }
		t.Setenv("SUDO_UID", "1000") // read where the tests run as root
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "without sudo", "[privilege]")
	})
	governedCaller(t, nil)
	code, _, errs := run(t, "claude")
	w.wantRefused(t, code, errs, "[governed]")
}

// TestRunTakesAnAgentsName: tego run claude is tego claude when no rules are named claude, with tego run's own options
// kept; rules named claude win there, and never for tego claude.
func TestRunTakesAnAgentsName(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "shop", `["claude"]`, w.Project)
	code, _, errs := run(t, "run", "claude", "--no-summary", "--record", "summary")
	w.wantRun(t, code, errs, w.Project, "--no-summary=true", "--record=summary", "shop")
	code, _, errs = run(t, "run", "claude", "--", "claude", "-p", "hi")
	w.wantRun(t, code, errs, w.Project, "shop", "--", "claude", "-p", "hi")

	w.rules(t, "claude", `["claude"]`, w.folder(t, "other"))
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "shop")
	if a, ok := agentNamed("claude"); ok {
		t.Errorf("tego run claude starts %s, not the rules named claude", a.label)
	}
}

// TestHelpOnAnAgentsNameIsTegos: tego help claude is Tego's own page, and starts nothing.
func TestHelpOnAnAgentsNameIsTegos(t *testing.T) {
	w := newAgentWorld(t)
	code, out, errs := run(t, "help", "claude")
	if code != identity.ExitOK || errs != "" || len(*w.ran) != 0 {
		t.Fatalf("exit %d, ran %q, stderr %q", code, *w.ran, errs)
	}
	wantAll(t, "tego help claude", out, "usage: tego claude", "Every word after claude goes to Claude Code", "tego run")
	_, out, _ = run(t, "help")
	for _, a := range guideAgents {
		if a.harness != "" && !strings.Contains(out, "Start "+a.label+" in this folder, under its rules\n") {
			t.Errorf("tego help does not name tego %s:\n%s", a.command, out)
		}
	}
}
