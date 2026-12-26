// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// first is tego AGENT WORDS typed at a terminal in the folder the test is in, with the answers a person gives.
func (w *agentWorld) first(t *testing.T, agent, answers string, words ...string) (int, string, string) {
	t.Helper()
	a := guideAgents[slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.isNamed(agent) })]
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := agentStart{agent: a, words: words}.ask(t.Context(), m, linkedRules(m, a), strings.NewReader(answers), &out, &errs, false)
	return code, out.String(), errs.String()
}

// wantStopped checks that nothing started and that no rules were saved.
func (w *agentWorld) wantStopped(t *testing.T, want, code int, out string) {
	t.Helper()
	if code != want || len(*w.ran) != 0 {
		t.Fatalf("exit %d, ran %q, want %d and nothing started\n%s", code, *w.ran, want, out)
	}
	if saved, _ := filepath.Glob(filepath.Join(w.Home, ".config/tego/agents/*")); len(saved) != 0 {
		t.Errorf("rules were saved: %q\n%s", saved, out)
	}
}

// TestTheFirstStartIsOneScreenAndOneKey: a project with no rules, an agent that is installed and signed in: the whole
// first start is the screen and Enter, and the next one asks nothing.
func TestTheFirstStartIsOneScreenAndOneKey(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	shop := w.folder(t, "shop")
	if err := os.WriteFile(filepath.Join(shop, "package.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(shop)
	code, out, errs := w.first(t, "claude", "\n", "--resume")
	w.wantRun(t, code, errs, shop, "shop", "--", "claude", "--resume")
	const want = `
  Claude Code in ~/shop, under these rules:

    Changes files in      ~/shop
    Never reads           your saved logins and keys, and this project's .env files
    Reaches               Claude's API, the npm registry,
                          servers it starts on this computer
    Login                 set in this window

  Enter starts it · c changes something · Ctrl-C stops
       ✓ Saved these rules as shop
           Change them: tego setup
           Claude Code first asks if you trust this folder. Choose Yes with the arrow keys, then press Enter: "No, exit" may be selected.
  Watch it in your browser: tego dashboard

`
	if out != want || errs != "" {
		t.Errorf("the first start says\n%s\nand on stderr %q, want\n%s", out, errs, want)
	}
	if ignored, err := os.ReadFile(filepath.Join(shop, setup.IgnoreFile)); err != nil || !strings.Contains(string(ignored), "\n/claude/\n") {
		t.Errorf("git would take the agent's sessions: %q, %v", ignored, err)
	}
	if fileExistsLstat(filepath.Join(shop, ".gitignore")) {
		t.Error("the project's own .gitignore was made")
	}

	code, out, errs = run(t, "claude")
	w.wantRun(t, code, errs, shop, "shop")
	if want := "Claude Code in ~/shop, under the rules shop. Change them: tego setup\n"; out != "" || errs != want {
		t.Errorf("the second start says %q and %q, want only %q", out, errs, want)
	}
}

// TestNothingIsMadeBeforeEnter: a person who leaves the screen, and input that ends, start nothing and save nothing.
func TestNothingIsMadeBeforeEnter(t *testing.T) {
	for _, answers := range []string{"", "x\n", "c\n6\n"} {
		w := newAgentWorld(t)
		t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
		before := namesBelow(t, w.Home)
		code, out, _ := w.first(t, "claude", answers)
		w.wantStopped(t, identity.ExitFinding, code, out)
		wantAll(t, "the end", out, "✗ Stopped. Run tego claude to pick up again.")
		if after := namesBelow(t, w.Home); !slices.Equal(after, before) {
			t.Errorf("after %q the home holds %q, before %q", answers, after, before)
		}
	}
}

func namesBelow(t *testing.T, dir string) (names []string) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		names = append(names, p)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return names
}

// TestAPasteDoesNotStartTheAgent: the terminal is asked to mark a paste while the screen waits, and no longer once the
// person has left it.
func TestAPasteDoesNotStartTheAgent(t *testing.T) {
	const on, off = "\x1b[?2004h", "\x1b[?2004l"
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	t.Setenv("TERM", "xterm-256color")
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	master, slave := scopePTY(t)
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80}); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen strings.Builder
	shown := func() string {
		mu.Lock()
		defer mu.Unlock()
		return seen.String()
	}
	go func() {
		b := make([]byte, 4096)
		for {
			n, err := master.Read(b)
			mu.Lock()
			seen.Write(b[:n])
			mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	claude := guideAgents[slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.isNamed("claude") })]
	done := make(chan int, 1)
	go func() { done <- agentStart{agent: claude}.ask(t.Context(), m, nil, slave, slave, slave, true) }()
	testutil.Eventually(t, func() bool { return strings.Contains(shown(), startKeys) || len(done) > 0 }, "the start screen")
	if len(done) > 0 {
		t.Fatalf("it ended with %d:\n%s", <-done, shown())
	}
	if before, _, _ := strings.Cut(shown(), startKeys); strings.LastIndex(before, on) <= strings.LastIndex(before, off) {
		t.Errorf("pastes are not marked while the screen waits: %q", before)
	}
	if _, err := master.Write([]byte("\x1b[200~npm test\r\x1b[201~\x03")); err != nil {
		t.Fatal(err)
	}
	code := <-done
	w.wantStopped(t, identity.ExitFinding, code, shown())
	testutil.Eventually(t, func() bool {
		_, after, _ := strings.Cut(shown(), startKeys)
		return strings.Contains(after, off)
	}, "the end of the marks")
}

// TestTheRulesOnTheScreenAreTheOnesSaved: a rules file of the person's own that changes while the screen waits is saved as
// the screen showed it.
func TestTheRulesOnTheScreenAreTheOnesSaved(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	mine := filepath.Join(w.folder(t, "mine"), "mine.yaml")
	const head = "version: 0\nname: mine\ncommand: [\"claude\"]\nfs:\n  write: [\"./\"]\n"
	write := func(net string) {
		if err := os.WriteFile(mine, []byte(head+net), 0o600); err != nil {
			t.Error(err)
		}
	}
	write("net:\n  allow: [\"api.anthropic.com:443\"]\n")
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	claude := guideAgents[slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.isNamed("claude") })]
	var out, errs bytes.Buffer
	in := io.MultiReader(strings.NewReader("c\n"), strings.NewReader("2\n"), strings.NewReader("4\n"), strings.NewReader(mine+"\n"),
		readerFunc(func(b []byte) (int, error) {
			write("net: {mode: open}\n")
			return copy(b, "\n"), io.EOF
		}))
	code := agentStart{agent: claude}.ask(t.Context(), m, nil, in, &out, &errs, false)
	w.wantRun(t, code, errs.String(), w.Project, "mine")
	if saved := savedRules(t, "mine"); strings.Contains(saved, "open") || !strings.Contains(saved, "api.anthropic.com") {
		t.Errorf("the rules saved are not the ones shown:\n%s\n%s", saved, &out)
	}
}

type readerFunc func(b []byte) (int, error)

func (f readerFunc) Read(b []byte) (int, error) { return f(b) }

// TestTheScreenNamesTheKindOfCodexLogin: the rules differ by it.
func TestTheScreenNamesTheKindOfCodexLogin(t *testing.T) {
	w := newAgentWorld(t)
	saveCodexLogin(t, w.Home)
	_, out, _ := w.first(t, "codex", "")
	wantAll(t, "the screen", out, "Login                 your ChatGPT plan, "+savedHere)
}

// TestTheScreenNamesTheLoginOfTheRules: rules made for an API key stay with it when a ChatGPT login is saved later, and
// a key that is saved is not asked for.
func TestTheScreenNamesTheLoginOfTheRules(t *testing.T) {
	const asks = "Codex first asks how to sign in"
	w := newAgentWorld(t)
	key := saveCodexKey(t, w.Home)
	code, out, errs := w.first(t, "codex", "\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	wantAll(t, "the first start", out, "Reaches               OpenAI's API", "Login                 your API key, "+savedHere)
	if strings.Contains(out, asks) {
		t.Errorf("the key that is saved is asked for:\n%s", out)
	}
	saveCodexLogin(t, w.Home)
	_, out, _ = runGuide(t, "")
	wantAll(t, "with both logins", out, "Reaches               OpenAI's API", "Login                 your API key, "+savedHere)
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	_, out, _ = runGuide(t, "\n")
	wantAll(t, "with the key gone", out, "Login                 Codex asks for your key when it starts", asks)
}

// TestAFolderThatCannotBeWritten: the project question says why it comes.
func TestAFolderThatCannotBeWritten(t *testing.T) {
	if testutil.RerunAsOrdinaryUser(t) {
		return // root writes everywhere
	}
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	theirs := w.folder(t, "theirs")
	if err := os.Chmod(theirs, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Chdir(theirs)
	_, out, _ := w.first(t, "claude", "")
	inOrder(t, out, "You cannot change files in ~/theirs.", "Which project should Claude Code work in?")
	if strings.Contains(out, "This folder") {
		t.Errorf("it is offered all the same:\n%s", out)
	}
}

// TestTheFirstStartOfPi: its key is pasted once, shown nowhere, and the second start asks nothing.
func TestTheFirstStartOfPi(t *testing.T) {
	w := newAgentWorld(t)
	fakeProgram(t, "pi")
	for _, v := range []string{"ANTHROPIC_OAUTH_TOKEN", "OPENAI_API_KEY"} {
		t.Setenv(v, "")
	}
	code, out, errs := w.first(t, "pi", "\n1\nsk-ant-api03-made-up\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	inOrder(t, out, "Pi in ~/bot, under these rules:", "Login                 you paste a key once", startKeys, "✓ Saved these rules as bot")
	if strings.Contains(out+errs, "sk-ant-api03-made-up") {
		t.Errorf("the key was printed:\n%s%s", out, errs)
	}
	if !w.direct(t, "pi") {
		t.Error("the second start asks")
	}
}

// TestTheFirstStartSignsIn: with no login the sign-in comes after Enter, is saved without a question, and the run gets it,
// not the older one the window holds.
func TestTheFirstStartSignsIn(t *testing.T) {
	w := newAgentWorld(t)
	prev := guideSetupToken
	t.Cleanup(func() { guideSetupToken = prev })
	guideSetupToken = func(context.Context, string, string) (string, error) { return "sk-ant-oat01-new-0123456789", nil }
	code, out, errs := w.first(t, "claude", "\n1\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	inOrder(t, out, "Login                 you sign in once, in your browser or with a key", startKeys, "✓ Logged in to Claude Code",
		"Saved in ~/.config/tego/agent.env, which only you can open.", "To remove it, delete the line CLAUDE_CODE_OAUTH_TOKEN there. Another login: tego setup, c, Login.",
		"✓ Saved these rules as bot")

	t.Setenv("ANTHROPIC_API_KEY", "old-key")
	t.Chdir(w.folder(t, "other"))
	code, out, errs = w.first(t, "claude", "c\n3\n2\n1\n\n") // Login, log in again, in the browser
	w.wantRun(t, code, errs, filepath.Join(w.Home, "other"), "other")
	if _, set := os.LookupEnv("ANTHROPIC_API_KEY"); set || savedLogin(w.Home, "CLAUDE_CODE_OAUTH_TOKEN") == "" {
		t.Errorf("the run was given the older login:\n%s", out)
	}
}

// TestASecondAgentInAFolder: rules that start another agent stay, and the new ones say which name they got.
func TestASecondAgentInAFolder(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	w.rules(t, "bot", `["codex"]`, w.Project)
	before := savedRules(t, "bot")
	code, out, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot-claude")
	wantAll(t, "the screen", out, "bot is there already and stays as it is: it runs Codex. These rules are named bot-claude.")
	if savedRules(t, "bot") != before {
		t.Error("the other agent's rules changed")
	}
	code, _, errs = run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "bot-claude")
}

// TestTheHomeIsNoProject: in the home, in Tego's own folder, in an agent's and in any hidden one of the home, the project
// question comes first.
func TestTheHomeIsNoProject(t *testing.T) {
	for _, at := range []string{"", ".config/tego/agents", ".claude/projects/x", ".ssh", ".local/share/x", ".config/systemd/user"} {
		w := newAgentWorld(t)
		t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
		t.Chdir(w.folder(t, at))
		code, out, errs := w.first(t, "claude", "1\n\n")
		sample := filepath.Join(w.Home, guideSample)
		w.wantRun(t, code, errs, sample, guideSample)
		inOrder(t, out, "Which project should Claude Code work in?", "Claude Code in ~/tego-sample, under these rules:", startKeys,
			"Next time", "cd "+sample+" && tego claude")
		if strings.Contains(out, "This folder") {
			t.Errorf("~/%s is offered as a project:\n%s", at, out)
		}
	}
}

// TestTheFirstStartFromAMac: typed on the Mac, nobody chose the VM's folder, so the project is asked for, with what
// brings a folder of the Mac in, and the line for the next time is one the Mac takes. In tego shell the folder is theirs.
func TestTheFirstStartFromAMac(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	t.Setenv("TEGO_ON_MAC", "1")
	code, out, errs := w.first(t, "claude", "2\nc\n5\n") // this folder; don't start now
	if code != identity.ExitOK || len(*w.ran) != 0 {
		t.Fatalf("exit %d, ran %q\n%s%s", code, *w.ran, out, errs)
	}
	inOrder(t, out, "For a folder of your Mac, type tego setup on your Mac", "Which project should Claude Code work in?",
		"A folder in Tego's VM", "✓ Saved these rules as bot")
	if last := lineWith(out, "Next time"); !strings.HasSuffix(last, " tego claude") || strings.Contains(last, "cd ") {
		t.Errorf("the line for the Mac is %q", last)
	}

	t.Setenv("TEGO_MAC_SHELL", "1")
	t.Chdir(w.folder(t, "other"))
	code, out, errs = w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, filepath.Join(w.Home, "other"), "other")
	if strings.Contains(out, "Which project") {
		t.Errorf("in tego shell the folder was asked for:\n%s", out)
	}
}

// TestAMachineThatCannotShowsNoScreen: the person reads why, and what explains it, never rules that cannot be held.
func TestAMachineThatCannotShowsNoScreen(t *testing.T) {
	w := newAgentWorld(t)
	outsideShell(t, probeAnswer{outside: true, scopeError: "no manager"})
	code, out, _ := w.first(t, "claude", "\n")
	w.wantStopped(t, identity.ExitFinding, code, out)
	wantAll(t, "outside", out, "Tego can't supervise agents started from this shell.", "then run tego claude again")
	outsideShell(t, probeAnswer{})
	code, out, _ = w.first(t, "claude", "\n")
	w.wantStopped(t, identity.ExitFinding, code, out)
	wantAll(t, "not ready", out, "This machine can't run supervised agents yet. tego machine check shows why.")
	if strings.Contains(out, "under these rules") {
		t.Errorf("the screen was shown:\n%s", out)
	}
	outsideShell(t, probeAnswer{tier: backend.TierLandlock})
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	code, _, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot")
}

// TestTheFirstStartTakesNoProgramOfTheProject: a claude the project brings is named, and is not even asked its version.
func TestTheFirstStartTakesNoProgramOfTheProject(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	marker := filepath.Join(w.Home, "ran")
	writeExecutable(t, filepath.Join(w.Project, "claude"), "#!/bin/sh\n: > "+marker+"\n")
	t.Setenv("PATH", w.Project+":"+os.Getenv("PATH"))
	code, out, _ := w.first(t, "claude", "\n")
	w.wantStopped(t, identity.ExitFinding, code, out)
	wantAll(t, "the reason", out, "belongs to this project")
	if fileExistsLstat(marker) {
		t.Error("the project's claude was started")
	}
}

// TestTheProgramsOfTheHomeAreThePersonsOwn: a terminal opens in the home, where the agents' installers put them and a
// version manager puts Node.js: neither tego claude nor tego setup calls them the project's there, in a folder that holds
// the home, or in / (a container). A program that a relative folder on the PATH brings is refused there as anywhere.
func TestTheProgramsOfTheHomeAreThePersonsOwn(t *testing.T) {
	w := newAgentWorld(t)
	node := filepath.Join(w.Home, ".nvm/versions/node/v24/bin/node")
	writeExecutable(t, node, "#!/bin/sh\necho v24.1.0\n")
	writeExecutable(t, filepath.Join(w.Home, ".local/bin/codex"), "#!/usr/bin/env node\n")
	path := filepath.Dir(node) + ":" + os.Getenv("PATH")
	for _, at := range []string{w.Home, filepath.Dir(w.Home), "/"} {
		t.Chdir(at)
		t.Setenv("PATH", path)
		for _, program := range []string{"claude", "codex", "node"} {
			if why := programOfProject(program, w.Home); why != "" {
				t.Errorf("in %s: %s", at, why)
			}
		}
		t.Setenv("PATH", mustRel(t, at, filepath.Join(w.Home, ".local/bin"))+":"+path)
		if why := programOfProject("claude", w.Home); !strings.Contains(why, "belongs to this project") {
			t.Errorf("in %s, a claude from a relative folder: %q", at, why)
		}
	}
	writeExecutable(t, filepath.Join(w.Project, "node_modules/.bin/node"), "#!/bin/sh\n")
	t.Setenv("PATH", filepath.Join(w.Project, "node_modules/.bin")+":"+path)
	t.Chdir(w.Home)
	if why := programOfProject("codex", w.Home); why != "" {
		t.Errorf("in the home, before a project is picked: %s", why)
	}
	if why := programOfProject("codex", w.Home, w.Project); !strings.Contains(why, "the first node on your PATH") {
		t.Errorf("in the home, for a project with a node of its own: %q", why)
	}
	t.Chdir(w.Project)
	if why := programOfProject("codex", w.Home); !strings.Contains(why, "the first node on your PATH") {
		t.Errorf("in a project, a node of its own: %q", why)
	}
}

// TestAStartTypedInTheHome is the first start where a terminal opens: the person picks their project there, and the agent
// of ~/.local/bin starts in it. A project that has a claude of its own on the PATH is refused once it is picked, before
// the sign-in would start that program.
func TestAStartTypedInTheHome(t *testing.T) {
	w := newAgentWorld(t)
	t.Chdir(w.Home)
	t.Run("a claude of the picked project", func(t *testing.T) {
		theirs := filepath.Join(w.folder(t, "theirs"), "node_modules/.bin")
		marker := filepath.Join(w.Home, "ran")
		writeExecutable(t, filepath.Join(theirs, "claude"), "#!/bin/sh\necho \"$@\" >> "+marker+"\n")
		t.Setenv("PATH", theirs+":"+os.Getenv("PATH"))
		code, out, _ := w.first(t, "claude", "2\n~/theirs\n\n")
		w.wantStopped(t, identity.ExitFinding, code, out)
		wantAll(t, "the reason", out, "~/theirs", "belongs to this project")
		if b, _ := os.ReadFile(marker); strings.Contains(string(b), "setup-token") {
			t.Errorf("the project's claude was started: %s", b)
		}
	})
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	code, out, errs := w.first(t, "claude", "2\n~/bot\n\n")
	w.wantRun(t, code, out+errs, w.Project, "bot")
	wantAll(t, "the screen", out, "Claude Code in ~/bot, under these rules:")
}

func mustRel(t *testing.T, from, to string) string {
	t.Helper()
	rel, err := filepath.Rel(from, to)
	if err != nil {
		t.Fatal(err)
	}
	return rel
}

// TestTheAgentsVersionIsAskedOutsideTheProject: what the agent's first line starts it with is looked at as the agent is,
// and the version and an install line are asked in no folder of the person's.
func TestTheAgentsVersionIsAskedOutsideTheProject(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	said := filepath.Join(w.Home, "said")
	theirs := t.TempDir()
	writeExecutable(t, filepath.Join(theirs, "claude"), "#!/usr/bin/env node\n")
	writeExecutable(t, filepath.Join(w.Project, "node_modules/.bin/node"), "#!/bin/sh\n: > "+said+"\n")
	t.Setenv("PATH", filepath.Join(w.Project, "node_modules/.bin")+":"+theirs+":"+os.Getenv("PATH"))
	code, out, _ := w.first(t, "claude", "\n")
	w.wantStopped(t, identity.ExitFinding, code, out)
	wantAll(t, "the reason", out, "the first node on your PATH", "belongs to this project")
	if fileExistsLstat(said) {
		t.Error("the project's node was started")
	}
	written := filepath.Join(w.Project, "node_modules/.bin/node")
	writeExecutable(t, filepath.Join(theirs, "claude"), "#!"+written+"\n")
	code, out, _ = w.first(t, "claude", "\n")
	w.wantStopped(t, identity.ExitFinding, code, out)
	wantAll(t, "the reason", out, written+" belongs to this project")

	writeExecutable(t, filepath.Join(theirs, "says"), "#!/bin/sh\npwd > "+said+"\necho 1.2.3\n")
	if got := guideVersion(t.Context(), filepath.Join(theirs, "says")); got != "1.2.3" {
		t.Errorf("the version is %q", got)
	}
	if b, _ := os.ReadFile(said); string(b) != "/\n" {
		t.Errorf("the version was asked in %q", b)
	}
	var log bytes.Buffer
	if err := guideInstall(t.Context(), "pwd", &log); err != nil || log.String() != "/\n" {
		t.Errorf("an installer runs in %q (%v)", log.String(), err)
	}
}

// TestPickedRulesOutliveAnotherAnswer: Read-only review, chosen under c, holds for the project and the agent chosen after
// it, and Base development chosen again takes its place.
func TestPickedRulesOutliveAnotherAnswer(t *testing.T) {
	for name, tc := range map[string]struct {
		then, title string
		review      bool
	}{
		"another project":        {"c\n1\n3\n~/two\n\n", "Claude Code in ~/two", true},
		"another agent":          {"c\n4\n2\n\n", "Codex in ~/bot", true},
		"Base development again": {"c\n2\n1\nc\n1\n3\n~/two\n\n", "Claude Code in ~/two", false},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t)
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
			saveCodexLogin(t, w.Home)
			w.folder(t, "two")
			_, out, errs := w.first(t, "claude", "c\n2\n2\n"+tc.then)
			if len(*w.ran) != 1 {
				t.Fatalf("ran %q\n%s%s", *w.ran, out, errs)
			}
			last := out[max(0, strings.LastIndex(out, tc.title)):]
			if strings.Contains(last, "/.tego/") != tc.review { // only the agent's own folder
				t.Errorf("the last screen, want read-only %v:\n%s", tc.review, last)
			}
		})
	}
}

// TestRulesThatDoNotWorkHere: a mistake in the saved rules is said in one line with what repairs it, and the person can
// take others there; leaving changes nothing.
func TestRulesThatDoNotWorkHere(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("HOME", w.Home)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	code, _, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	const broken = "version: 0\nname: bot\ncommand: [claude\n"
	if err := os.WriteFile(filepath.Join(w.Home, ".config/tego/agents/bot.yaml"), []byte(broken), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, start := range []func(string) (int, string, string){
		func(answers string) (int, string, string) { return w.first(t, "claude", answers) },
		func(answers string) (int, string, string) { return runGuide(t, answers) },
	} {
		code, out, errs := start("5\n") // nothing
		if code != identity.ExitFinding || len(*w.ran) != 0 || errs != "" || savedRules(t, "bot") != broken {
			t.Fatalf("exit %d, ran %q\n%s\n%s", code, *w.ran, out, errs)
		}
		inOrder(t, out, "✗ The rules bot do not work here: line ", "To edit them: tego rules edit ~/.config/tego/agents/bot.yaml\n",
			"What do you want to change?")
		if strings.Contains(out, startKeys) {
			t.Errorf("rules that do not work are offered:\n%s", out)
		}
	}
	code, out, errs := w.first(t, "claude", "2\n1\n\n2\n") // Rules, Base development, Enter, replace the file
	w.wantRun(t, code, errs, w.Project, "bot")
	inOrder(t, out, "do not work here", "under these rules:", startKeys, "✓ Saved these rules as bot")
}

// TestTheRepairNamesTheFolder: the entries of rules are read from the folder the command is typed in.
func TestTheRepairNamesTheFolder(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("HOME", w.Home)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	w.rules(t, "bot", "[claude", w.Project)
	t.Chdir(w.Home)
	_, out, _ := runGuide(t, "2\n~/bot\n5\n") // a folder of their own; nothing
	inOrder(t, out, "✗ The rules bot do not work here", "To edit them: cd "+w.Project+" && tego rules edit ~/.config/tego/agents/bot.yaml\n")
}

// TestBrokenRulesOfAnotherAgent: rules with a mistake whose text names another agent are that agent's: they are not said
// to be this one's, and the new ones do not take their place.
func TestBrokenRulesOfAnotherAgent(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	w.rules(t, "bot", "[codex", w.Project)
	before := savedRules(t, "bot")
	code, out, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot-claude")
	wantAll(t, "the screen", out, "bot is there already and stays as it is: it runs Codex. These rules are named bot-claude.")
	if strings.Contains(out, "do not work here") || savedRules(t, "bot") != before {
		t.Errorf("the other agent's rules are taken for this one's:\n%s\n%s", out, savedRules(t, "bot"))
	}
}

// TestAFolderAnEarlierRunMadeALink: each folder the rules name beside the project itself. What a run puts in its place
// does not choose where the next one may write.
func TestAFolderAnEarlierRunMadeALink(t *testing.T) {
	for name, c := range map[string]struct{ says, helps string }{
		".tego/claude": {"never through a link", "remove the link"},
		".tego/cache":  {"never through a link", "remove the link"},
		".tego":        {"never through a link", "remove the link"},
		"node_modules": {"is a link an agent may change", "take the entry out of fs.write"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t)
			t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
			if err := os.WriteFile(filepath.Join(w.Project, "package.json"), []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			code, _, errs := w.first(t, "claude", "\n")
			w.wantRun(t, code, errs, w.Project, "bot")
			outside, at := w.folder(t, "private"), filepath.Join(w.Project, name)
			if err := os.Rename(at, filepath.Join(w.Home, "before")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, at); err != nil {
				t.Fatal(err)
			}
			if name == ".tego" {
				for _, d := range []string{"claude", "cache", "tmp"} {
					w.folder(t, "private/"+d)
				}
			}
			code, out, errs := run(t, "rules", "check", "bot")
			if code == identity.ExitOK || !strings.Contains(out+errs, c.says) {
				t.Errorf("tego rules check: exit %d\n%s%s", code, out, errs)
			}
			code, out, _ = runGuide(t, "5\n") // nothing
			inOrder(t, out, "✗ The rules bot do not work here: line ", c.says, "What helps: "+c.helps, "To edit them: tego rules edit ")
			if code != identity.ExitFinding || strings.Contains(out, startKeys) {
				t.Errorf("tego setup offers rules that lead to %s: exit %d\n%s", outside, code, out)
			}
		})
	}
}

// TestAProjectInsideAnotherAgentsProject: an agent that works in ~/mono may put a link in the place of ~/mono/web, which
// has rules of its own. Those do not follow it: the next start there is a first one, with the folder it is on the screen
// and nothing made in it before a yes.
func TestAProjectInsideAnotherAgentsProject(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	mono, web := w.folder(t, "mono"), w.folder(t, "mono/web")
	for _, dir := range []string{web, mono} {
		t.Chdir(dir)
		code, _, errs := w.first(t, "claude", "\n")
		w.wantRun(t, code, errs, dir, filepath.Base(dir))
	}
	private := w.folder(t, "private")
	if err := os.Rename(web, filepath.Join(mono, "old")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(private, web); err != nil {
		t.Fatal(err)
	}
	t.Chdir(web)
	if w.direct(t, "claude") {
		t.Error("the agent starts in the folder the link leads to")
	}
	code, out, _ := w.first(t, "claude", "\x03")
	if len(*w.ran) != 0 || code == identity.ExitOK {
		t.Errorf("exit %d, ran %q", code, *w.ran)
	}
	wantAll(t, "the screen", out, "Changes files in      ~/private\n", startKeys,
		"This folder is ~/private. The way here goes through the link ~/mono/web, which an agent under the rules mono may have made.")
	if made, err := os.ReadDir(private); err != nil || len(made) != 0 {
		t.Errorf("in ~/private before a yes: %v, %v", made, err)
	}
	t.Chdir(w.Home)
	code, out, errs := run(t, "rules", "check", "web")
	if code == identity.ExitOK || !strings.Contains(out+errs, "goes through the link "+web+", which an agent under the rules mono may have made") {
		t.Errorf("tego rules check web: exit %d\n%s%s", code, out, errs)
	}
}

// TestAPersonsOwnLinkInAFolderWithRules: ~/code/bot is a link the person made, and an agent works in ~/code. The screen
// says so once; from then on tego claude starts there at once, by that way and in the folder itself.
func TestAPersonsOwnLinkInAFolderWithRules(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	code, link, folder := w.folder(t, "code"), filepath.Join(w.Home, "code", "bot"), w.folder(t, "disk/bot")
	if err := os.Symlink(folder, link); err != nil {
		t.Fatal(err)
	}
	const says = "The way here goes through the link ~/code/bot, which an agent under the rules code may have made."
	start := func(dir, keys string) string {
		t.Helper()
		t.Chdir(dir)
		*w.ran = nil
		rc, out, errs := w.first(t, "claude", keys)
		w.wantRun(t, rc, errs, dir, filepath.Base(dir))
		return out
	}
	if out := start(link, "\n"); strings.Contains(out, says) {
		t.Errorf("before anyone works in ~/code:\n%s", out)
	}
	start(code, "\n")
	t.Chdir(link)
	if w.direct(t, "claude") {
		t.Fatal("rules for ~/code are there now, and the start says nothing of the link")
	}
	if out := start(link, "\n"); !strings.Contains(out, says) || strings.Contains(out, "Overwrite it?") {
		t.Errorf("one question, and why it is asked:\n%s", out)
	}
	for _, dir := range []string{link, folder} {
		t.Chdir(dir)
		if !w.direct(t, "claude") {
			t.Errorf("%s: asked again", dir)
		}
	}
}

// TestNobodyIsAskedThroughAnAgentsLink: TEGO_YES=1 answers no question about a link that another agent may have made.
func TestNobodyIsAskedThroughAnAgentsLink(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	w.rules(t, "mono", `["claude"]`, w.folder(t, "mono"))
	web := filepath.Join(w.Home, "mono", "web")
	if err := os.Symlink(w.folder(t, "private"), web); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(web, "package.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(web)
	t.Setenv("TEGO_YES", "1")
	code, out, errs := run(t, "claude")
	if code == identity.ExitOK || len(*w.ran) != 0 || !strings.Contains(out+errs, "the link ~/mono/web, which an agent under the rules mono may have made") {
		t.Errorf("exit %d, ran %q\n%s%s", code, *w.ran, out, errs)
	}
}

// TestAWriteEntryInAnotherAgentsProject (ADR 0207): rules may write a folder that lies in the project of other rules. Where
// that folder became a link, an agent there may have made it: tego rules check refuses the rules, and so does tego run.
func TestAWriteEntryInAnotherAgentsProject(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "mono", `["claude"]`, w.folder(t, "mono"))
	shared := w.folder(t, "mono/shared")
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (registry.Save{Places: registry.Places{User: m.Registry.Value}, Name: "web", Text: []byte("version: 0\nname: web\n" +
		"command: [claude]\ntier: landlock\nfs: {write: [./, ~/mono/shared/]}\nnet: {mode: open}\n")}).Write(); err != nil {
		t.Fatal(err)
	}
	if err := registry.WriteProject(m.Registry.Value, "web", w.folder(t, "web")); err != nil {
		t.Fatal(err)
	}
	for _, linked := range []bool{false, true} {
		if linked {
			if err := os.Remove(shared); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(w.folder(t, "private"), shared); err != nil {
				t.Fatal(err)
			}
		}
		const says = "is a link an agent under the rules mono may change"
		code, out, errs := run(t, "rules", "check", "web")
		if (code != identity.ExitOK) != linked || strings.Contains(out+errs, says) != linked {
			t.Errorf("linked %t: tego rules check: exit %d\n%s%s", linked, code, out, errs)
		}
		var said bytes.Buffer
		if _, _, _, code := compileForRun(t.Context(), runOptions{contract: "web", offline: true}, m, &said); (code != identity.ExitOK) != linked ||
			strings.Contains(said.String(), says) != linked {
			t.Errorf("linked %t: tego run: exit %d\n%s", linked, code, &said)
		}
	}
}

// TestAPersonsOwnLinkedFolder: a second checkout may share node_modules by a link that was there before any run. The
// rules are made without that folder, so the project is taken as it is and the shared one is not written.
func TestAPersonsOwnLinkedFolder(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	if err := os.WriteFile(filepath.Join(w.Project, "package.json"), []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(w.folder(t, "main/node_modules"), filepath.Join(w.Project, "node_modules")); err != nil {
		t.Fatal(err)
	}
	code, out, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	wantAll(t, "the screen", out, "Changes files in      ~/bot\n")
	if rules := savedRules(t, "bot"); strings.Contains(rules, "node_modules") {
		t.Errorf("the rules name the linked folder:\n%s", rules)
	}
}

// TestTheRulesOwnFoldersAreMadeAgain: where the project's .tego folder is gone, tego setup and tego allow take the rules
// as they are: the next run makes it.
func TestTheRulesOwnFoldersAreMadeAgain(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	code, _, errs := w.first(t, "claude", "\n")
	w.wantRun(t, code, errs, w.Project, "bot")
	if err := os.Rename(filepath.Join(w.Project, ".tego"), filepath.Join(w.Home, "gone")); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runGuide(t, "c\n5\n") // don't start now
	if code != identity.ExitOK || !strings.Contains(out, "under the rules bot:") {
		t.Errorf("tego setup: exit %d\n%s\n%s", code, out, errs)
	}
	if code, out, errs := run(t, "allow", "--yes", "example.com"); code != identity.ExitOK {
		t.Errorf("tego allow: exit %d\n%s\n%s", code, out, errs)
	}
}

// TestSaveAndStartLater: "Don't start now" saves the rules and says what starts the agent. No login was given then, so
// the first start at a terminal shows these rules and asks for it, the next one starts, and a script is asked nothing.
func TestSaveAndStartLater(t *testing.T) {
	w := newAgentWorld(t)
	code, out, _ := w.first(t, "claude", "c\n5\n")
	if code != identity.ExitOK || len(*w.ran) != 0 {
		t.Fatalf("exit %d, ran %q\n%s", code, *w.ran, out)
	}
	wantAll(t, "the end", out, "✓ Saved these rules as bot", "Next time", "&& tego claude")
	if strings.Contains(out, "How do you want to log in") || strings.Contains(out, "Watch it") {
		t.Errorf("it went on as if it started:\n%s", out)
	}

	before := savedRules(t, "bot")
	if w.direct(t, "claude") {
		t.Error("at a terminal the agent starts without a login")
	}
	code, _, errs := run(t, "claude")
	w.wantRun(t, code, errs, w.Project, "bot")

	prev := guideSetupToken
	t.Cleanup(func() { guideSetupToken = prev })
	guideSetupToken = func(context.Context, string, string) (string, error) { return "sk-ant-oat01-new-0123456789", nil }
	code, out, errs = w.first(t, "claude", "\n1\n", "--resume")
	w.wantRun(t, code, errs, w.Project, "bot", "--", "claude", "--resume")
	inOrder(t, out, "Claude Code in ~/bot, under the rules bot:", "Login                 you sign in once", startKeys, "✓ Logged in to Claude Code")
	if savedRules(t, "bot") != before {
		t.Error("the sign-in changed the saved rules")
	}
	if !w.direct(t, "claude") {
		t.Error("with the login saved the agent does not start directly")
	}
}

// direct reports whether tego AGENT typed at a terminal starts without a question.
func (w *agentWorld) direct(t *testing.T, agent string) bool {
	t.Helper()
	a := guideAgents[slices.IndexFunc(guideAgents, func(a guideAgent) bool { return a.isNamed(agent) })]
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	return agentStart{agent: a}.direct(m, linkedRules(m, a), true)
}

// TestNoLoginIsAskedForWhereNoneIsNeeded: rules that hand the agent no login, a model at another address, a login the
// agent made in its own folder, another key the rules name, and Codex with an API key, which it asks for itself.
func TestNoLoginIsAskedForWhereNoneIsNeeded(t *testing.T) {
	const keep = "env: {keep: [CLAUDE_CODE_OAUTH_TOKEN, ANTHROPIC_AUTH_TOKEN]"
	for name, tc := range map[string]struct {
		agent, rules string
		make         func(t *testing.T, w *agentWorld)
		direct       bool
	}{
		"a login that is not there": {"claude", keep + "}\nnet: {allow: [\"api.anthropic.com:443\"]}\n", nil, false},
		"every address open":        {"claude", keep + "}\nnet: {mode: open}\n", nil, false},
		"no login in the rules":     {"claude", "net: {mode: open}\n", nil, true},
		"a model on this machine":   {"claude", keep + "}\nnet: {allow: [\"127.0.0.1:11434\"]}\n", nil, true},
		"another address for it":    {"claude", keep + ", set: {ANTHROPIC_BASE_URL: \"http://127.0.0.1:11434\"}}\nnet: {mode: open}\n", nil, true},
		"another key":               {"claude", keep + "}\nnet: {mode: open}\n", func(t *testing.T, _ *agentWorld) { t.Setenv("ANTHROPIC_AUTH_TOKEN", "x") }, true},
		"signed in in the project": {"claude", keep + "}\nnet: {mode: open}\n", func(t *testing.T, w *agentWorld) {
			if err := os.WriteFile(filepath.Join(w.folder(t, "bot/.tego/claude"), ".credentials.json"), []byte(`{"a":"made up"}`), 0o600); err != nil {
				t.Fatal(err)
			}
		}, true},
		"Codex, a ChatGPT plan": {"codex", "env: {set: {CODEX_HOME: \"/home/x/.local/share/tego/codex-chatgpt\"}}\nnet: {mode: open}\n", nil, false},
		"Codex, signed in":      {"codex", "env: {set: {CODEX_HOME: \"/home/x/.local/share/tego/codex-chatgpt\"}}\nnet: {mode: open}\n", func(t *testing.T, w *agentWorld) { saveCodexLogin(t, w.Home) }, true},
		"Codex, an API key":     {"codex", "env: {set: {CODEX_HOME: \"/home/x/.local/share/tego/codex-api-key\"}}\nnet: {mode: open}\n", nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			w := newAgentWorld(t)
			path := w.rules(t, "bot", `["`+tc.agent+`"]`, w.Project)
			if err := os.WriteFile(path, []byte("version: 0\nname: bot\ncommand: [\""+tc.agent+"\"]\n"+tc.rules), 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.make != nil {
				tc.make(t, w)
			}
			if got := w.direct(t, tc.agent); got != tc.direct {
				t.Errorf("starts directly: %v, want %v", got, tc.direct)
			}
		})
	}
}

// TestAnotherAgentGetsNoWordsOfTheFirst: under c the person takes another agent, and what they typed for the first one is
// not given to it, which one line says.
func TestAnotherAgentGetsNoWordsOfTheFirst(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	saveCodexLogin(t, w.Home)
	code, out, errs := w.first(t, "claude", "c\n4\n2\n\n", "--resume")
	w.wantRun(t, code, errs, w.Project, "bot")
	wantAll(t, "the screen", out, "Codex in ", "Reaches               ChatGPT, servers it starts on this computer\n",
		"The words after tego claude were for Claude Code: Codex starts without them.")
}

// TestSeveralRulesAskWhich: one question, and then the run.
func TestSeveralRulesAskWhich(t *testing.T) {
	w := newAgentWorld(t)
	w.rules(t, "alpha", `["claude"]`, w.Project)
	w.rules(t, "zeta", `["claude"]`, w.Project)
	code, out, errs := w.first(t, "claude", "2\n")
	w.wantRun(t, code, errs, w.Project, "zeta")
	wantAll(t, "the question", out, "Which rules?")
	wantAll(t, "the line", errs, "under the rules zeta.")
}

// TestWithoutATerminal: a script gets one line that says what to do; with TEGO_YES=1 it gets the screen's own rules, said
// on stderr. What takes a person (a project, an installer, a sign-in, rules that are there) is refused.
func TestWithoutATerminal(t *testing.T) {
	w := newAgentWorld(t)
	code, _, errs := run(t, "claude", "-p", "hi")
	w.wantRefused(t, code, errs, "no rules for Claude Code in", "type tego claude in a terminal once, or set TEGO_YES=1")
	code, _, errs = run(t, "run", "claude")
	w.wantRefused(t, code, errs, "no rules for Claude Code in", "TEGO_YES=1")

	t.Setenv("TEGO_YES", "1")
	code, _, errs = run(t, "claude", "-p", "hi")
	w.wantRefused(t, code, errs, "there is no login for Claude Code, and TEGO_YES=1 signs nobody in")
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	t.Run("the home", func(t *testing.T) {
		t.Chdir(w.Home)
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "~ is not a project folder")
	})
	t.Run("not installed", func(t *testing.T) {
		prev := guideLookPath
		t.Cleanup(func() { guideLookPath = prev })
		guideLookPath = func(string) (string, error) { return "", os.ErrNotExist }
		prevInstall := guideInstall
		t.Cleanup(func() { guideInstall = prevInstall })
		guideInstall = func(context.Context, string, io.Writer) error { t.Error("an installer ran"); return nil }
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "claude is not installed, and TEGO_YES=1 installs nothing")
	})
	t.Run("a program of the project", func(t *testing.T) {
		writeExecutable(t, filepath.Join(w.Project, "bin/claude"), "#!/bin/sh\n")
		t.Setenv("PATH", filepath.Join(w.Project, "bin")+":"+os.Getenv("PATH"))
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "belongs to this project", "["+config.CodeUntrusted+"]")
	})
	t.Run("rules of that name", func(t *testing.T) {
		dir := w.folder(t, "taken")
		w.rules(t, "taken", `["claude"]`, "")
		t.Chdir(dir)
		code, _, errs := run(t, "claude")
		w.wantRefused(t, code, errs, "rules named taken are there already, and TEGO_YES=1 replaces none")
	})

	code, out, errs := run(t, "claude", "-p", "hi")
	w.wantRun(t, code, errs, w.Project, "bot", "--", "claude", "-p", "hi")
	inOrder(t, errs, "TEGO_YES=1: nobody is asked, so Tego takes these rules.", "Reaches               Claude's API", "✓ Saved these rules as bot")
	if out != "" {
		t.Errorf("stdout, which a script reads, holds %q", out)
	}
	code, _, errs = run(t, "claude", "-p", "hi")
	w.wantRun(t, code, errs, w.Project, "bot", "--", "claude", "-p", "hi")
	if strings.Contains(errs, "TEGO_YES") {
		t.Errorf("rules that are there are used without a word:\n%s", errs)
	}
}
