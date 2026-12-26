// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// guideStandIn is the tego the guide finds as itself in these walks: it says how it was started and what it was given.
const guideStandIn = `#!/bin/sh
echo "[run $* in ${PWD##*/}]"
echo "[token=${CLAUDE_CODE_OAUTH_TOKEN-unset}]"
case ":$PATH:" in *":$TEGO_TEST_AGENT_BIN:"*) echo "[the agent's folder is on PATH]" ;; esac
if [ "$TEGO_STANDIN" = wait ]; then
	echo $$ >"$TEGO_TEST_GUIDE_CHILD_PID"
	echo "[waiting]"
	exec sleep 300
fi
exit "${TEGO_STANDIN:-0}"
`

// guideStartRoutes are walks to the end of the guide on a terminal: whether the agent is started there, and what the
// window the person is in is told about finding tego.
func guideStartRoutes() map[string]struct {
	steps []guidePTYStep
	wants []string
	nots  []string
} {
	project := guidePTYStep{"Which project should Claude Code work in?", "\r"}
	start := []guidePTYStep{project, {startKeys, "\r"}}
	notNow := append([]guidePTYStep{project}, changeRow(4)...)
	run := "[run run tego-sample in tego-sample]"
	under, again := "Run Claude Code under Tego", "Run Claude Code again"
	missing := "This window does not find tego yet. Run this line first"
	return map[string]struct {
		steps []guidePTYStep
		wants []string
		nots  []string
	}{
		"start-yes": {start, []string{"Claude Code first asks if you trust this folder", run,
			"Next steps", again, "&& tego claude"}, []string{under, "did not", "Claude Code ended", missing}},
		"start-notnow":  {notNow, []string{"Next steps", under}, []string{"[run ", again, missing}},
		"start-refused": {start, []string{run, "Claude Code did not start: exit status 125", "Next steps", under}, []string{again}},
		"start-status":  {start, []string{run, "Claude Code ended (exit status 3).", "Next steps", again}, []string{under, "did not"}},
		"start-interrupted": {append(slices.Clone(start), guidePTYStep{"[waiting]", "\x03"}),
			[]string{"Claude Code ended (", "Next steps", again}, []string{under, "did not"}},
		// Claude Code is installed by the guide and signed in with a pasted token while the shell held an empty older one:
		// what the next steps would have had the person type goes into the run.
		"start-env": {[]guidePTYStep{
			pickClaude,
			{"Install Claude Code now?", "\r"},
			project,
			{startKeys, "\r"},
			{"How do you want to log in to Claude Code?", "\r"},
			{"Paste the token Claude Code printed", "test-token\r"}},
			[]string{run, "[token=unset]", "[the agent's folder is on PATH]", missing, `.local/bin:$PATH"`, again}, nil},
		"window-bash": {notNow, []string{missing + ":", `export PATH="`, `.local/bin:$PATH"`,
			"New windows find it once that line is in ~/.bashrc.", under}, nil},
		"window-zsh":   {notNow, []string{missing + ":", "New windows find it once that line is in ~/.zshrc."}, nil},
		"window-sh":    {notNow, []string{missing + ":", "New windows find it once that line is in ~/.profile."}, nil},
		"window-fish":  {notNow, []string{missing + " (fish keeps it):", `fish_add_path "`}, []string{"export PATH", "New windows"}},
		"window-found": {notNow, []string{under}, []string{missing, "export PATH"}},
		"window-other": {notNow, []string{missing + ":", `export PATH="`, `.local/bin:$PATH"`}, nil},
		// One Enter too many at the question before: it answers nothing here.
		"start-typed-ahead": {append([]guidePTYStep{{project.prompt, "\r\r"}}, changeRow(4)...),
			[]string{"Next steps", under}, []string{"[run ", again}},
	}
}

func TestGuideStartQuestion(t *testing.T) {
	for name, route := range guideStartRoutes() {
		t.Run(name, func(t *testing.T) { t.Parallel(); runGuideToEnd(t, name, route.steps, route.wants, route.nots...) })
	}
}

// guideStartHelper is the guide in the child process of TestGuideStartQuestion. The agent, its installer and tego itself
// are stand-ins, and the run is the guide's real one.
func guideStartHelper(t *testing.T, state string) {
	t.Helper()
	realRun := guideRun
	f := onFixture(t, "fresh")
	guideRun = realRun
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	noLogins(t)
	bin := filepath.Join(f.Home, localBin)
	standIn := filepath.Join(bin, "tego")
	writeExecutable(t, standIn, guideStandIn)
	t.Setenv("TEGO_TEST_AGENT_BIN", bin)
	prevSelf, prevShell, prevDashboard, prevInstall, prevToken, prevLook := guideSelf, guideShell, guideDashboard, guideInstall, guideSetupToken, guideLookPath
	t.Cleanup(func() {
		guideSelf, guideShell, guideDashboard, guideInstall, guideSetupToken, guideLookPath = prevSelf, prevShell, prevDashboard, prevInstall, prevToken, prevLook
	})
	guideSelf = func() (string, string) { return standIn, "" }
	shell := map[string]string{"window-zsh": "zsh", "window-fish": "fish", "window-sh": "sh"}[state]
	if shell == "" {
		shell = "bash"
	}
	guideShell = func() string { return shell }
	guideDashboard = func(context.Context, string, io.Writer) string { return "" }
	// The window finds tego unless the case is about one that does not.
	if strings.HasPrefix(state, "start-") && state != "start-env" || state == "window-found" {
		t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	}
	switch state {
	case "start-env":
		guideLookPath = func(name string) (string, error) {
			if name == "script" {
				return "", os.ErrNotExist
			}
			return prevLook(name)
		}
		guideInstall = func(context.Context, string, io.Writer) error {
			writeExecutable(t, filepath.Join(bin, "claude"), "#!/bin/sh\nexit 0\n")
			return nil
		}
		guideSetupToken = func(context.Context, string, string) (string, error) { return "", nil }
		t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "")
	default:
		fakeProgram(t, "claude")
		t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "test-login")
	}
	switch state {
	case "start-refused":
		t.Setenv("TEGO_STANDIN", "125")
	case "start-status":
		t.Setenv("TEGO_STANDIN", "3")
	case "start-interrupted":
		t.Setenv("TEGO_STANDIN", "wait")
	case "window-other":
		other := t.TempDir()
		writeExecutable(t, filepath.Join(other, "tego"), "#!/bin/sh\nexit 0\n")
		t.Setenv("PATH", other+":"+bin+":"+os.Getenv("PATH"))
	}
	t.Chdir(f.Home)
	ctx, stop := notifyContext()
	defer stop()
	if code := runSetupGuide(ctx, os.Stdin, os.Stdout, os.Stderr, true); code != identity.ExitOK {
		t.Fatalf("the guide ended with exit %d, want 0 however the run ended", code)
	}
}

func writeExecutable(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Error(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o700); err != nil {
		t.Error(err)
	}
}

// TestWindowPathLine: the line is the installer's, one line for every folder, with what stays special between double
// quotes escaped.
func TestWindowPathLine(t *testing.T) {
	for _, tc := range []struct {
		shell string
		dirs  []string
		want  string
	}{
		{"bash", []string{"/home/u/.local/bin"}, `export PATH="/home/u/.local/bin:$PATH"`},
		{"zsh", []string{"/opt/tego", "/home/u/.local/bin"}, `export PATH="/opt/tego:/home/u/.local/bin:$PATH"`},
		{"fish", []string{"/opt/tego", "/home/u/.local/bin"}, `fish_add_path "/opt/tego" "/home/u/.local/bin"`},
		{"bash", []string{"/a b/$x`y\"z\\"}, "export PATH=\"/a b/\\$x\\`y\\\"z\\\\:$PATH\""},
		{"fish", []string{"/a b/$x`y\"z\\"}, "fish_add_path \"/a b/\\$x`y\\\"z\\\\\""},
	} {
		if got := windowPathLine(tc.shell, tc.dirs); got != tc.want {
			t.Errorf("%s %q: %q, want %q", tc.shell, tc.dirs, got, tc.want)
		}
	}
}

// TestWindowStepsNameBothFolders: a window that lacks tego's folder and the agent's gets one line with both, and NixOS
// is told the system option.
func TestWindowStepsNameBothFolders(t *testing.T) {
	release := filepath.Join(t.TempDir(), "os-release")
	writeExecutable(t, release, "ID=nixos\n")
	t.Cleanup(nixos.UseOSRelease(release))
	prevShell := guideShell
	t.Cleanup(func() { guideShell = prevShell })
	guideShell = func() string { return "bash" }
	var out strings.Builder
	g := &walk{out: &out, pathExport: "/home/u/.local/bin"}
	g.windowSteps("/opt/tego")
	wantAll(t, "window", out.String(), `export PATH="/opt/tego:/home/u/.local/bin:$PATH"`,
		"On NixOS, to keep it for every new shell: set environment.localBinInPath = true;")
}

// TestAgentEnv: the run the guide starts has none of the variables that would win over the saved login; with nothing to
// take out it keeps the guide's environment.
func TestAgentEnv(t *testing.T) {
	if env := (&walk{}).agentEnv(); env != nil {
		t.Errorf("an environment with nothing to change: %q", env)
	}
	t.Setenv("ANTHROPIC_API_KEY", "old")
	t.Setenv("OTHER_KEY", "kept")
	env := (&walk{unsetLogins: []string{"ANTHROPIC_API_KEY"}}).agentEnv()
	if slices.Contains(env, "ANTHROPIC_API_KEY=old") || !slices.Contains(env, "OTHER_KEY=kept") {
		t.Errorf("the logins that would win are not the ones taken out: %q", env)
	}
}
