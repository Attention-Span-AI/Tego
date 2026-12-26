// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

func guideChildRoutes() []guidePTYRoute {
	screen := guidePTYStep{startKeys, "\r"}
	var routes []guidePTYRoute
	for _, stage := range []string{"version", "systemctl", "systemd-help", "systemd-run", "dashboard-poll", "stty", "installer"} {
		steps := []guidePTYStep{screen}
		switch stage {
		case "version": // of the one agent that is ready, before anything is asked
			steps = nil
		case "installer":
			steps = []guidePTYStep{pickClaude, {"Install Claude Code now?", "\r"}}
		case "stty":
			steps = []guidePTYStep{pickClaude, screen, {"How do you want to log in to Claude Code?", "\r"}}
		}
		prompt := "[child-" + stage + "-ready]"
		if stage == "stty" {
			prompt = "Paste the token Claude Code printed"
		}
		steps = append(steps, guidePTYStep{prompt, ""})
		routes = append(routes, guidePTYRoute{"child-" + stage, steps})
	}
	return routes
}

// guideSigninRoute is a sign-in that blocks until Ctrl-C: the agent's own browser login, on the terminal.
func guideSigninRoute() guidePTYRoute {
	return guidePTYRoute{"child-signin", []guidePTYStep{pickClaude, {startKeys, "\r"}, {"How do you want to log in to Claude Code?", "\r"}, {"[child-signin-ready]", ""}}}
}

// TestGuideLeavesWhatItStarted: one key leaves an installer or a sign-in the guide started, and the guide asks the
// question that started it again, with the terminal as it was.
func TestGuideLeavesWhatItStarted(t *testing.T) {
	for _, route := range []guidePTYRoute{guideChildRoutes()[6], guideSigninRoute()} {
		t.Run(route.name, func(t *testing.T) { t.Parallel(); runGuidePTY(t, route, len(route.steps)-1, "leave", false) })
	}
}

func TestGuideChildrenStop(t *testing.T) {
	for _, route := range guideChildRoutes() {
		for _, how := range []string{"key", "signal", "term", "hup"} {
			if route.name == "child-installer" && how == "key" {
				continue // the key leaves the installer and not the guide (TestGuideLeavesWhatItStarted)
			}
			t.Run(route.name+"/"+how, func(t *testing.T) { t.Parallel(); runGuidePTY(t, route, len(route.steps)-1, how, false) })
		}
	}
}

// guideInstallerFoundATerminal is what the stand-in installer prints when /dev/tty opens for it.
const guideInstallerFoundATerminal = "[installer-found-a-terminal]"

func prepareGuideChild(t *testing.T, route string) {
	t.Helper()
	stage := strings.TrimPrefix(route, "child-")
	bin := t.TempDir()
	// All commands are local stand-ins. The guide's terminal, by its name, reports readiness even when a version probe
	// captures stdout or a service redirects it to its log: a command the guide starts beside its questions leads a
	// session with no terminal, where /dev/tty does not open.
	tty, err := os.Readlink("/proc/self/fd/0")
	if err != nil || !strings.HasPrefix(tty, "/dev/pts/") {
		t.Fatalf("the guide's terminal has no name to write to: %q %v", tty, err)
	}
	ready := "echo $$ > \"$TEGO_TEST_GUIDE_CHILD_PID\"\nprintf '[child-" + stage + "-ready]' > " + tty + "\n"
	sleeper := "trap '' INT TERM HUP\nsleep 300 &\necho $$ $! > \"$TEGO_TEST_GUIDE_CHILD_PID\"\nprintf '[child-" + stage + "-ready]' > " + tty + "\nwait\n"
	write := func(name, text string) string {
		path := filepath.Join(bin, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n"+text), 0700); err != nil {
			t.Fatal(err)
		}
		return path
	}
	look := guideLookPath
	if stage == "signin" {
		// The agent's own sign-in: it waits on the terminal, and its default reaction to Ctrl-C is to end.
		program := write("claude", "[ \"$1\" = setup-token ] || exit 0\necho $$ > \"$TEGO_TEST_GUIDE_CHILD_PID\"\nprintf '[child-signin-ready]' > /dev/tty\nexec sleep 300\n")
		guideLookPath = func(name string) (string, error) {
			if name == "claude" {
				return program, nil
			}
			if name == "script" {
				return "", os.ErrNotExist
			}
			return look(name)
		}
		_ = os.Unsetenv("CLAUDE_CODE_OAUTH_TOKEN")
	}
	if stage == "version" || stage == "stty" {
		program := write("claude", map[bool]string{true: sleeper, false: "exit 0\n"}[stage == "version"])
		guideLookPath = func(name string) (string, error) {
			if name == "claude" {
				return program, nil
			}
			if name == "script" {
				return "", os.ErrNotExist
			}
			return look(name)
		}
	}
	if stage == "stty" {
		write("stty", sleeper)
		_ = os.Unsetenv("CLAUDE_CODE_OAUTH_TOKEN")
	}
	if stage == "installer" {
		// An installer that asks its questions on /dev/tty must find none (startGuideCommand): the stand-in says so on
		// the screen when it does, and runGuidePTY fails on that line.
		program := write("installer", "( : < /dev/tty ) 2>/dev/null && printf '"+guideInstallerFoundATerminal+"' > "+tty+"\n"+sleeper)
		agents := guideAgents
		guideAgents = append([]guideAgent(nil), agents...)
		guideAgents[0].install = "exec " + program
		t.Cleanup(func() { guideAgents = agents })
		guideLookPath = func(string) (string, error) { return "", os.ErrNotExist }
	}
	if strings.HasPrefix(stage, "system") || stage == "dashboard-poll" {
		active := filepath.Join(bin, "active") // the unit's state, as managerStandIn's
		write("systemctl", map[bool]string{true: sleeper, false: "echo \"$*\" >> \"$TEGO_TEST_GUIDE_STOP_CALLS\"\n" +
			"if [ -e " + active + " ]; then printf 'ActiveState=active\\nSubState=running\\nDescription=%s\\n' \"$(cat " + active + ")\"; else printf 'ActiveState=inactive\\nSubState=dead\\n'; fi\n"}[stage == "systemctl"])
		help := "exit 0\n"
		if stage == "systemd-help" {
			help = sleeper
			// Only an argument with a $ asks systemd-run for its options.
			root := filepath.Join(t.TempDir(), "$ledger")
			if err := os.Mkdir(root, 0o700); err != nil {
				t.Fatal(err)
			}
			prev := ledgerRootOf
			t.Cleanup(func() { ledgerRootOf = prev })
			ledgerRootOf = func(*config.Machine) (string, error) { return root, nil }
		}
		command := sleeper
		if stage == "dashboard-poll" {
			command = ready + "exit 0\n"
		}
		write("systemd-run", "if [ \"$1\" = --help ]; then\n"+help+"fi\nfor a; do case $a in --description=*) printf '%s\\n' \"${a#*=}\" > "+active+" ;; esac; done\n"+command)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
}

// Keep the real cancellation functions for the child routes; prompt-only
// routes replace these functions to prove they never start external work.
var realGuideChildLogin = guideSetupToken
var realGuideChildDashboard = guideDashboard
var realGuideChildInstall = guideInstall

func guideChildActions(route string) {
	guideDashboard = realGuideChildDashboard
	guideInstall = realGuideChildInstall
	if route == "child-stty" || route == "child-signin" {
		guideSetupToken = realGuideChildLogin
	}
}
