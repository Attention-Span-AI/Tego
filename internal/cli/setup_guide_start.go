// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/internal/selfbin"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// The end of the guide for a person who came here straight from the installer: the agent's first session, and the line
// that makes tego work in the window they are in (ADR 0142, amendments of 2026-12-25).

// guideSelf is this program's own path, or why it cannot be used; a variable so a test chooses.
var guideSelf = func() (self, why string) { return selfbin.Path(os.Executable) }

// missingTegoDir is the folder the shell that started the guide lacks: typing tego there would not find this program.
// It is "" when that shell finds it, and when no folder on the PATH would help (the program has another name).
func (g *walk) missingTegoDir() string {
	self, why := guideSelf()
	if why != "" || filepath.Base(self) != "tego" {
		return ""
	}
	own, err := os.Stat(self)
	if err != nil {
		return ""
	}
	for _, entry := range filepath.SplitList(g.startPath) {
		if entry == "" {
			continue
		}
		found, err := os.Stat(filepath.Join(entry, "tego"))
		if err != nil || found.IsDir() || found.Mode()&0o111 == 0 {
			continue
		}
		if os.SameFile(found, own) {
			return ""
		}
		break // another tego comes first
	}
	return filepath.Dir(self)
}

// windowPathLine adds dirs to the PATH of the shell the person types in, written as the installer writes it.
func windowPathLine(shell string, dirs []string) string {
	quoted := make([]string, len(dirs))
	// What stays special between double quotes: a backtick does not in fish, where a backslash before it would stay.
	special := []string{`\`, `\\`, `"`, `\"`, `$`, `\$`}
	if shell != "fish" {
		special = append(special, "`", "\\`")
	}
	escape := strings.NewReplacer(special...)
	for i, d := range dirs {
		quoted[i] = escape.Replace(d)
	}
	if shell == "fish" {
		return `fish_add_path "` + strings.Join(quoted, `" "`) + `"`
	}
	return `export PATH="` + strings.Join(quoted, ":") + `:$PATH"`
}

// windowSteps prints what the window the person is in lacks to find tego in dir, and the agent's folder with it.
func (g *walk) windowSteps(dir string) {
	shell := guideShell()
	dirs := []string{dir}
	if g.pathExport != "" && g.pathExport != dir {
		dirs = append(dirs, g.pathExport)
	}
	words := "This window does not find tego yet. Run this line first:"
	if shell == "fish" {
		words = "This window does not find tego yet. Run this line first (fish keeps it):"
	}
	g.line("%s  %s", colTop, words)
	g.line("%s    %s%s%s", colTop, g.bold, windowPathLine(shell, dirs), g.offEsc)
	switch {
	case nixos.Is():
		g.line("%s  On NixOS, to keep it for every new shell: set environment.localBinInPath = true; in your", colTop)
		g.line("%s  system configuration, then run sudo nixos-rebuild switch.", colTop)
	case shell != "fish": // fish keeps the line by itself
		profile := "~/.profile"
		if shell == "bash" || shell == "zsh" {
			profile = "~/." + shell + "rc"
		}
		g.line("%s  New windows find it once that line is in %s.", colTop, profile)
	}
}

// agentEnv is the environment of a run the guide starts, or nil for the guide's own: without the login variables that
// would win over the saved one, which the next steps would have the person unset in their shell. The agent's folder is
// already on the guide's PATH (programOnPath).
func (g *walk) agentEnv() []string {
	if len(g.unsetLogins) == 0 {
		return nil
	}
	return slices.DeleteFunc(os.Environ(), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return slices.Contains(g.unsetLogins, name)
	})
}

// firstSession starts the agent, which the person asked for on the start screen. started says that it ran. The setup is
// complete and saved by now, so how the run ends does not change the guide's exit status: it is said on the screen.
func (g *walk) firstSession(ctx context.Context, o guideOutcome) (started bool, err error) {
	g.line("")
	if o.first != "" {
		g.detail(o.first)
		g.line("")
	}
	err = g.handoff(func() error { return guideRun(ctx, o.abs, o.agentName, g.agentEnv()) })
	switch {
	case ctx.Err() != nil:
		return true, errStopped
	case err == nil:
		return true, nil
	}
	g.line("")
	if neverRan(err) {
		g.bad(o.name + " did not start: " + err.Error())
		g.detail("Run it again with the command under Next steps.")
		return false, nil
	}
	g.detail(o.name + " ended (" + err.Error() + ").")
	return true, nil
}

// neverRan reports whether a run's error says that the agent was not started: `tego run`'s own statuses for that, or no
// exit status at all, where `tego run` itself could not be started.
func neverRan(err error) bool {
	var ended interface{ ExitCode() int }
	if !errors.As(err, &ended) {
		return true
	}
	switch ended.ExitCode() {
	case identity.ExitLauncher, identity.ExitNoExec, identity.ExitNotFound:
		return true
	}
	return false
}
