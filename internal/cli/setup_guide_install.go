// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// installed checks the agent's program by absolute path or on PATH, offering to install a known agent.
func (g *walk) installed(ctx context.Context, a guideAgent, name, program, home string) (int, error) {
	if _, err := guideLookPath(program); err == nil {
		version := guideVersion(ctx, program)
		if ctx.Err() != nil {
			return 0, errStopped
		}
		g.ok(strings.TrimSpace(name+" "+version) + " is installed")
		return identity.ExitOK, nil
	} else if strings.Contains(program, "/") {
		if errors.Is(err, os.ErrNotExist) {
			g.bad(program + " was not found.")
		} else {
			g.bad(program + " is not a program that can be run.")
		}
		return identity.ExitFinding, nil
	}
	if a.install == "" {
		g.bad(program + " isn't installed. Install it, then run tego setup again.")
		return identity.ExitFinding, nil
	}
	if learnEUID() == 0 {
		g.bad("Tego doesn't run an agent's installer as root. Install " + name + " with this line, then run tego setup again:")
		g.cmd(a.install)
		return identity.ExitFinding, nil
	}
	g.detail("This fetches and runs the current upstream installer with your permissions:")
	g.cmd(a.install)
	if code, err := g.askAndInstall(ctx, a, name, home); code != identity.ExitOK || err != nil {
		return code, err
	}
	return g.programOnPath(ctx, name, program, home)
}

// askAndInstall asks to run the agent's installer and runs it, as often as the person leaves it and asks again. A
// refusal, or an installer that failed, ends with the line to type instead.
func (g *walk) askAndInstall(ctx context.Context, a guideAgent, name, home string) (int, error) {
	for {
		pick, err := g.chooseOne("Install "+name+" now?", yesNoItems("Runs "+name+"'s own installer", "Shows the install line instead", true))
		if err != nil {
			return 0, err
		}
		if pick != 0 {
			g.todo("Install " + name + " with this line, then run tego setup again:")
			g.cmd(a.install)
			return identity.ExitFinding, nil
		}
		g.detail("Installing " + name + "…")
		if g.tty {
			g.detail("Press Ctrl-C to stop the installer and come back to the question above.")
		}
		ok := false
		left, err := g.leavable(ctx, func(c context.Context) { ok = g.installAgent(c, a, home) })
		if err != nil {
			return 0, err // Ctrl-C while it installed, with the guide's own context: the same ending as at a question
		}
		if left && !ok {
			g.todo("Stopped the installer. Tego asks again; the installer may have left a half-finished install behind.")
			continue
		}
		if !ok {
			return identity.ExitFinding, nil
		}
		return identity.ExitOK, nil
	}
}

// programOnPath checks that the installed program can be found now. The installers put it in ~/.local/bin, which this
// shell's PATH may not have yet: the guide's own PATH gets it, and the recap tells the person how to add it to theirs.
func (g *walk) programOnPath(ctx context.Context, name, program, home string) (int, error) {
	localBin := filepath.Join(home, ".local", "bin")
	_ = os.Setenv("PATH", localBin+":"+os.Getenv("PATH"))
	resolved, err := guideLookPath(program)
	if err != nil {
		g.bad(name + " was installed, but " + program + " isn't on your PATH")
		return identity.ExitFinding, nil
	}
	if filepath.Dir(resolved) == localBin {
		present := false
		for _, entry := range filepath.SplitList(g.startPath) {
			present = present || filepath.Clean(entry) == localBin
		}
		if !present {
			g.pathExport = localBin
		}
	}
	g.ok(strings.TrimSpace("Installed " + name + " " + guideVersion(ctx, program)))
	return identity.ExitOK, nil
}

// leavable runs step, an installer or a sign-in the guide started, so that one key leaves it: Ctrl-C ends step's context
// and not the guide's, and the guide goes on at the question that started it. left reports that the key was pressed;
// err is errStopped when the guide itself was stopped (a signal, or Ctrl-C when nothing was running).
func (g *walk) leavable(ctx context.Context, step func(context.Context)) (left bool, err error) {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if g.terminal != nil {
		g.terminal.setLeave(cancel)
		defer g.terminal.setLeave(nil)
	}
	step(sctx)
	switch {
	case ctx.Err() != nil:
		return false, errStopped
	case sctx.Err() != nil:
		return true, nil
	}
	return false, nil
}

// installAgent runs a's install line with its output in ~/.tego/setup-install.log; on failure it shows the log's last
// lines and where the whole log is.
func (g *walk) installAgent(ctx context.Context, a guideAgent, home string) bool {
	if learnEUID() == 0 {
		g.bad("An agent installer cannot run as root.")
		return false
	}
	logPath := filepath.Join(home, ".tego", "setup-install.log")
	f, err := publishGuideFile(home, ".tego/setup-install.log", nil, 0600)
	if err != nil {
		g.bad("Couldn't open the install log: " + err.Error())
		return false
	}
	defer func() { _ = f.Close() }()
	stop := g.swim()
	err = guideInstall(ctx, a.install, f)
	stop()
	if err != nil {
		if ctx.Err() != nil {
			return false
		}
		g.bad(a.label + " didn't install: " + err.Error())
		if _, err := f.Seek(0, io.SeekStart); err == nil {
			if b, err := io.ReadAll(f); err == nil {
				lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
				if len(lines) > 5 {
					lines = lines[len(lines)-5:]
				}
				for _, l := range lines {
					g.detail(l)
				}
			}
		}
		g.detail("The full log is in " + tildeHome(logPath, home))
		return false
	}
	return true
}
