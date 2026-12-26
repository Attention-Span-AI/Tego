// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/internal/shellword"
)

// guideInstall runs an agent's install line with its output in log; a variable so a test installs nothing. The line
// runs in a session of its own, which ctx ends (startGuideCommand): the guide holds the terminal with signals off
// between questions, so Ctrl-C reaches the guide as a key and never the installer. The installer has no terminal:
// its input is /dev/null, its output the log, and an installer that opens /dev/tty to ask its questions finds none. It
// starts in /, as guideVersion: a program takes its settings from the folder it is in, which may be a project's.
var guideInstall = func(ctx context.Context, line string, log io.Writer) error {
	c := proc.Command("/bin/sh", "-c", line)
	c.Dir = "/"
	c.Stdout, c.Stderr = log, log
	return runGuideCommand(ctx, c)
}

// guideProcess owns a background session and joins Wait, including the
// output-copy goroutines. Commands that do not need input never own the tty.
type guideProcess struct {
	cmd  *proc.Cmd
	done chan struct{}
	err  error
}

// startGuideCommand starts c as the leader of a new session, and so of a new process group, which stop ends. The
// session has no terminal: a command that opens /dev/tty to ask finds none, where in a background group of the
// guide's own session its read would stop it. stop reaches that group alone, not a process that made a group or a
// session of its own: a line the guide runs must not (setsid; TestNoInstallLineLeavesTheGuidesSession).
func startGuideCommand(ctx context.Context, c *proc.Cmd) (*guideProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	c.WaitDelay = time.Second
	if c.Env == nil {
		c.Env = os.Environ()
	}
	c.Env = withoutLogins(c.Env)
	if _, err := proc.Start(c); err != nil {
		return nil, err
	}
	p := &guideProcess{cmd: c, done: make(chan struct{})}
	go func() { p.err = c.Wait(); close(p.done) }()
	return p, nil
}

// withoutLogins is env without the agents' logins, which the guide keeps in its own environment for the first run: a
// program started beside it (npm, the dashboard) needs none, and other programs of the account can read the environment
// of one that stays.
func withoutLogins(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(v string) bool {
		name, _, _ := strings.Cut(v, "=")
		return slices.ContainsFunc(guideAgents, func(a guideAgent) bool { return slices.Contains(a.savedNames(), name) })
	})
}

func (p *guideProcess) stop() {
	_ = unix.Kill(-p.cmd.Process.Pid, unix.SIGKILL)
	<-p.done
}

func runGuideCommand(ctx context.Context, c *proc.Cmd) error {
	p, err := startGuideCommand(ctx, c)
	if err != nil {
		return err
	}
	defer p.stop()
	select {
	case <-p.done:
		return p.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// runOnTerminal runs c on the guide's terminal, in the foreground, until it ends or ctx does, and then takes the
// terminal back as it was.
func runOnTerminal(ctx context.Context, c *proc.Cmd) (err error) {
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.WaitDelay = time.Second
	job := tegoruntime.NewJobControl(tegoruntime.Stdio{In: os.Stdin, Out: os.Stdout, Err: os.Stderr})
	defer job.Close()
	restore, err := foregroundGuideLogin(c)
	if err != nil {
		return err
	}
	defer func() {
		if e := restore(); err == nil {
			err = e
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := proc.Start(c); err != nil {
		return err
	}
	return waitGuideLogin(ctx, c, job)
}

// guideKeptSignIn runs the agent's own sign-in (codex login) on this terminal, outside every run, with env naming the
// folder it keeps the login in, and in that folder: the one the guide was started in may be a project whose settings
// an agent wrote. Its exit status says little: the caller looks at the file.
func guideKeptSignIn(ctx context.Context, program string, words []string, env string) error {
	c := proc.Command(program, words...)
	name, folder, _ := strings.Cut(env, "=")
	c.Dir = folder
	c.Env = append(slices.DeleteFunc(os.Environ(), func(v string) bool { return strings.HasPrefix(v, name+"=") }), env)
	return runOnTerminal(ctx, c)
}

// guideSetupToken runs the agent's own browser sign-in (claude setup-token) on this terminal, in an empty folder of Tego's
// as guideKeptSignIn does, and returns the token it printed, or "" when it can't read one (the guide then asks for it).
// It runs under script(1), which keeps the terminal the sign-in needs and copies what it shows to an already-unlinked
// file (0600); the wide stty keeps the token on one line there. A variable so a test signs in nothing.
var guideSetupToken = func(ctx context.Context, program, home string) (string, error) {
	at, done, err := openSignIn(home)
	if err != nil {
		return "", fmt.Errorf("a folder for the sign-in: %w", err)
	}
	defer done()
	dir := filepath.Join(home, at)
	script, err := guideLookPath("script")
	if err != nil {
		c := proc.Command(program, "setup-token")
		c.Dir = dir
		return "", runOnTerminal(ctx, c)
	}
	f, err := os.CreateTemp(dir, "sign-in-*.log")
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	if err := os.Remove(f.Name()); err != nil {
		return "", err
	}
	var capture unix.Stat_t
	if err := sys.FstatFile(f, &capture); err != nil {
		return "", err
	}
	if capture.Nlink != 0 {
		return "", errors.New("login capture is still linked; sign-in was not started")
	}
	c := proc.Command(script, "-q", "-e", "-c", "stty cols 400 2>/dev/null; exec "+shellword.Quote(program)+" setup-token", "/proc/self/fd/3")
	c.ExtraFiles = []*os.File{f}
	c.Dir = dir
	err = runOnTerminal(ctx, c)
	if err != nil {
		return "", err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return "", err
	}
	return lastToken(string(b)), nil
}

// waitGuideLogin waits for c, which has the terminal. When c stops (Ctrl-Z in an agent's session), the guide stops with
// it, so that the person's shell gives a prompt, and fg brings both back. Where no shell waits for the guide, as in the
// Mac's and the Windows command, the kernel discards the guide's SIGTSTP and c goes on. On cancellation it lets script
// restore its terminal and terminate its child, then bounds the wait.
func waitGuideLogin(ctx context.Context, c *proc.Cmd, job *tegoruntime.JobControl) error {
	done := make(chan struct{})
	var waitErr error
	go func() {
		defer close(done)
		for {
			if sig, err := sys.WaitStopped(c.Process.Pid); sig == 0 || err != nil {
				break // it ended, which Wait reports
			}
			job.Follow(ctx, c.Process.Pid, syscall.SIGTSTP)
		}
		waitErr = c.Wait()
	}()
	select {
	case <-done:
		return waitErr
	case <-ctx.Done():
		_ = c.Process.Signal(syscall.SIGTERM)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = unix.Kill(-c.Process.Pid, unix.SIGKILL)
			<-done
		}
		_ = unix.Kill(-c.Process.Pid, unix.SIGKILL)
		return ctx.Err()
	}
}

// guideTerminalReset turns the keyboard modes off, brings the main screen back, shows the cursor and gives the next
// question a fresh line. The cursor's place is saved first (ESC 7): on leaving the alternate screen (?1049l) a terminal
// puts it back to the saved one, on the main screen too, and to the top where nothing was saved.
const guideTerminalReset = "\x1b[<u\x1b[>4;0m\x1b[?2004l\x1b7\x1b[?1049l\x1b[?25h\r\n"

// resetTerminal undoes what a full-screen program can leave behind when it exits (the kitty keyboard protocol, xterm's
// modifyOtherKeys, bracketed paste, the alternate screen, a hidden cursor).
// foregroundGuideLogin then restores the saved line settings.
func resetTerminal() {
	if !isTerminalFile(os.Stdout) {
		return
	}
	_, _ = os.Stdout.WriteString(guideTerminalReset)
	// foregroundGuideLogin restores the exact saved termios after this reset.
	// The guide's reader drains pending input and preserves cancellation keys
	// before discarding the sign-in tail at its handoff boundary.
}

// claudeToken is a Claude setup-token token as Claude prints it.
var claudeToken = regexp.MustCompile(`sk-ant-oat01-[A-Za-z0-9_-]{20,}`)

// lastToken is the last token in text, with terminal colour codes taken out, or "".
func lastToken(text string) string {
	text = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`).ReplaceAllString(text, "")
	all := claudeToken.FindAllString(text, -1)
	if len(all) == 0 {
		return ""
	}
	return all[len(all)-1]
}

// guideRun runs `tego run <agent>` as this program, from the project, on the guide's terminal: the person's own command,
// as they would type it, so the run takes its own user scope and its own tier. env is its environment; nil is the guide's
// own. A variable so a test starts no run.
var guideRun = func(ctx context.Context, dir, agent string, env []string) error {
	self, why := guideSelf()
	if why != "" {
		return errors.New("this program's own path cannot be used to start the run (" + why + ")")
	}
	c := proc.Command(self, "run", agent)
	c.Dir, c.Env = dir, env
	return runOnTerminal(ctx, c)
}

// guideVersion is the version an installed program reports (claude --version), or ""; a variable so a test runs nothing.
var guideVersion = func(ctx context.Context, program string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c := proc.Command(program, "--version")
	c.Dir = "/"
	var out bytes.Buffer
	c.Stdout = &out
	if err := runGuideCommand(ctx, c); err != nil {
		return ""
	}
	return regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`).FindString(out.String())
}
