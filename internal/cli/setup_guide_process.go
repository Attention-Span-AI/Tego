// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/proc"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/selfbin"
	"github.com/attention-span-ai/tego/internal/shellword"
)

// guideInstall runs an agent's install line with its output in log; a variable so a test installs nothing. The line
// runs in a process group of its own, which ctx ends: the guide holds the terminal with signals off between
// questions, so Ctrl-C reaches the guide as a key and never the installer. The installer reads no terminal (its
// input is /dev/null, its output the log), so the background group cannot stop on a terminal read.
var guideInstall = func(ctx context.Context, line string, log io.Writer) error {
	c := proc.Command("/bin/sh", "-c", line)
	c.Stdout, c.Stderr = log, log
	return runGuideCommand(ctx, c)
}

// guideProcess owns a background process group and joins Wait, including the
// output-copy goroutines. Commands that do not need input never own the tty.
type guideProcess struct {
	cmd  *proc.Cmd
	done chan struct{}
	err  error
}

func startGuideCommand(ctx context.Context, c *proc.Cmd) (*guideProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	c.WaitDelay = time.Second
	if _, err := proc.Start(c); err != nil {
		return nil, err
	}
	p := &guideProcess{cmd: c, done: make(chan struct{})}
	go func() { p.err = c.Wait(); close(p.done) }()
	return p, nil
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

// guideSetupToken runs the agent's own browser sign-in (claude setup-token) on this terminal and returns the token it
// printed, or "" when it can't read one (the guide then asks for it). It runs under script(1), which keeps the
// terminal the sign-in needs and copies what it shows to an already-unlinked file (0600); the
// wide stty keeps the token on one line there. A variable so a test signs in nothing.
var guideSetupToken = func(ctx context.Context, program, home string) (string, error) {
	run := func(c *proc.Cmd) (err error) {
		c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
		c.WaitDelay = time.Second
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
		return waitGuideLogin(ctx, c)
	}
	script, err := guideLookPath("script")
	if err != nil {
		err := run(proc.Command(program, "setup-token"))
		return "", err
	}
	dir := filepath.Join(home, ".tego")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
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
	err = run(c)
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

// waitGuideLogin lets script restore its terminal and terminate its child on cancellation, then bounds the wait.
func waitGuideLogin(ctx context.Context, c *proc.Cmd) error {
	done := make(chan struct{})
	var waitErr error
	go func() { waitErr = c.Wait(); close(done) }()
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

// resetTerminal undoes what a full-screen program can leave behind when it exits (the kitty keyboard protocol, xterm's
// modifyOtherKeys, bracketed paste, the alternate screen, a hidden cursor).
// foregroundGuideLogin then restores the saved line settings.
func resetTerminal() {
	if !isTerminalFile(os.Stdout) {
		return
	}
	// Keyboard modes off, the main screen back, the cursor shown, then a fresh line for the next question.
	_, _ = os.Stdout.WriteString("\x1b[<u\x1b[>4;0m\x1b[?2004l\x1b[?1049l\x1b[?25h\r\n")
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

// guideDemoRun runs `tego run <agent>` as this program, from the project, on the guide's terminal: the person's own
// command, as they would type it, so the run takes its own user scope and its own tier. A variable so a test starts no run.
var guideDemoRun = func(ctx context.Context, dir, agent string) (err error) {
	self, why := selfbin.Path(os.Executable)
	if why != "" {
		return errors.New("this program's own path cannot be used to start the run (" + why + ")")
	}
	c := proc.Command(self, "run", agent)
	c.Dir = dir
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, os.Stdout, os.Stderr
	c.WaitDelay = time.Second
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
	return waitGuideLogin(ctx, c)
}

// guideVersion is the version an installed program reports (claude --version), or ""; a variable so a test runs nothing.
var guideVersion = func(ctx context.Context, program string) string {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	c := proc.Command(program, "--version")
	var out bytes.Buffer
	c.Stdout = &out
	if err := runGuideCommand(ctx, c); err != nil {
		return ""
	}
	return regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+`).FindString(out.String())
}
