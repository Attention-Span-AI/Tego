// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// spawnSession starts a sleep that leads a session of its own, with no controlling terminal, or with a new
// pseudo-terminal as that terminal.
func spawnSession(t *testing.T, terminal bool) int {
	t.Helper()
	sleep, err := exec.LookPath("sleep")
	if err != nil {
		t.Skipf("no sleep binary: %v", err)
	}
	cmd := exec.Command(sleep, "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if terminal {
		master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Skipf("no pseudo-terminal: %v", err)
		}
		t.Cleanup(func() { _ = unix.Close(master) })
		if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
			t.Fatal(err)
		}
		slave, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(master), unix.TIOCGPTPEER, unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC)
		if errno != 0 {
			t.Skipf("no terminal end: %v", errno)
		}
		cmd.Stdin = os.NewFile(slave, "terminal")
		defer cmd.Stdin.(*os.File).Close() //nolint:errcheck // the child holds its own
		cmd.SysProcAttr.Setctty = true
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	return cmd.Process.Pid
}

// TestTheTerminalOfATaskThatHasNone (ADR 0041 D4): a held open of /dev/tty by a task with no controlling terminal
// answers ENXIO, the kernel's own answer, and leaves no line. What the rules refuse stays refused with its line, a
// terminal that is not the run's stays refused, and a device whose open would give a session leader a terminal does too.
func TestTheTerminalOfATaskThatHasNone(t *testing.T) {
	ptmx := func(x *heldAskFixture) { x.write("/dev/ptmx") }
	tty := func(x *heldAskFixture) { x.write("/dev/tty") }
	for _, tc := range []struct {
		name     string
		path     string
		flags    int
		terminal bool
		rules    func(*heldAskFixture)
		errno    unix.Errno
		rule     string // the refusal's rule, "" for no line
	}{
		{"as bash opens it", "/dev/tty", unix.O_RDWR | unix.O_NONBLOCK, false, tty, unix.ENXIO, ""},
		{"for reading", "/dev/tty", unix.O_RDONLY, false, tty, unix.ENXIO, ""},
		{"with O_NOCTTY", "/dev/tty", unix.O_RDWR | unix.O_NOCTTY, false, tty, unix.ENXIO, ""},
		{"no write entry names it", "/dev/tty", unix.O_RDWR | unix.O_NONBLOCK, false, func(*heldAskFixture) {}, unix.EACCES, agent.UnmatchedRule},
		{"the gate refuses it", "/dev/tty", unix.O_RDWR | unix.O_NONBLOCK, false, func(x *heldAskFixture) {
			x.write("/dev/tty")
			x.pol.Rules.Gate = testGate(t, gate.ReadMatches, "tty", 90).WithHeldCompletion()
		}, unix.EACCES, "gate.rules[0]"},
		{"a terminal that is not the run's", "/dev/tty", unix.O_RDWR | unix.O_NONBLOCK, true, tty, unix.EACCES, ruleHeldUnsupported},
		{"a device that would give one", "/dev/ptmx", unix.O_RDWR, false, ptmx, unix.EACCES, ruleHeldUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st unix.Stat_t
			if err := unix.Stat(tc.path, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR {
				t.Skipf("host has no device %s: %v", tc.path, err)
			}
			x := newHeldAskFixture(t)
			tc.rules(x)
			x.k.tid = spawnSession(t, tc.terminal)
			l, sink, _ := x.loop(t, func(ask.Request) ask.Decision { return ask.Decision{} })
			x.openAs(t, l, tc.path, tc.flags, 0)
			res, _ := x.f.lastResp()
			if res.Error != -int32(tc.errno) || res.Flags != 0 || len(x.k.heldDelivered) != 0 {
				t.Fatalf("answer %+v, delivered %q: want %v and nothing delivered (lines %+v)", res, x.k.heldDelivered, tc.errno, sink.all())
			}
			evs := sink.all()
			if tc.rule == "" {
				if len(evs) != 0 {
					t.Fatalf("lines %+v: want none", evs)
				}
				return
			}
			if len(evs) != 1 || evs[0].Verdict != record.VerdictRefused || evs[0].Rule != tc.rule {
				t.Fatalf("lines %+v: want one refusal under %s", evs, tc.rule)
			}
		})
	}
}

// TestTheTerminalQuestionIsAskedOfALiveTask: the terminal read from /proc is the trapped task's only while its
// notification is live, so a task gone by then gets no answer and no line.
func TestTheTerminalQuestionIsAskedOfALiveTask(t *testing.T) {
	x := newHeldAskFixture(t)
	x.write("/dev/tty")
	x.k.tid = spawnSession(t, false)
	x.dep.afterPin = func() {
		x.f.mu.Lock()
		x.f.staleAfter = x.f.idValid + 1 // the check after the pin finds it live, the one after the read does not
		x.f.mu.Unlock()
	}
	l, sink, _ := x.loop(t, func(ask.Request) ask.Decision { return ask.Decision{} })
	n := x.openAs(t, l, "/dev/tty", unix.O_RDWR|unix.O_NONBLOCK, 0)
	if !n.gone {
		t.Fatal("the terminal was read and the notification was not asked for again")
	}
	if evs := sink.all(); len(evs) != 0 {
		t.Fatalf("lines %+v: a task that left gets none", evs)
	}
}

// write adds a write entry for the one file p.
func (x *heldAskFixture) write(p string) {
	x.pol.Rules.FS = append(x.pol.Rules.FS, agent.FSRule{Path: p, Resolved: p, Kind: agent.FSWrite, Raw: p, Access: agent.AccessWriteFile})
}
