// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

// Command leftover runs a command and fails when the command leaves a process behind. scripts/precommit.sh runs every
// step that runs tests under it: a test that stops a helper on purpose, or breaks the product that should end one, and
// does not end it itself leaves it on the machine for as long as the machine runs, and no test of its own says so.
//
// It is the child subreaper of the command (PR_SET_CHILD_SUBREAPER), so a process whose parent has ended becomes a child
// of this one, however many parents ago the command started it. Processes the command had something else start (a
// service of the user's systemd manager, a container) are not its descendants and are not seen.
//
// When the command has ended, what is still ending gets -wait. Everything left then is named on standard error, with its
// number, state, age and command line, and is ended: by a handle on that very process, never by a name or a group, so
// nothing this program did not start is ever signalled. INT, TERM, HUP and QUIT go on to the command.
//
// To learn which test package leaves a process, let go test run each test binary under this program:
//
//	go build -o bin/leftover ./tools/leftover && go test -count=1 -exec "$PWD/bin/leftover" ./...
//
// Usage: leftover [-wait D] COMMAND [ARG...]
// Exit: the command's own status (128 and the signal's number when a signal ended it), 1 when that is 0 and a process was
// left behind; 2 on a usage error; 127 when the command cannot be started.
//
// Imports: the standard library, golang.org/x/sys/unix, internal/platform/proc (the stat line's fields).
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"time"

	"golang.org/x/sys/unix"
)

// endBound is how long this program tries to end what is left. A process in a system call the kernel does not return
// from does not end, and is named as such.
const endBound = 10 * time.Second

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, say io.Writer) int {
	flags := flag.NewFlagSet("leftover", flag.ContinueOnError)
	flags.SetOutput(say)
	wait := flags.Duration("wait", 10*time.Second, "how long what the command started may still take to end after it")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	argv := flags.Args()
	if len(argv) == 0 {
		fmt.Fprintln(say, "usage: leftover [-wait D] COMMAND [ARG...]")
		return 2
	}
	if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		fmt.Fprintf(say, "leftover: become the subreaper of the command: %v\n", err)
		return 127
	}
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, unix.SIGINT, unix.SIGTERM, unix.SIGHUP, unix.SIGQUIT)
	path, err := exec.LookPath(argv[0])
	if err != nil {
		fmt.Fprintf(say, "leftover: %v\n", err)
		return 127
	}
	command, err := os.StartProcess(path, argv, &os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr}})
	if err != nil {
		fmt.Fprintf(say, "leftover: %v\n", err)
		return 127
	}
	ended, none := make(chan unix.WaitStatus, 1), make(chan struct{})
	go reap(command.Pid, ended, none)

	var status unix.WaitStatus
	for running := true; running; {
		select {
		case s := <-signals:
			_ = command.Signal(s) // it has ended when this fails, and that is the next event
			*wait = 0
		case status = <-ended:
			running = false
		}
	}
	code := exitCode(status)
	select {
	case <-none:
		return code
	case <-time.After(*wait):
	}
	if endAll(none, *wait, say) && code == 0 {
		return 1
	}
	return code
}

// exitCode is the command's status as a shell gives it.
func exitCode(status unix.WaitStatus) int {
	if status.Signaled() {
		return 128 + int(status.Signal())
	}
	return status.ExitStatus()
}

// reap collects every child that ends, the adopted ones too: a zombie would still look alive to a test that waits for a
// process to be gone. It sends the status of the process main, and closes none when no child is left. After main's end
// that means no descendant is left: the orphans of any depth are this process's children.
func reap(main int, ended chan<- unix.WaitStatus, none chan<- struct{}) {
	for {
		var status unix.WaitStatus
		pid, err := unix.Wait4(-1, &status, 0, nil)
		switch {
		case err == unix.EINTR:
		case err != nil: // ECHILD
			close(none)
			return
		case pid == main:
			ended <- status
		}
	}
}

// endAll names what is left, ends it and says whether there was anything. A process that ends its children itself may
// start another meanwhile, and one whose parent is ended becomes a child of this process, so it looks again until none
// is left.
func endAll(none <-chan struct{}, waited time.Duration, say io.Writer) bool {
	named := map[process]bool{}
	deadline := time.Now().Add(endBound)
	for {
		left := descendants(os.Getpid())
		for _, p := range left {
			if !named[p.id()] {
				if len(named) == 0 {
					fmt.Fprintf(say, "leftover: the command has ended, and %s later these processes it started are still there:\n", waited)
				}
				named[p.id()] = true
				fmt.Fprintf(say, "leftover:   %s\n", p)
			}
			p.kill()
		}
		select {
		case <-none:
			if len(named) > 0 {
				fmt.Fprintf(say, "leftover: ended %d. A test ends what it starts in its own cleanup, also when it fails; "+
					"`go test -exec leftover` names the package (tools/leftover)\n", len(named))
			}
			return len(named) > 0
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			for _, p := range left {
				fmt.Fprintf(say, "leftover: could not end %s\n", p)
			}
			return true
		}
	}
}
