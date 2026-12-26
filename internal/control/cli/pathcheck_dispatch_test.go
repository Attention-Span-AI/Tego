// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// Tests re-execute their own image just as the control binary does. This test
// dispatch has no product startup, ledger, config or owner's log side effects.
func init() {
	// A race-built process sleeps one second as it exits (the race runtime's atexit_sleep_ms), and a caller waits for
	// the exit of a helper's launcher and of a compiler child: the rules service's helpers and compiles, a dozen to a
	// table of cases here, took 8 minutes of that sleep under -race (TestRulesUndoExitTable). A helper starts with an
	// empty environment, and clears its own before it runs a request, so the helpers and the compiler children are
	// given the setting here, in every process of this binary, the helpers included.
	contracts.SetHelperEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
	draftcompile.SetChildEnvForTest([]string{"GORACE=atexit_sleep_ms=0"})
	if len(os.Args) > 1 && os.Args[1] == contracts.HelperCommand {
		if executable, err := os.Executable(); err == nil && len(os.Args) > 2 {
			if fi, err := os.Stat(executable + ".count"); err == nil && fi.IsDir() {
				// The marker says who started it and when: the parent at that moment, the process's start (field 22 of
				// /proc/self/stat, in clock ticks since boot), the time, and the request pipe it was given, for a test
				// that counts them and finds more than it wants (guide_session_test.go). A launcher passes its pipes to
				// its worker, so a worker is its launcher's by that pipe, which stays when the launcher is gone and its
				// parent number says init.
				note := "ppid=" + strconv.Itoa(os.Getppid()) + " started=" + procStart() + " at=" + time.Now().Format("15:04:05.000000") + " requests=" + requestPipe() + "\n"
				if err := os.WriteFile(filepath.Join(executable+".count", os.Args[2]+"-"+strconv.Itoa(os.Getpid())), []byte(note), 0o600); err != nil {
					os.Exit(125)
				}
			}
		}
		// A helper compiles drafts too, and TestMain does not run in it: its compiles get the time TestMain gives the tests'.
		draftcompile.StretchBudget(testutil.BinaryBudget())
		os.Exit(contracts.HelperMain(os.Args[2:]))
	}
	// The tests' own helpers leave the user's pool, which the person's dashboard and every other test binary share.
	contracts.OwnHelperPool()
}

// procStart is this process's start time in clock ticks since boot, "?" where /proc does not say.
func procStart() string {
	b, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return "?"
	}
	s := string(b)
	f := strings.Fields(s[strings.LastIndexByte(s, ')')+1:])
	if len(f) < 20 {
		return "?"
	}
	return f[19]
}

// requestPipe names what descriptor 0 is, "pipe:[inode]" for the request pipe of a helper's session, "?" where /proc
// does not say.
func requestPipe() string {
	link, err := os.Readlink("/proc/self/fd/0")
	if err != nil {
		return "?"
	}
	return link
}
