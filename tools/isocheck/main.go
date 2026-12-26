// SPDX-License-Identifier: AGPL-3.0-only

// Command isocheck checks that no test harness in the tree can write the invoking user's own ~/.tego (ADR 0029).
//
// tego resolves its home from the passwd database, and from $HOME only for an account that has no passwd home, so a
// harness that sets HOME isolates nothing: the chain anchor (~/.tego/chain.log), the own log (~/.tego/tego.log) and the
// built-in ledger root are the developer's own unless the harness points them elsewhere. The one way is a binary built
// with -tags tegotesthooks started with TEGO_CONFIG naming a ledger_root, TEGO_TEST_CHAIN_ANCHOR and
// TEGO_TEST_OWN_LOG_HOME (internal/cli/anchor_testhook.go, ownlog_testhook.go). The test hooks build refuses to run
// without the variables; these rules keep the harness code from forgetting them.
//
// Go (any .go file outside the skipped directories):
//
//	GO-1  an os.Environ() inside a statement that builds a "TEGO_CONFIG=" entry comes after every call of
//	      writeMachineConfig or writeMachineConfigWith (they t.Setenv the two variables)
//	GO-2  a file with a "TEGO_CONFIG=" entry also names TEGO_TEST_CHAIN_ANCHOR, testutil.TegoEnv or writeMachineConfig
//	GO-3  a file that builds cmd/tego builds it with tegotesthooks (except the three in goBuildExempt)
//	GO-4  a package whose tests can start a run, a sweep, a gc, a reaper or the tego binary, or write tego's state below
//	      a tego home, has a TestMain whose exit code is a guarded run's, in one exact shape:
//	      os.Exit(testutil.GuardedMain(m)) or GuardedLeakCheckMain, or code := testutil.GuardedMain(m) with os.Exit(code)
//	      as the first exit after it and nothing between that assigns code, takes its address or exits. A hand-written
//	      testutil.GuardRealTego check does not count: a hand-written form can exit 0
//	      whatever the tests wrote. Which packages qualify, and the builds considered, are in guard.go.
//	GO-5  an exec.Command that runs the tego binary is passed straight to a call that runs it, or given an Env of its own
//	      that is not the bare inherited environment before it starts. Otherwise it meets the test build's refusal of the
//	      built-in ~/.tego/runs and fails on that, not on what it tests; a product build would read and write the real
//	      ~/.tego. An environment built in a local variable is not followed: GO-5 checks for slips, and GO-4 and the
//	      test build's refusal hold the rest.
//
// Shell and Python (.sh, .bash, .py, comments removed; test/vm is exempt: its scripts run inside the KVM guests):
//
//	SH-1  a file that assigns TEGO_CONFIG also sets TEGO_TEST_CHAIN_ANCHOR and TEGO_TEST_OWN_LOG_HOME, or calls kt_config
//	      or lib_init
//	SH-2  a Python file that opens a pseudo-terminal sets HISTFILE to /dev/null (a shell on it writes ~/.bash_history)
//	SH-3  a script that starts an interactive shell (-i) sets HISTFILE to /dev/null
//	SH-4  a script that builds cmd/tego builds it with tegotesthooks
//	SH-5  a script that runs a tego binary sets TEGO_TEST_CHAIN_ANCHOR and TEGO_TEST_OWN_LOG_HOME, or calls kt_config or
//	      lib_init; what counts as a run of the binary is in check.go (tegoSubcommands, notRuns)
//	SH-6  a script that runs a tego binary it takes from its caller (TEGO_BIN, --tego) refuses one that is not a test
//	      build: kt_require_testhooks or kt_ensure_tego, or a search for TEGO_TEST_CHAIN_ANCHOR, the one name only a test
//	      build contains
//	SH-7  a script that starts a run assigns XDG_RUNTIME_DIR, or calls kt_config or lib_init, and never assigns it the
//	      inherited value or a path under /run/user/: a launch makes <XDG_RUNTIME_DIR>/tego and removes the directories
//	      the invoking user's crashed runs left there
//	SH-8  every script under test/hosted/mac/ starts with the reviewed refusal unless GITHUB_ACTIONS=true and
//	      RUNNER_ENVIRONMENT=github-hosted, before any build, download, terminal or command
//
// Usage: go run ./tools/isocheck [root]   (root defaults to the working directory)
// Exit: 0 when every rule holds; 1 when one does not; 2 on a read or parse error.
package main

import (
	"fmt"
	"os"
	"sort"
)

func main() {
	root := "."
	if len(os.Args) > 1 {
		root = os.Args[1]
	}
	findings, err := check(root)
	if err != nil {
		fmt.Fprintf(os.Stderr, "isocheck: %v\n", err)
		os.Exit(2)
	}
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})
	for _, f := range findings {
		fmt.Println(f)
	}
	if len(findings) > 0 {
		fmt.Fprintf(os.Stderr, "isocheck: %d finding(s): a harness here could write the invoking user's own ~/.tego, ~/.bash_history or runtime directory\n", len(findings))
		os.Exit(1)
	}
}
