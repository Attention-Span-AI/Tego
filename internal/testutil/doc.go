// SPDX-License-Identifier: AGPL-3.0-only

// Package testutil holds helpers that the tree's own tests share. Only _test.go files import it, so nothing here
// reaches a shipped binary.
//
// LeakCheckMain is a TestMain body that fails a package's test binary when, after every test, the runtime can prove a
// goroutine is leaked (Go 1.27's goroutineleak profile). A drain that outlives a `tego run` pins its ring, descriptors
// and memory.
//
// GuardedMain, GuardedLeakCheckMain and GuardedStdioLeakCheckMain are the TestMain gate for a package whose tests can
// start a run, a sweep, a gc, a reaper or the tego binary: they fail the binary when anything in the invoking user's
// real ~/.tego or ~/.bash_history changed, or the user's runtime parent (/run/user/<uid>/tego) was made, removed or
// replaced or holds an entry no live run locks (the Stdio variant also fails on a standard descriptor a test closed or
// replaced). PrivateRuntimeDir is what such a TestMain calls first. tools/isocheck GO-4 names the packages that must
// use the guard.
//
// TegoEnv is the environment a test gives a tego binary built with -tags tegotesthooks: the chain anchor, own-log home
// and XDG_RUNTIME_DIR in the test's own directory, never the invoking user's.
//
// NoFDLeak is the descriptor table's check (ADR 0023 A8): it fails a test whose table grew between its call and its
// Cleanup, and refuses a parallel test, where the delta would mean nothing.
//
// PollReadable is how a test waits, up to a bound, for a descriptor to become readable. poll(2) is resumed for the time
// left after a signal: a Go test process takes signals while it waits, and a single poll that takes EINTR as a failure
// fails a test at random.
//
// ShortRuntimeDir and SunPathDir are the places for a Unix socket fixture. ShortRuntimeDir makes a unique mode-0700
// child of /run/user/<uid> (cleanup removes only that child); SunPathDir is a temporary directory short enough that a
// socket name of the caller's length binds beneath it (sun_path holds 107 bytes).
//
// HeldCall and HeldSyscall are how a test makes a call that stays blocked in the kernel until a goroutine of the test
// answers a notification (a seccomp user notification, a fanotify permission event). HeldCall turns the collector off
// and runs a collection to completion before the answering goroutine exists: a collection that cannot stop a thread
// held in a call it counts as running, and a goroutine it has stopped that would answer it, hung three hosted runs.
// HeldSyscall goes through unix.Syscall, which the runtime counts as a system call. A test outside this package that
// calls RawSyscall or Getppid is a finding of tools/rulecheck unless its allow-list names it with a reason.
//
// Eventually, EventuallyErr, Await and Never are how a test waits: for the event it asserts, never for a time and never
// with a fixed sleep. Eventually and EventuallyErr poll a state, Await receives from a channel. All three end only at the
// event or shortly before the test's own deadline (t.Deadline), where the failure names the event and, for the polls,
// the last state seen; with no deadline (go test -timeout 0) they wait for ever. No ceiling is scaled by a build, a
// variable or the load. These helpers never assert how long a wait took. Never is for the claim that something does not
// happen, over a fixed window the caller names, after the event that shows it could have.
//
// TimeLeft, Context and BinaryBudget give the code under test a bound that comes from the same deadline (a client's
// timeout, a check's allowance, a context): the test's time left less a margin, a context that ends with the test, the
// binary's own timeout for a TestMain.
//
// TimingMode, Mode.Measure, Mode.Judge and Mode.JudgeRatio are how a test holds code to an absolute timing budget
// (docs/BENCHMARKS.md, "Timing budgets in the test suites"). Budget mode (BudgetsEnv=1, set by scripts/timing-budgets.sh
// on a quiet machine) judges the wall clock against the budget; the unit gate judges the thread's own time, which leaves
// out waits for a CPU other processes fill, against CeilingFactor times the Limit and the wall clock against
// WallCeilingFactor times it, so a wait past a hundred Limits still fails on any machine.
//
// BaselineCases supplies raw required-member mutations for independent record readers.
//
// RunScopeDir is the run's scope for the cgroup a process of a launched run is in. The process sits in a leaf of the
// scope (ADR 0161); the limits, the attached programs, the run-set row and the cgroup id the record names are the
// scope's, so a test that reads one of them beside a member's own cgroup takes the scope from here.
//
// Imports: pkg/spec/record, the standard library, golang.org/x/sys/unix and internal/realtego (which imports only the standard
// library, and is where the test build of tego finds the same homes). Must not import anything else under internal/ or pkg/: a helper
// every package's tests import cannot depend on any of them without an import cycle.
// The separate contracttest and ledgertest subpackages depend on the public
// compiler and record schema respectively; importing either never changes this
// package's dependency graph.
package testutil
