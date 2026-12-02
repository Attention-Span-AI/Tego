// SPDX-License-Identifier: Apache-2.0

// Package testutil holds helpers that the tree's own tests share. Only _test.go files import it, so
// nothing here reaches a shipped binary.
//
// LeakCheckMain is a TestMain body that fails a package's test binary when, after every test has run,
// the runtime can prove a goroutine is leaked: blocked on a channel, a sync.Cond, a sync.WaitGroup or
// another concurrency primitive that nothing still running can ever reach (Go 1.27's goroutineleak
// profile). The long-lived goroutines of a run (the recorder and uprobe drains, the DNS refresher, the
// limits watcher, the supervisor's workers) must all end with the run, and a drain that outlives a
// `tego run` pins its ring, its descriptors and its memory for as long as the process lives.
//
// NoFDLeak is the descriptor table's check (ADR 0023 A8): it fails a test whose descriptor table grew between
// its call and the test's Cleanup, and refuses a parallel test, where the delta would mean nothing.
//
// PollReadable is how a test waits, up to a bound, for a descriptor to become readable: poll(2), resumed for the
// time left when a signal ends it. poll is never restarted after a signal handler, and a Go test process takes
// signals while it waits (the runtime's own preemption signal among them), so a single poll that takes EINTR for a
// failure fails a test at random.
//
// GuardedMain, GuardedLeakCheckMain and GuardedStdioLeakCheckMain (which also fails the binary on a standard
// descriptor a test closed or replaced) are the other TestMain gate (over GuardRealTego): they fail a package
// whose tests can start a run, a sweep, a gc, a reaper or the tego binary when anything in the invoking user's
// real ~/.tego or ~/.bash_history (found through passwd, as tego finds its home, and through $HOME as the binary
// started only for an account passwd names no home for, where tego falls back to it) changed while they ran, or
// when the invoking user's runtime parent (/run/user/<uid>/tego, and <XDG_RUNTIME_DIR>/tego for the variable the
// binary started with) was made, removed or replaced, holds a new entry no live run locks, or lost a crashed run's
// entry. PrivateRuntimeDir is what such a package's TestMain calls first, so its runs keep their runtime
// directories under its own temporary parent.
// tools/isocheck GO-4 names the packages that must exit with their code. Started as go test starts a test binary,
// they run the tests in a re-executed child and check once it ended, so a test that panics or runs into the test
// timeout after a write is reported too.
//
// TegoEnv is the environment a test gives a tego binary built with -tags tegotesthooks that it starts as a
// subprocess: the chain anchor, the own-log home and XDG_RUNTIME_DIR in the test's own directory, never the
// invoking user's.
// ShortRuntimeDir makes a unique mode-0700 temporary child of /run/user/<uid> for clients whose
// Unix socket paths cannot fit beneath TempDir. Cleanup removes only that child; the normal
// login runtime is never handed to a test run or swept. Durable state still belongs in TempDir.
//
// SunPathDir is the temporary directory for a Unix socket fixture: short enough, whatever TMPDIR is, that a socket name of the
// length the caller gives binds beneath it (sun_path holds 107 bytes), beneath TMPDIR when that leaves room and beneath
// /tmp when it does not.
//
// TimingMode, Mode.Measure, Mode.Judge and Mode.JudgeRatio are how a test holds code to an absolute timing budget
// (docs/BENCHMARKS.md, "Timing budgets in the test suites"): Measure takes the fastest of many interleaved rounds, less
// the clock's own cost, on the wall clock alone in budget mode (MinOf) and in the unit gate on the calling thread's
// figures from the same samples (MinOfThread: the wall clock, the thread's own time and its CPU time), and Judge
// (JudgeRatio, for a ratio to a fixed workload) holds the Figure to the budget's Limit and Target as its spec writes
// them in budget mode (BudgetsEnv=1, which scripts/timing-budgets.sh sets where the machine is quiet, and
// BudgetsEnv=hosted on a hosted CI runner, which holds a SystemCalls budget, one whose cost is a few system calls and
// whose Limit the runner's figures missed, to HostedSystemCallFactor times its figures). In every other run, the unit gate, it holds the own time to CeilingFactor times the Limit and the
// same samples' wall clock to WallCeilingFactor times it; a pace across threads and processes, which no one thread's
// figures are, is held on the wall clock to CeilingFactor times its Limit. A sample's own time is its wall clock less
// the thread's run-queue delay over it (/proc/thread-self/schedstat) beyond the CPU time the process's other threads
// had over it, where the thread never blocked, and its whole wall clock where it did: it keeps the code's work, the
// work it hands to other goroutines and the waits the code makes, and leaves out the waits for a CPU that other
// processes fill, which nothing bounds. A wait can still hide in it where another process's work fills it and the
// thread never blocks (a thread that process preempts just as it parks, or a wait that yields its CPU instead of
// sleeping), which takes another process wanting the thread's CPU, and the fastest sample can be one where it did; the
// wall clock never hides one, so a wait past a hundred Limits fails on any machine, and one past ten fails wherever it
// cannot hide. CPU time alone would never see a regression that only waits. MinOf on ThreadCPU alone is for relative
// bounds, two sizes of the same code.
//
// Eventually, EventuallyErr, Never and WaitCeiling are how a test waits for something to happen: Eventually polls a condition
// from the test's own goroutine until it is true, EventuallyErr until it returns nil and says in its failure what it
// last returned, and a failure names the event, the last state seen and the ceiling. The ceiling is one for the whole
// tree: WaitCeiling, never under 10 seconds, three times that in a race build, times the number in the environment
// variable WaitFactorEnv (TEGO_TEST_WAIT_FACTOR) for a machine known to be slow. A wait ends the moment its event
// happens, so the ceiling costs nothing in a passing run. These helpers never assert how long a wait took and offer
// no way to: a test that holds the product to a deadline it documents measures that deadline itself. Never is for the
// claim that something does not happen, over a window the caller names (the one wait on the wall clock), after the
// event that shows it could have. A test waits for
// the event it asserts (a line written, a process gone), never for a time, and never with a fixed sleep.
//
// HeldCall and HeldSyscall are how a test makes a call that stays blocked in the kernel until a goroutine of its own
// answers a notification (a seccomp user notification, a fanotify permission event): HeldCall runs the call while the
// answer is served, with the collector turned off and a collection run to completion before the answering goroutine
// exists (a collection that cannot stop a thread held in a call it counts as running, and a goroutine it has stopped
// that would answer it, hung three hosted runs for 44 minutes), and HeldSyscall makes the call through unix.Syscall,
// which the runtime counts as a system call. A test file outside this package that calls RawSyscall, or Getppid
// (a raw call), is a finding of tools/rulecheck unless the check's allow-list names it with its reason.
//
// BaselineCases supplies raw required-member mutations for independent record readers.
//
// Imports: pkg/spec/record, the standard library, golang.org/x/sys/unix and internal/realtego (which imports only the standard
// library, and is where the test build of tego finds the same homes). Must not import anything else under internal/ or pkg/: a helper
// every package's tests import cannot depend on any of them without an import cycle.
// The separate contracttest and ledgertest subpackages depend on the public
// compiler and record schema respectively; importing either never changes this
// package's dependency graph.
package testutil
