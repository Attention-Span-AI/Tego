// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && (amd64 || arm64)

package supervisor

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// heldMutations runs act on an expendable locked thread whose private filter notifies the syscalls nrs, and serves
// every notification with the production Loop and a real broker (ADR 0047). Each ask the broker publishes is shown to
// during (once, while the syscall is held, before the answer) and answered by approve. It returns the asks in
// the order they were published, the ledger lines and act's error.
func heldMutations(t *testing.T, nrs []uint32, pol *Policy, act func() error, during func(ask.Summary), approve func(ask.Summary) bool) ([]ask.Summary, *testSink, error) {
	t.Helper()
	return heldMutationsWith(t, nrs, pol, Options{}, act, during, approve)
}

// heldMutationsWith is heldMutations with the loop's other options (opts.Ask is the harness's broker).
func heldMutationsWith(t *testing.T, nrs []uint32, pol *Policy, opts Options, act func() error, during func(ask.Summary), approve func(ask.Summary) bool) ([]ask.Summary, *testSink, error) {
	t.Helper()
	insns := []bpf.Instruction{bpf.LoadAbsolute{Off: 0, Size: 4}}
	for i, nr := range nrs {
		insns = append(insns, bpf.JumpIf{Cond: bpf.JumpEqual, Val: nr, SkipTrue: uint8(len(nrs) - i)})
	}
	insns = append(insns, bpf.RetConstant{Val: unix.SECCOMP_RET_ALLOW}, bpf.RetConstant{Val: unix.SECCOMP_RET_USER_NOTIF})
	raw, err := bpf.Assemble(insns)
	if err != nil {
		t.Fatal(err)
	}
	type readyResult struct {
		ln  *sys.FD
		err error
	}
	ready, done := make(chan readyResult, 1), make(chan error, 1)
	var actor func()
	actor = func() {
		runtime.LockOSThread()
		if unix.Gettid() == unix.Getpid() {
			go actor()
			runtime.UnlockOSThread()
			return
		}
		if e := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); e != nil {
			ready <- readyResult{nil, e}
			return
		}
		ln, e := sys.Strict(sys.SeccompNewListenerFD(raw))
		ready <- readyResult{ln, e}
		if e != nil {
			return
		}
		done <- act()
		// Exiting locked destroys this thread and its private filter.
	}
	go actor()
	r := <-ready
	if r.err != nil {
		t.Fatalf("listener: %v", r.err)
	}
	defer r.ln.Close() //nolint:errcheck // New took it and no Run closes it; a second Close is a no-op
	runDir := t.TempDir()
	broker, err := ask.New(runDir, ask.Options{UID: uint32(os.Getuid()), Timeout: 3 * time.Second, Authorize: func(ask.Peer) error { return nil }, Emit: func(ask.Event) error { return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	sink := &testSink{}
	opts.Ask = broker.Request
	l, err := New(r.ln, pol, sink, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer l.closeAskScopes()
	var mu sync.Mutex
	var asked []ask.Summary
	stop := make(chan struct{})
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		seen := map[string]bool{}
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		for {
			select {
			case <-stop:
				return
			case <-time.After(2 * time.Millisecond):
			}
			pending, e := ask.ListFor(ctx, runDir, os.Getpid())
			if e != nil {
				continue
			}
			for _, p := range pending {
				if seen[p.AskID] {
					continue
				}
				seen[p.AskID] = true
				mu.Lock()
				asked = append(asked, p)
				mu.Unlock()
				if during != nil {
					during(p)
				}
				_, _ = ask.AnswerFor(ctx, runDir, os.Getpid(), p.AskID, approve(p), false)
			}
		}
	}()
	var handlers sync.WaitGroup
	var actErr error
	// Once the actor's thread is gone the listener polls POLLHUP at once and has nothing to receive, so the loop ends
	// on the actor's result, never on the poll.
	deadline := time.Now().Add(15 * time.Second)
	for finished := false; !finished; {
		pfd := []unix.PollFd{{Events: unix.POLLIN}}
		if e := r.ln.Borrow(func(fd int) error {
			pfd[0].Fd = int32(fd)
			_, e := unix.Poll(pfd, 20)
			return e
		}); e != nil && !errors.Is(e, unix.EINTR) {
			t.Fatal(e)
		}
		if pfd[0].Revents&unix.POLLIN != 0 {
			var raw sys.SeccompNotif
			if e := r.ln.Borrow(func(fd int) error { return sys.SeccompNotifRecv(fd, &raw) }); e == nil {
				handlers.Add(1)
				go func() { defer handlers.Done(); l.handle(newNotif(&raw)) }()
				continue
			}
		}
		select {
		case actErr = <-done:
			finished = true
		default:
			if time.Now().After(deadline) {
				t.Fatal("the held syscalls did not finish")
			}
			if pfd[0].Revents&unix.POLLHUP != 0 {
				time.Sleep(time.Millisecond)
			}
		}
	}
	handlers.Wait()
	close(stop)
	<-answered
	return asked, sink, actErr
}

// askScopePolicy is a tier-1 table whose fs.ask scopes are scopes, compiled as the compiler places them: in FSAsk and,
// with no rights, in FS.
func askScopePolicy(scopes ...string) *Policy {
	var rules []agent.FSRule
	for _, s := range scopes {
		rules = append(rules, agent.FSRule{Path: s, Resolved: s, Kind: agent.FSAsk, Raw: s})
	}
	pol := testPolicy(nil, append([]agent.FSRule(nil), rules...), nil)
	pol.Rules.Tier = backend.TierLandlock
	pol.Rules.FSAsk = rules
	return pol
}

// askReadScopePolicy is a tier-1 table whose one fs.ask_read scope is scope.
func askReadScopePolicy(scope string) *Policy {
	pol := testPolicy(nil, []agent.FSRule{{Path: scope, Resolved: scope, Kind: agent.FSDenyRead, AskRead: true, Raw: scope}}, nil)
	pol.Rules.Tier = backend.TierLandlock
	return pol
}

var mutationNRs = []uint32{unix.SYS_UNLINKAT, unix.SYS_MKDIRAT, unix.SYS_RENAMEAT, unix.SYS_RENAMEAT2, unix.SYS_SYMLINKAT, unix.SYS_LINKAT, unix.SYS_OPENAT}

type mutationLine struct {
	record.FSPayload
	GateFields
	OperationCompleted bool   `json:"operation_completed"`
	ResultUnknown      bool   `json:"result_unknown"`
	SyscallRet         *int64 `json:"syscall_ret"`
}

func lineOf(t *testing.T, ev *record.Event) mutationLine {
	t.Helper()
	var m mutationLine
	if err := json.Unmarshal(ev.Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func mustWrite(t *testing.T, p, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

// shown reports whether a listed ask's name is want as the list shows it: whole, or, for a name over the list's 128
// bytes, the protocol's cut of it (its start and its end) with the summary marked truncated.
func shown(s ask.Summary, got, want string) bool {
	listed, cut := askproto.Cut(want, askproto.MaxSummaryTarget)
	return got == listed && (!cut || s.TargetTruncated)
}

func readOr(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return "<" + err.Error() + ">"
	}
	return string(b)
}

func there(p string) bool { _, err := os.Lstat(p); return err == nil }

// tryOpen opens p and closes what it got: the open's own result is all the caller asks.
func tryOpen(p string, flags int) error {
	fd, err := unix.Openat(unix.AT_FDCWD, p, flags|unix.O_CLOEXEC, 0o600)
	if err == nil {
		_ = unix.Close(fd)
	}
	return err
}

// An approved rename in an fs.ask scope is made on the directory the ask pinned: a symlink the agent swaps during the
// hold (here outside the scope, where the agent may write) cannot redirect it (ADR 0047 (2), the TOCTOU harness).
func TestAskMutationRenameIsMadeOnThePinnedParentAfterASymlinkSwap(t *testing.T) {
	dir := t.TempDir()
	scope := filepath.Join(dir, "scope")
	a, b, link := filepath.Join(scope, "a"), filepath.Join(scope, "b"), filepath.Join(dir, "work", "link")
	mustWrite(t, filepath.Join(a, "tmp"), "approved bytes")
	mustWrite(t, filepath.Join(b, "tmp"), "decoy")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, link); err != nil {
		t.Fatal(err)
	}
	act := func() error {
		return unix.Renameat(unix.AT_FDCWD, filepath.Join(link, "tmp"), unix.AT_FDCWD, filepath.Join(link, "final"))
	}
	swap := func(ask.Summary) {
		_ = os.Remove(link)
		_ = os.Symlink(b, link)
	}
	asked, sink, err := heldMutations(t, mutationNRs, askScopePolicy(scope), act, swap, func(ask.Summary) bool { return true })
	if err != nil {
		t.Fatalf("approved rename: %v", err)
	}
	if len(asked) != 1 || asked[0].Op != record.FSRename || asked[0].Hold != ask.HoldMutation || !shown(asked[0], asked[0].Target, filepath.Join(a, "tmp")) || !shown(asked[0], asked[0].Target2, filepath.Join(a, "final")) {
		t.Fatalf("asks %+v", asked)
	}
	if got := readOr(filepath.Join(a, "final")); got != "approved bytes" {
		t.Fatalf("pinned destination holds %q", got)
	}
	if _, err := os.Lstat(filepath.Join(a, "tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pinned source still there: %v", err)
	}
	if got := readOr(filepath.Join(b, "tmp")); got != "decoy" {
		t.Fatalf("swapped-in directory changed: %q", got)
	}
	if _, err := os.Lstat(filepath.Join(b, "final")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the rename was redirected into the swapped directory: %v", err)
	}
	ev := sink.one(t)
	m := lineOf(t, ev)
	if ev.Kind != record.KindFS || ev.Authority != record.AuthorityHuman || ev.Verdict != record.VerdictAllow || m.Op != record.FSRename ||
		m.Path != filepath.Join(a, "tmp") || m.Path2 != filepath.Join(a, "final") || !m.OperationCompleted || m.SyscallRet == nil || *m.SyscallRet != 0 {
		t.Fatalf("line %+v %+v", ev, m)
	}
}

// Each mutation the person answers is completed or refused as answered, with one line saying which.
func TestAskMutationEachOpApprovedOrDenied(t *testing.T) {
	type tc struct {
		name    string
		op      string
		setup   func(t *testing.T, scope string)
		act     func(scope string) error
		approve bool
		check   func(t *testing.T, scope string)
	}
	exists := func(t *testing.T, p string, want bool) {
		t.Helper()
		_, err := os.Lstat(p)
		if (err == nil) != want {
			t.Fatalf("%s exists=%v, want %v (%v)", p, err == nil, want, err)
		}
	}
	cases := []tc{
		{"unlink approved", record.FSUnlink, func(t *testing.T, s string) { mustWrite(t, filepath.Join(s, "f"), "x") },
			func(s string) error { return unix.Unlinkat(unix.AT_FDCWD, filepath.Join(s, "f"), 0) }, true,
			func(t *testing.T, s string) { exists(t, filepath.Join(s, "f"), false) }},
		{"unlink denied", record.FSUnlink, func(t *testing.T, s string) { mustWrite(t, filepath.Join(s, "f"), "x") },
			func(s string) error { return unix.Unlinkat(unix.AT_FDCWD, filepath.Join(s, "f"), 0) }, false,
			func(t *testing.T, s string) { exists(t, filepath.Join(s, "f"), true) }},
		{"rmdir approved", record.FSUnlink, func(t *testing.T, s string) { _ = os.MkdirAll(filepath.Join(s, "d"), 0o755) },
			func(s string) error {
				return unix.Unlinkat(unix.AT_FDCWD, filepath.Join(s, "d")+"/", unix.AT_REMOVEDIR)
			}, true,
			func(t *testing.T, s string) { exists(t, filepath.Join(s, "d"), false) }},
		{"mkdir approved", record.FSMkdir, func(*testing.T, string) {},
			func(s string) error { return unix.Mkdirat(unix.AT_FDCWD, filepath.Join(s, "new"), 0o750) }, true,
			func(t *testing.T, s string) {
				st, err := os.Lstat(filepath.Join(s, "new"))
				if err != nil || !st.IsDir() || st.Mode().Perm()&^0o750 != 0 {
					t.Fatalf("mkdir made %v %v", st, err)
				}
			}},
		{"symlink approved", record.FSSymlink, func(*testing.T, string) {},
			func(s string) error { return unix.Symlinkat("target-text", unix.AT_FDCWD, filepath.Join(s, "ln")) }, true,
			func(t *testing.T, s string) {
				if got, err := os.Readlink(filepath.Join(s, "ln")); err != nil || got != "target-text" {
					t.Fatalf("symlink %q %v", got, err)
				}
			}},
		{"link approved", record.FSLink, func(t *testing.T, s string) { mustWrite(t, filepath.Join(s, "f"), "x") },
			func(s string) error {
				return unix.Linkat(unix.AT_FDCWD, filepath.Join(s, "f"), unix.AT_FDCWD, filepath.Join(s, "g"), 0)
			}, true,
			func(t *testing.T, s string) {
				if got := readOr(filepath.Join(s, "g")); got != "x" {
					t.Fatalf("link %q", got)
				}
			}},
		{"rename denied", record.FSRename, func(t *testing.T, s string) { mustWrite(t, filepath.Join(s, "f"), "x") },
			func(s string) error {
				return unix.Renameat(unix.AT_FDCWD, filepath.Join(s, "f"), unix.AT_FDCWD, filepath.Join(s, "g"))
			}, false,
			func(t *testing.T, s string) {
				exists(t, filepath.Join(s, "f"), true)
				exists(t, filepath.Join(s, "g"), false)
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			scope := filepath.Join(t.TempDir(), "scope")
			if err := os.MkdirAll(scope, 0o755); err != nil {
				t.Fatal(err)
			}
			c.setup(t, scope)
			asked, sink, err := heldMutations(t, mutationNRs, askScopePolicy(scope), func() error { return c.act(scope) }, nil, func(ask.Summary) bool { return c.approve })
			if len(asked) != 1 || asked[0].Op != c.op || asked[0].Hold != ask.HoldMutation {
				t.Fatalf("asks %+v", asked)
			}
			if c.approve != (err == nil) || (!c.approve && !errors.Is(err, unix.EACCES)) {
				t.Fatalf("syscall answered %v (approve %v)", err, c.approve)
			}
			c.check(t, scope)
			ev := sink.one(t)
			if c.approve && (ev.Authority != record.AuthorityHuman || ev.Verdict != record.VerdictAllow || !lineOf(t, ev).OperationCompleted) {
				t.Fatalf("approved line %+v", ev)
			}
			if !c.approve && (ev.Verdict != record.VerdictRefused || ev.Reason != record.ReasonAskDenied || lineOf(t, ev).Op != c.op) {
				t.Fatalf("denied line %+v", ev)
			}
		})
	}
}

// A rename or link whose ends lie in different entries is refused as unsupported, EXDEV, without asking anyone: the
// kernel's own answer to a move across what it cannot carry rights over, so a tool falls back to copy and unlink,
// each asked where it lands (ADR 0047 (3)).
func TestAskMutationCrossEntryRenameIsRefusedUnsupported(t *testing.T) {
	dir := t.TempDir()
	s1, s2, outside := filepath.Join(dir, "s1"), filepath.Join(dir, "s2"), filepath.Join(dir, "outside")
	mustWrite(t, filepath.Join(s1, "f"), "x")
	if err := os.MkdirAll(s2, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, to := range []string{filepath.Join(s2, "f"), filepath.Join(outside, "f")} {
		act := func() error { return unix.Renameat(unix.AT_FDCWD, filepath.Join(s1, "f"), unix.AT_FDCWD, to) }
		asked, sink, err := heldMutations(t, mutationNRs, askScopePolicy(s1, s2), act, nil, func(ask.Summary) bool { return true })
		if !errors.Is(err, unix.EXDEV) || len(asked) != 0 {
			t.Fatalf("rename to %s: %v, asks %+v", to, err, asked)
		}
		if got := readOr(filepath.Join(s1, "f")); got != "x" {
			t.Fatalf("source moved: %q", got)
		}
		ev := sink.one(t)
		if m := lineOf(t, ev); ev.Verdict != record.VerdictRefused || ev.Reason != record.ReasonRenameOutsideContract || !m.CompletionUnsupported || m.Path2 != to {
			t.Fatalf("line %+v %+v", ev, m)
		}
	}
}

// A mutation beneath no scope keeps the path it had before ADR 0047, in a run with scopes too: it is continued for the
// kernel to decide (this harness has no Landlock, so it runs), nobody is asked, and a deny_read elsewhere does not turn
// it into the supervisor's own refusal.
func TestAskMutationBeneathNoScopeKeepsItsPath(t *testing.T) {
	dir := t.TempDir()
	scope, secret := filepath.Join(dir, "scope"), filepath.Join(dir, "secret")
	mustWrite(t, filepath.Join(scope, "f"), "x")
	mustWrite(t, filepath.Join(secret, "f"), "x")
	pol := askScopePolicy(scope)
	pol.Rules.FS = append(pol.Rules.FS, agent.FSRule{Path: secret, Resolved: secret, Kind: agent.FSDenyRead, Raw: secret})
	asked, _, err := heldMutations(t, mutationNRs, pol, func() error { return unix.Unlinkat(unix.AT_FDCWD, filepath.Join(secret, "f"), 0) }, nil, func(ask.Summary) bool { return true })
	if err != nil || len(asked) != 0 {
		t.Fatalf("unlink beneath no scope: %v, asks %+v", err, asked)
	}
}

// TestHeldRequestsKeepToTheTasksOwnReach: a change or an open whose name goes through the /proc entries of a process the
// task may not look into is not asked about and not made: the call ends as the task's own lookup does, with one refused
// line. Through the task's own entries the same names are asked about and completed.
func TestHeldRequestsKeepToTheTasksOwnReach(t *testing.T) {
	askWrites := func(t *testing.T, scope string) *Policy { return askScopePolicy(scope) }
	cases := []struct {
		name string
		pol  func(t *testing.T, scope string) *Policy
		act  func(via, scope string) error
		done func(scope string) bool // whether the call had its effect; nil for a read, which has none
	}{
		{"unlink", askWrites,
			func(via, _ string) error { return unix.Unlinkat(unix.AT_FDCWD, via+"/f", 0) },
			func(scope string) bool { return !there(scope + "/f") }},
		{"mkdir", askWrites,
			func(via, _ string) error { return unix.Mkdirat(unix.AT_FDCWD, via+"/new", 0o755) },
			func(scope string) bool { return there(scope + "/new") }},
		{"symlink", askWrites,
			func(via, _ string) error { return unix.Symlinkat("target", unix.AT_FDCWD, via+"/new") },
			func(scope string) bool { return there(scope + "/new") }},
		{"link", askWrites,
			func(via, _ string) error { return unix.Linkat(unix.AT_FDCWD, via+"/f", unix.AT_FDCWD, via+"/new", 0) },
			func(scope string) bool { return there(scope + "/new") }},
		{"rename from", askWrites,
			func(via, scope string) error {
				return unix.Renameat(unix.AT_FDCWD, via+"/f", unix.AT_FDCWD, scope+"/new")
			},
			func(scope string) bool { return there(scope + "/new") }},
		{"rename to", askWrites,
			func(via, scope string) error {
				return unix.Renameat(unix.AT_FDCWD, scope+"/f", unix.AT_FDCWD, via+"/new")
			},
			func(scope string) bool { return there(scope + "/new") }},
		{"open for writing", askWrites,
			func(via, _ string) error { return tryOpen(via+"/f", unix.O_WRONLY|unix.O_TRUNC) },
			func(scope string) bool { return readOr(scope+"/f") == "" }},
		{"create", askWrites,
			func(via, _ string) error { return tryOpen(via+"/new", unix.O_WRONLY|unix.O_CREAT) },
			func(scope string) bool { return there(scope + "/new") }},
		{"open for writing with a dot-dot name", askWrites,
			func(via, _ string) error { return tryOpen(via+"/d/../f", unix.O_WRONLY|unix.O_TRUNC) },
			func(scope string) bool { return readOr(scope+"/f") == "" }},
		{"read under fs.ask_read", func(_ *testing.T, scope string) *Policy { return askReadScopePolicy(scope) },
			func(via, _ string) error { return tryOpen(via+"/f", unix.O_RDONLY) }, nil},
		{"read a gate raises to an ask", func(t *testing.T, scope string) *Policy {
			pol := testPolicy(nil, nil, nil)
			pol.Rules.Tier, pol.Rules.Workdir = backend.TierLandlock, scope
			pol.Rules.Gate = testGate(t, gate.ReadMatches, "f", 70)
			pol.Rules.AskConfig = &agent.AskConfig{Hold: agent.AskHoldConnect, Timeout: agent.Duration(3 * time.Second), MaxPending: 4}
			return pol
		}, func(via, _ string) error { return tryOpen(via+"/f", unix.O_RDONLY) }, nil},
	}
	for _, way := range []string{"cwd", "root", "fd", "own"} {
		for _, tc := range cases {
			t.Run(way+"/"+tc.name, func(t *testing.T) {
				scope := filepath.Join(t.TempDir(), "scope")
				mustWrite(t, scope+"/f", "x")
				mustWrite(t, scope+"/d/f", "x")
				held, err := os.Open(scope)
				if err != nil {
					t.Fatal(err)
				}
				defer held.Close() //nolint:errcheck // opened for its descriptor alone
				other := "/proc/" + strconv.Itoa(spawnTask(t, scope, held))
				via := map[string]string{"cwd": other + "/cwd", "root": other + "/root" + scope, "fd": other + "/fd/3",
					"own": "/proc/self/fd/" + strconv.Itoa(int(held.Fd()))}[way]
				var domain, stat error
				asked, sink, err := heldMutations(t, mutationNRs, tc.pol(t, scope), func() error {
					if domain = inOwnLandlockDomain(); domain != nil {
						return domain
					}
					var st unix.Stat_t
					stat = unix.Stat(via+"/f", &st)
					return tc.act(via, scope)
				}, nil, func(ask.Summary) bool { return true })
				if domain != nil {
					t.Fatalf("the Landlock domain: %v", domain)
				}
				if way == "own" {
					if stat != nil || err != nil || len(asked) != 1 || (tc.done != nil && !tc.done(scope)) {
						t.Fatalf("the task's own stat %v, the call %v, asks %+v: want the approved call made", stat, err, asked)
					}
					return
				}
				if !errors.Is(stat, unix.EACCES) {
					t.Fatalf("the task's own stat says %v, want EACCES: this case proves nothing", stat)
				}
				if !errors.Is(err, unix.EACCES) || len(asked) != 0 || (tc.done != nil && tc.done(scope)) {
					t.Fatalf("the call %v, asks %+v: want EACCES, nobody asked and nothing changed", err, asked)
				}
				if ev := sink.one(t); ev.Verdict != record.VerdictRefused {
					t.Fatalf("line %+v", ev)
				}
			})
		}
	}
}

// TestHeldRequestsFollowLinksAsTheKernelDoes makes each call twice on a fixture of its own, by itself and held for an
// answer that approves it. Where the kernel refuses the task's own call over a symlink it will not follow
// (fs.protected_symlinks, a nosymfollow mount) or a sticky folder's file (fs.protected_regular), nobody is asked and
// nothing is made; where it follows the link, the call is asked about once and made. Root only: a mount, and links and a
// file of another owner. The task is root too, whom the kernel refuses the same.
func TestHeldRequestsFollowLinksAsTheKernelDoes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("root only: a nosymfollow mount, and symlinks and a file of another owner")
	}
	for _, name := range []string{"protected_symlinks", "protected_regular"} {
		sysctl := "/proc/sys/fs/" + name
		old, err := os.ReadFile(sysctl)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sysctl, []byte("1"), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.WriteFile(sysctl, old, 0o644) })
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	// The fixture: scope/f, and links to it ("file") and to scope ("folder"), another's, in a sticky world-writable folder
	// of a third owner and on a nosymfollow mount; and shared/f, another's file in such a folder.
	fixture := func(t *testing.T) string {
		dir := t.TempDir()
		mustWrite(t, dir+"/scope/f", "x")
		mustWrite(t, dir+"/shared/f", "x")
		must(t, os.Chown(dir+"/shared/f", 65534, 65534))
		for _, d := range []string{"sticky", "nosymfollow"} {
			must(t, os.Mkdir(dir+"/"+d, 0o755))
		}
		must(t, unix.Mount("tmpfs", dir+"/nosymfollow", "tmpfs", unix.MS_NOSYMFOLLOW, "mode=0755"))
		t.Cleanup(func() { _ = unix.Unmount(dir+"/nosymfollow", unix.MNT_DETACH) })
		for _, d := range []string{"sticky", "shared"} {
			must(t, os.Chown(dir+"/"+d, 65533, 65533))
			must(t, os.Chmod(dir+"/"+d, 0o777|os.ModeSticky))
		}
		for _, d := range []string{"sticky", "nosymfollow"} {
			must(t, os.Symlink(dir+"/scope/f", dir+"/"+d+"/file"))
			must(t, os.Symlink(dir+"/scope", dir+"/"+d+"/folder"))
			must(t, os.Lchown(dir+"/"+d+"/file", 65534, 65534))
			must(t, os.Lchown(dir+"/"+d+"/folder", 65534, 65534))
		}
		return dir
	}
	const at = unix.AT_FDCWD
	made := func(name string) func(dir string) bool { return func(dir string) bool { return there(dir + name) } }
	gone := func(name string) func(dir string) bool { return func(dir string) bool { return !there(dir + name) } }
	emptied := func(name string) func(dir string) bool {
		return func(dir string) bool { return readOr(dir+name) == "" }
	}
	opened := func(name string, flags int) func(dir string) error {
		return func(dir string) error { return tryOpen(dir+name, flags) }
	}
	for _, tc := range []struct {
		name string
		act  func(dir string) error
		done func(dir string) bool // whether the call had its effect; nil for a read, which has none
		want error                 // the kernel's own answer to the task's own call
	}{
		{"open of a sticky folder's link", opened("/sticky/file", unix.O_WRONLY|unix.O_TRUNC), emptied("/scope/f"), unix.EACCES},
		{"read of a sticky folder's link", opened("/sticky/file", unix.O_RDONLY), nil, unix.EACCES},
		{"open through a sticky folder's link", opened("/sticky/folder/f", unix.O_WRONLY|unix.O_TRUNC), emptied("/scope/f"), nil},
		{"create through a sticky folder's link", opened("/sticky/folder/new", unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL), made("/scope/new"), nil},
		{"unlink through a sticky folder's link", func(dir string) error { return unix.Unlinkat(at, dir+"/sticky/folder/f", 0) }, gone("/scope/f"), nil},
		{"mkdir through a sticky folder's link", func(dir string) error { return unix.Mkdirat(at, dir+"/sticky/folder/new", 0o755) }, made("/scope/new"), nil},
		{"open of a link on a nosymfollow mount", opened("/nosymfollow/file", unix.O_WRONLY|unix.O_TRUNC), emptied("/scope/f"), unix.ELOOP},
		{"read of a link on a nosymfollow mount", opened("/nosymfollow/file", unix.O_RDONLY), nil, unix.ELOOP},
		{"open through a nosymfollow mount", opened("/nosymfollow/folder/f", unix.O_WRONLY|unix.O_TRUNC), emptied("/scope/f"), unix.ELOOP},
		{"unlink through a nosymfollow mount", func(dir string) error { return unix.Unlinkat(at, dir+"/nosymfollow/folder/f", 0) }, gone("/scope/f"), unix.ELOOP},
		{"mkdir through a nosymfollow mount", func(dir string) error { return unix.Mkdirat(at, dir+"/nosymfollow/folder/new", 0o755) }, made("/scope/new"), unix.ELOOP},
		{"symlink through a nosymfollow mount", func(dir string) error { return unix.Symlinkat("target", at, dir+"/nosymfollow/folder/new") }, made("/scope/new"), unix.ELOOP},
		{"link through a nosymfollow mount", func(dir string) error {
			return unix.Linkat(at, dir+"/scope/f", at, dir+"/nosymfollow/folder/new", 0)
		}, made("/scope/new"), unix.ELOOP},
		{"rename through a nosymfollow mount", func(dir string) error {
			return unix.Renameat(at, dir+"/nosymfollow/folder/f", at, dir+"/scope/new")
		}, made("/scope/new"), unix.ELOOP},
		{"O_CREAT open of another's file in a sticky folder", opened("/shared/f", unix.O_WRONLY|unix.O_TRUNC|unix.O_CREAT), emptied("/shared/f"), unix.EACCES},
		{"open of another's file in a sticky folder", opened("/shared/f", unix.O_WRONLY|unix.O_TRUNC), emptied("/shared/f"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.act(fixture(t)); !errors.Is(err, tc.want) {
				t.Fatalf("the kernel answers the call itself %v, want %v: this case proves nothing", err, tc.want)
			}
			dir := fixture(t)
			pol := askScopePolicy(dir+"/scope", dir+"/shared")
			if tc.done == nil {
				pol = askReadScopePolicy(dir + "/scope")
			}
			asked, sink, err := heldMutations(t, mutationNRs, pol, func() error { return tc.act(dir) }, nil, func(ask.Summary) bool { return true })
			if tc.want == nil {
				if err != nil || len(asked) != 1 || !tc.done(dir) {
					t.Fatalf("the call %v, asks %+v: want it asked about once and made", err, asked)
				}
				return
			}
			if !errors.Is(err, tc.want) || len(asked) != 0 || (tc.done != nil && tc.done(dir)) {
				t.Fatalf("the call %v, asks %+v: want the kernel's own %v, nobody asked and nothing changed", err, asked, tc.want)
			}
			if ev := sink.one(t); ev.Verdict != record.VerdictRefused {
				t.Fatalf("line %+v", ev)
			}
		})
	}
}

// No approval reaches a protected target or a directory above one (deny_write's ancestors, space 4): the mutation is
// refused before anyone is asked.
func TestAskMutationNeverReachesADenyWriteTargetOrItsAncestor(t *testing.T) {
	var scope string // each case's own, made afresh below
	acts := map[string]func() error{
		"rename the target's parent": func() error {
			return unix.Renameat(unix.AT_FDCWD, filepath.Join(scope, ".claude"), unix.AT_FDCWD, filepath.Join(scope, "moved"))
		},
		"unlink inside the target": func() error {
			return unix.Unlinkat(unix.AT_FDCWD, filepath.Join(scope, ".claude", "settings.json"), 0)
		},
		"rename onto the target": func() error {
			return unix.Renameat(unix.AT_FDCWD, filepath.Join(scope, "f"), unix.AT_FDCWD, filepath.Join(scope, ".claude", "settings.json"))
		},
		"link into the target": func() error {
			return unix.Linkat(unix.AT_FDCWD, filepath.Join(scope, "f"), unix.AT_FDCWD, filepath.Join(scope, ".claude", "x"), 0)
		},
	}
	for name, act := range acts {
		t.Run(name, func(t *testing.T) {
			scope = filepath.Join(t.TempDir(), "scope")
			mustWrite(t, filepath.Join(scope, ".claude", "settings.json"), "{}")
			mustWrite(t, filepath.Join(scope, "f"), "x")
			pol := askScopePolicy(scope)
			target := filepath.Join(scope, ".claude")
			pol.Rules.AskDenyWrite = []agent.FSRule{{Path: target, Resolved: target, Kind: agent.FSDenyWrite, BuiltIn: true}}
			asked, sink, err := heldMutations(t, mutationNRs, pol, act, nil, func(ask.Summary) bool { return true })
			if !errors.Is(err, unix.EACCES) || len(asked) != 0 {
				t.Fatalf("%v, asks %+v", err, asked)
			}
			if got := readOr(filepath.Join(scope, ".claude", "settings.json")); got != "{}" {
				t.Fatalf("target changed: %q", got)
			}
			if ev := sink.one(t); ev.Verdict != record.VerdictRefused || ev.Rule != pol.Rules.AskDenyWrite[0].RuleName() {
				t.Fatalf("line %+v", ev)
			}
		})
	}
}

// The owner's question (ADR 0047 (4)): Claude Code's Write tool writes a temporary file and renames it over the file.
// An approved open of the temporary file does not license the rename: the rename is asked by itself, naming both ends,
// and only its own approval makes it.
func TestAskMutationAnApprovedOpenDoesNotLicenseTheRename(t *testing.T) {
	scope := filepath.Join(t.TempDir(), "scope")
	mustWrite(t, filepath.Join(scope, "notes.md"), "old")
	tmp, final := filepath.Join(scope, "notes.md.tmp.1"), filepath.Join(scope, "notes.md")
	act := func() error {
		fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC, 0o644)
		if err != nil {
			return err
		}
		if _, err = unix.Write(fd, []byte("new")); err != nil {
			return err
		}
		if err = unix.Close(fd); err != nil {
			return err
		}
		return unix.Renameat(unix.AT_FDCWD, tmp, unix.AT_FDCWD, final)
	}
	for _, renameApproved := range []bool{true, false} {
		_ = os.Remove(tmp)
		mustWrite(t, final, "old")
		asked, _, err := heldMutations(t, mutationNRs, askScopePolicy(scope), act, nil, func(s ask.Summary) bool { return s.Op != record.FSRename || renameApproved })
		if len(asked) != 2 || asked[0].Op != record.FSOpen || !shown(asked[0], asked[0].Target, tmp) || asked[1].Op != record.FSRename || !shown(asked[1], asked[1].Target, tmp) || !shown(asked[1], asked[1].Target2, final) {
			t.Fatalf("asks %+v", asked)
		}
		want := "new"
		if !renameApproved {
			want = "old"
			if !errors.Is(err, unix.EACCES) || readOr(tmp) != "new" {
				t.Fatalf("denied rename: %v, tmp %q", err, readOr(tmp))
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if got := readOr(final); got != want {
			t.Fatalf("rename approved=%v: final holds %q", renameApproved, got)
		}
	}
}

// A person's live block outranks the ask (liveFS, as for a held open): a mutation in an fs.ask scope under a write block
// is refused under the block before anyone is asked, and a block added while the person decides refuses the approved
// mutation, which is then not made.
func TestAskMutationALiveBlockRefusesBeforeAndAfterTheAsk(t *testing.T) {
	for _, during := range []bool{false, true} {
		t.Run(map[bool]string{false: "before", true: "while held"}[during], func(t *testing.T) {
			scope := filepath.Join(t.TempDir(), "scope")
			f := filepath.Join(scope, "f")
			mustWrite(t, f, "x")
			block := liveSet(t, "write", scope)
			var set atomic.Pointer[liveblock.Set]
			var hook func(ask.Summary)
			if during {
				hook = func(ask.Summary) { set.Store(block) }
			} else {
				set.Store(block)
			}
			opts := Options{LiveBlocks: set.Load}
			asked, sink, err := heldMutationsWith(t, mutationNRs, askScopePolicy(scope), opts, func() error { return unix.Unlinkat(unix.AT_FDCWD, f, 0) }, hook, func(ask.Summary) bool { return true })
			if !errors.Is(err, unix.EACCES) || (len(asked) != 0) != during {
				t.Fatalf("unlink under a live block: %v, asks %+v", err, asked)
			}
			if got := readOr(f); got != "x" {
				t.Fatalf("the file was removed: %q", got)
			}
			if ev := sink.one(t); ev.Verdict != record.VerdictRefused || !strings.HasPrefix(ev.Rule, "live.block[write:") {
				t.Fatalf("line %+v", ev)
			}
		})
	}
}
