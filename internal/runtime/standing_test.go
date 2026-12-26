// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// rememberOpts is one run of an agent whose contract sets ask.remember.
type rememberOpts struct {
	remember  time.Duration // ask.remember; a week when zero
	hash      byte          // the contract's hash, whose first byte this is
	cmd       []string
	retention time.Duration // the machine's; thirty days when zero
	uid       int           // the account the agent runs as; 1000 when zero
	root      bool          // the agent runs as root
	setuid    bool
	window    time.Duration // limits.window, when the same contract sets one
	// The facts a summary is held to, each defaulting to the value every run of a test has: the folder, the host's name, the
	// build's commit, the tier, the effective rules' hash and the run-command grant.
	cwd, host, build, grant string
	hostErr                 bool // the host's name cannot be read
	// timeout is how long a held request waits, and timeoutStands is ask.on_timeout: refuse_always.
	timeout       time.Duration
	timeoutStands bool
	// relaxes are the fs.ask_read rules that open a built-in credential entry to asking.
	relaxes []string
	// authority is the run's approval floor; the zero value is a personal machine's.
	authority config.LocalAuthority
	tier      backend.Tier
	effective byte
}

// rememberRun is a started run: its ledger open with run_start written, its broker serving, as the launcher has them just
// before the agent is released.
type rememberRun struct {
	t *testing.T
	r *runner
}

// startRemember starts the next run of the rig's agent: the window and the standing answers read as prepare reads them,
// run_start written, the broker made with the options the run gives it, the gap lines about the answers written.
func (g *windowRig) startRemember(o rememberOpts) (*rememberRun, error) {
	g.t.Helper()
	if o.remember == 0 {
		o.remember = 7 * 24 * time.Hour
	}
	if o.retention == 0 {
		o.retention = thirtyDays
	}
	if o.uid == 0 && !o.root {
		o.uid = 1000
	}
	if o.cmd == nil {
		o.cmd = []string{"agent", "--serve"}
	}
	if o.cwd == "" {
		o.cwd = "/p"
	}
	if o.build == "" {
		o.build = "5330a30"
	}
	if o.tier == "" {
		o.tier = backend.TierLandlock
	}
	if o.effective == 0 {
		o.effective = o.hash
	}
	host := hostName
	hostName = func() (string, error) {
		if o.hostErr {
			return "", errors.New("no name")
		}
		if o.host == "" {
			return "box", nil
		}
		return o.host, nil
	}
	g.t.Cleanup(func() { hostName = host })
	uid := invokingUID
	invokingUID = func() (int, bool) { return o.uid, false }
	g.t.Cleanup(func() { invokingUID = uid })
	g.n++
	id, err := identity.NewRunID([32]byte{}, g.clk.Now(), strings.NewReader("\x01\x02\x03\x04"))
	if err != nil {
		g.t.Fatal(err)
	}
	id = identity.RunID(string(id)[:len(id)-1] + string(rune('a'+g.n)))
	dir := filepath.Join(g.root, string(id))
	if err := os.MkdirAll(g.root, 0o700); err != nil {
		g.t.Fatal(err)
	}
	w, err := ledger.Open(dir, record.RunRef{ID: string(id), Agent: "retriever"}, ledger.WithAnchor(ledger.NewFileChainAnchor(g.anchor)),
		ledger.WithClock(g.clk), ledger.WithFreshRunDir())
	if err != nil {
		g.t.Fatal(err)
	}
	g.t.Cleanup(func() { _ = w.Abandon() })
	cgroups := &fakeCgroups{root: g.t.TempDir()}
	limits := agent.ResolvedLimits{}
	if o.window > 0 {
		limits = agent.ResolvedLimits{Tokens: 1000, Window: o.window, Set: agent.BudgetTokens}
	}
	r := &runner{
		log: slog.New(slog.DiscardHandler),
		rt: &agent.RuleTable{Contract: &agent.Contract{Name: "retriever", Setuid: o.setuid}, Limits: limits, Hash: [32]byte{o.hash}, EffectiveHash: [32]byte{o.effective}, RunCommandGrant: o.grant,
			AskConfig: &agent.AskConfig{Hold: agent.AskHoldConnect, Timeout: agent.Duration(time.Minute), MaxPending: 64, Remember: agent.Duration(o.remember)}},
		deps: Deps{Clock: g.clk, Config: g.machine(o.retention), ContractSource: g.source, AnchorPath: g.anchor, Cwd: o.cwd, Build: Build{Commit: o.build},
			Enforce: tierBackend{tier: o.tier}},
		cmd: o.cmd, cgm: cgroups, cg: cgroup.Cgroup{Path: cgroups.root, ID: 4242}, queue: NewQueue(16), writer: w, id: id, dir: dir,
		started: make(chan struct{}),
	}
	for _, rule := range o.relaxes {
		r.rt.AskReadRelaxes = append(r.rt.AskReadRelaxes, agent.AskReadRelax{Rule: rule, BuiltIn: "/home/u/.ssh"})
	}
	r.localAuthority = o.authority
	g.t.Cleanup(r.closeAgent)
	if err := r.openWindow(context.Background()); err != nil {
		return nil, err
	}
	if err := r.openStanding(context.Background()); err != nil {
		return nil, err
	}
	r.newBudget()
	sink := &collectSink{}
	terminal := func(ev *record.Event) error { sink.append(ev); return w.Append(ev) }
	r.pipe = newPipeline(r.queue, terminal, w.RedactStage, w.SplitBlobsStage, runStamp{PID: 11, TID: 12, Cgroup: 4242}, nil,
		budgets(r.budget, g.clk), slog.New(slog.DiscardHandler), w.AppendBatch)
	start := record.RunStartPayload{Tier: "landlock", Command: o.cmd, Cwd: "/p", ContractSource: g.source, RecordMinor: record.MinorAskResolverPath,
		Limits: runLimits(limits, 0), AskRemember: r.runStartAskRemember()}
	if err := w.WriteRunStart(start); err != nil {
		g.t.Fatal(err)
	}
	r.startBudgetClock()
	close(r.started)
	opts := ask.Options{UID: uint32(os.Getuid()), Timeout: time.Minute, Authorize: func(ask.Peer) error { return nil }, Emit: r.emitAsk}
	r.askBrokerOptions(&opts)
	if o.timeout > 0 {
		opts.Timeout = o.timeout
	}
	opts.TimeoutStands = o.timeoutStands
	b, err := ask.New(dir, opts)
	if err != nil {
		g.t.Fatal(err)
	}
	r.askBroker = b
	g.t.Cleanup(func() { _ = b.Close() })
	r.emitWindowGap()
	r.emitStandingGap()
	r.pipe.drain()
	return &rememberRun{t: g.t, r: r}, nil
}

func (g *windowRig) mustRemember(o rememberOpts) *rememberRun {
	g.t.Helper()
	run, err := g.startRemember(o)
	if err != nil {
		g.t.Fatal(err)
	}
	return run
}

// ask puts a request to the person and answers it; the decision is the request's.
func (run *rememberRun) ask(req ask.Request, approve, always bool) ask.Decision {
	run.t.Helper()
	ch := make(chan ask.Decision, 1)
	go func() {
		d, _ := run.r.askBroker.Request(context.Background(), req)
		ch <- d
	}()
	var id string
	testutil.EventuallyErr(run.t, func() error {
		items, err := ask.ListFor(context.Background(), run.r.dir, os.Getpid())
		if err != nil || len(items) != 1 {
			return fmt.Errorf("%d held, %v", len(items), err)
		}
		id = items[0].AskID
		return nil
	}, "the request is held")
	if _, err := ask.AnswerFor(context.Background(), run.r.dir, os.Getpid(), id, approve, always); err != nil {
		run.t.Fatal(err)
	}
	return <-ch
}

// use makes a request the run answers without a person, and reports how. A request no standing answer takes is held for a
// person: it is cancelled as soon as it is listed, so no case waits for a deadline.
func (run *rememberRun) use(req ask.Request) ask.Decision {
	run.t.Helper()
	ctx, cancel := context.WithCancel(testutil.Context(run.t))
	defer cancel()
	done := make(chan ask.Decision, 1)
	go func() { d, _ := run.r.askBroker.Request(ctx, req); done <- d }()
	for {
		select {
		case d := <-done:
			return d
		case <-time.After(5 * time.Millisecond):
			if items, err := ask.ListFor(context.Background(), run.r.dir, os.Getpid()); err == nil && len(items) > 0 {
				cancel()
				return <-done
			}
		}
	}
}

// end closes the run as a finished one: the broker, run_end with the summary, chain.log's line, the lock.
func (run *rememberRun) end(g *windowRig) {
	run.t.Helper()
	run.r.stopAsk()
	run.r.pipe.drain()
	if err := run.r.writer.Close(record.RunEndPayload{Reason: record.RunEndExit, Standing: run.r.standingSummary()}); err != nil {
		run.t.Fatal(err)
	}
	run.r.closeAgent()
	g.clk.advance(30 * time.Minute)
}

func (run *rememberRun) lines() []*record.Event {
	run.t.Helper()
	rd, err := ledger.OpenReader(run.r.dir)
	if err != nil {
		run.t.Fatal(err)
	}
	defer func() { _ = rd.Close() }()
	var out []*record.Event
	for ev, err := range rd.Iter() {
		if err != nil {
			run.t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func (run *rememberRun) gaps(why string) []record.GapPayload {
	run.t.Helper()
	var out []record.GapPayload
	for _, ev := range run.lines() {
		var p record.GapPayload
		if ev.Kind == record.KindGap && ev.DecodePayload(&p) == nil && p.Why == why {
			out = append(out, p)
		}
	}
	return out
}

// forgetForTest takes back one answer as the person's command does, through the run's socket.
func forgetForTest(run *rememberRun, id string) (int, error) {
	return ask.ForgetFor(context.Background(), run.r.dir, os.Getpid(), id)
}

func openReq(target string) ask.Request {
	return ask.Request{Op: "open", Target: target, Rule: "fs.ask[0]", Hold: ask.HoldOpen, PID: os.Getpid(), TID: os.Getpid()}
}

func connectReq(target string) ask.Request {
	return ask.Request{Op: "connect", Target: target, Rule: "net.ask[0]", Hold: "connect", PID: os.Getpid(), TID: os.Getpid()}
}

// TestARestartedRunKeepsTheAnswersOfTheRunBeforeIt: the first run's person answers an open always allowed and a connect always
// refused and a third request once; the restart answers the first two at once, each naming the run the person answered
// in, and holds a new path.
func TestARestartedRunKeepsTheAnswersOfTheRunBeforeIt(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	if got := first.gaps(record.GapStandingNotCarried); len(got) != 0 || len(first.gaps(record.GapStandingCarried)) != 0 {
		t.Fatalf("a first run says something of answers carried: %+v", got)
	}
	allow := first.ask(openReq("/srv/in/a.md"), true, true)
	deny := first.ask(connectReq("203.0.113.7:443"), false, true)
	first.ask(openReq("/srv/in/once.md"), true, false)
	if !allow.Approved || deny.Approved {
		t.Fatal("the first run's answers were not given")
	}
	first.end(g)

	second := g.mustRemember(rememberOpts{})
	carried := second.gaps(record.GapStandingCarried)
	if len(carried) != 1 || carried[0].Standing.Count != 2 || carried[0].Standing.Run != string(first.r.id) {
		t.Fatalf("the restart's carried gap = %+v, want 2 answers from %s", carried, first.r.id)
	}
	if d := second.use(openReq("/srv/in/a.md")); !d.Approved || d.By != "standing:"+allow.AskID || d.StandingRun != string(first.r.id) {
		t.Fatalf("the open = %+v, want an allow by standing:%s from the first run", d, allow.AskID)
	}
	if d := second.use(connectReq("203.0.113.7:443")); d.Approved || d.By != "standing:"+deny.AskID {
		t.Fatalf("the connect = %+v, want a refusal by standing:%s", d, deny.AskID)
	}
	if d := second.use(openReq("/srv/in/once.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("an answer given once carried: %+v", d)
	}
	if d := second.use(openReq("/srv/in/b.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("a new path was answered without a person: %+v", d)
	}
	// The ledger: the use's answer line names the run, and the record validates (every line was written through the writer).
	var uses int
	for _, ev := range second.lines() {
		var p struct {
			By          string `json:"by"`
			StandingRun string `json:"standing_run"`
		}
		if ev.Kind == record.KindAnswer && ev.DecodePayload(&p) == nil && strings.HasPrefix(p.By, "standing:") {
			uses++
			if p.StandingRun != string(first.r.id) {
				t.Fatalf("a use's answer line has standing_run %q, want %s", p.StandingRun, first.r.id)
			}
		}
	}
	if uses != 2 {
		t.Fatalf("%d uses of a standing answer in the ledger, want 2", uses)
	}
	// The run's own summary passes on what it carried, and nothing it was not given.
	second.end(g)
	third := g.mustRemember(rememberOpts{})
	if got := third.gaps(record.GapStandingCarried); len(got) != 1 || got[0].Standing.Count != 2 || got[0].Standing.Run != string(second.r.id) {
		t.Fatalf("the third run's carried gap = %+v, want the same two answers from the second run", got)
	}
}

// TestAContractEditKeepsNoAnswers: any change to what the contract says, and any other fact the answers were given under,
// starts the next run with none, and the record says which.
func TestAContractEditKeepsNoAnswers(t *testing.T) {
	for _, c := range []struct {
		name string
		then rememberOpts
		fact string
	}{
		{"the contract", rememberOpts{hash: 9}, "contract"},
		{"the program", rememberOpts{cmd: []string{"other", "--serve"}}, "command"},
		{"the user", rememberOpts{uid: 1001}, "uid"},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newWindowRig(t)
			first := g.mustRemember(rememberOpts{})
			first.ask(openReq("/srv/in/a.md"), true, true)
			first.end(g)
			second := g.mustRemember(c.then)
			if d := second.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
				t.Fatalf("an answer carried across a change of %s: %+v", c.name, d)
			}
			not := second.gaps(record.GapStandingNotCarried)
			if len(not) != 1 || !strings.Contains(not[0].Standing.Detail, c.fact) {
				t.Fatalf("the not-carried gap = %+v, want it to name %s", not, c.fact)
			}
		})
	}
}

// TestALiveBlockAtTheEndKeepsAllowsFromCarrying: a block a person placed, in force, waiting or over, is dropped at a restart,
// so no approval passes on under it; refusals do, and a fence refusal of the run's own is no block.
func TestALiveBlockAtTheEndKeepsAllowsFromCarrying(t *testing.T) {
	for _, c := range []struct {
		name    string
		entries []liveblock.Entry
		blocked bool
	}{
		{"none", nil, false},
		{"in force", []liveblock.Entry{{Kind: liveblock.KindNet, Value: "api.example.com:443"}}, true},
		{"waiting for its time", []liveblock.Entry{{Kind: liveblock.KindExec, Value: "/usr/bin/curl", From: time.Now().Add(time.Hour)}}, true},
		{"over", []liveblock.Entry{{Kind: liveblock.KindPath, Value: "/srv/data", Until: time.Now().Add(-time.Hour)}}, true},
		{"only the fence's own", []liveblock.Entry{{Kind: liveblock.KindNet, Value: "api.example.com:443", Fence: true}}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			g := newWindowRig(t)
			first := g.mustRemember(rememberOpts{})
			first.ask(openReq("/srv/in/a.md"), true, true)
			first.ask(connectReq("203.0.113.7:443"), false, true)
			set := liveblock.CompileEntries(c.entries, 1, liveblock.Resolved{})
			first.r.liveSet = func() *liveblock.Set { return set }
			sum := first.r.standingSummary()
			wantEntries, wantBlocked := 2, 0
			if c.blocked {
				wantEntries, wantBlocked = 1, 1
			}
			if sum == nil || len(sum.Entries) != wantEntries || sum.LeftOut.Blocked != wantBlocked {
				t.Fatalf("summary %+v, want %d entries and %d blocked", sum, wantEntries, wantBlocked)
			}
			if c.blocked && (sum.Entries[0].Approved || sum.Entries[0].Op != "connect") {
				t.Fatalf("the entry left is %+v, want the refusal", sum.Entries[0])
			}
		})
	}
}

// TestAForgottenAnswerDoesNotComeBack: the second run is given an answer, the person takes it back, and the third run lacks it,
// although the first run's record, which holds it, is still on disk.
func TestAForgottenAnswerDoesNotComeBack(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	allow := first.ask(openReq("/srv/in/a.md"), true, true)
	kept := first.ask(openReq("/srv/in/kept.md"), true, true)
	first.end(g)

	second := g.mustRemember(rememberOpts{})
	if d := second.use(openReq("/srv/in/a.md")); !d.Approved {
		t.Fatalf("not carried: %+v", d)
	}
	if n, err := ask.ForgetFor(context.Background(), second.r.dir, os.Getpid(), allow.AskID); err != nil || n != 1 {
		t.Fatalf("forget: %d, %v", n, err)
	}
	forgot := second.gaps(record.GapStandingForgotten)
	if len(forgot) != 1 || forgot[0].Standing.Entry.AskID != allow.AskID || forgot[0].Standing.Entry.Run != string(first.r.id) ||
		!strings.HasPrefix(forgot[0].Standing.By, fmt.Sprintf("uid:%d pid:%d", os.Getuid(), os.Getpid())) {
		t.Fatalf("the forget line = %+v", forgot)
	}
	second.end(g)

	if _, err := os.Stat(filepath.Join(g.root, string(first.r.id))); err != nil {
		t.Fatal("the first run's record is gone: the test would prove nothing")
	}
	third := g.mustRemember(rememberOpts{})
	if d := third.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("a forgotten answer came back: %+v", d)
	}
	if d := third.use(openReq("/srv/in/kept.md")); !d.Approved || d.By != "standing:"+kept.AskID {
		t.Fatalf("the answer that was not forgotten did not carry: %+v", d)
	}
}

// TestAForgetBeforeRunStartIsRefused: the broker serves from the moment it is made, and a forget before the run's record has
// begun has nowhere to be written first: it is refused and the answer stands.
func TestAForgetBeforeRunStartIsRefused(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	allow := first.ask(openReq("/srv/in/a.md"), true, true)
	first.end(g)
	second := g.mustRemember(rememberOpts{})
	second.r.started = make(chan struct{}) // the record has not begun
	if _, err := ask.ForgetFor(context.Background(), second.r.dir, os.Getpid(), allow.AskID); err == nil {
		t.Fatal("a forget was accepted before run_start")
	}
	if len(second.gaps(record.GapStandingForgotten)) != 0 || len(second.r.askBroker.Standing()) != 1 {
		t.Fatal("a refused forget changed the run")
	}
	close(second.r.started)
	if n, err := ask.ForgetFor(context.Background(), second.r.dir, os.Getpid(), allow.AskID); err != nil || n != 1 {
		t.Fatalf("a forget after run_start: %d, %v", n, err)
	}
}

// TestRememberNeedsANamedContractAndRetention: the refusals of a start, each with its fix, as a window's are.
func TestRememberNeedsANamedContractAndRetention(t *testing.T) {
	g := newWindowRig(t)
	g.source = nil
	if _, err := g.startRemember(rememberOpts{}); !errors.Is(err, ErrAskRemember) || !strings.Contains(err.Error(), "--agent") {
		t.Fatalf("no contract source: err = %v", err)
	}
	g = newWindowRig(t)
	if _, err := g.startRemember(rememberOpts{retention: 12 * time.Hour}); !errors.Is(err, ErrAskRemember) || !strings.Contains(err.Error(), "retention") {
		t.Fatalf("short retention: err = %v", err)
	}
	g = newWindowRig(t)
	if _, err := g.startRemember(rememberOpts{tier: backend.TierObserve}); !errors.Is(err, ErrAskRemember) || !strings.Contains(err.Error(), "record-only") {
		t.Fatalf("a record-only run: err = %v, want the refusal naming it", err)
	}
}

// TestTwoRunsOfOneRememberingAgentAtOnce: a second run of the agent while one is live is refused, with the fix.
func TestTwoRunsOfOneRememberingAgentAtOnce(t *testing.T) {
	g := newWindowRig(t)
	g.mustRemember(rememberOpts{})
	if _, err := g.startRemember(rememberOpts{}); !errors.Is(err, ErrAskRemember) || !strings.Contains(err.Error(), "live") {
		t.Fatalf("a second run: err = %v, want ErrAskRemember naming the live run", err)
	}
}

// TestAContractWithAWindowAndRememberStarts: both features want the agent's lock; the run takes it once, and a second run is
// still refused while the first lives.
func TestAContractWithAWindowAndRememberStarts(t *testing.T) {
	g := newWindowRig(t)
	first, err := g.startRemember(rememberOpts{window: 24 * time.Hour})
	if err != nil {
		t.Fatalf("a contract with limits.window and ask.remember: %v", err)
	}
	if first.r.agentLock == nil || first.r.window == nil || first.r.standing == nil {
		t.Fatal("the run holds neither the lock, the window nor the answers")
	}
	if _, err := g.startRemember(rememberOpts{window: 24 * time.Hour}); !errors.Is(err, ErrBudgetWindow) && !errors.Is(err, ErrAskRemember) {
		t.Fatalf("a second run: %v", err)
	}
	first.end(g)
	if _, err := g.startRemember(rememberOpts{window: 24 * time.Hour}); err != nil {
		t.Fatalf("the run after: %v", err)
	}
}

// TestARunThatKeepsNoAnswersStartsWithNone: a root agent, an agent that may become root and root-only approvals take and
// pass on nothing, are not refused, and say so.
func TestARunThatKeepsNoAnswersStartsWithNone(t *testing.T) {
	for name, want := range map[string]struct {
		ownerOnly bool
		uid       int
		setuid    bool
		off       string
	}{
		"root-only approvals": {true, 1000, false, standingOffRootOnly},
		"a root agent":        {false, 0, false, standingOffRoot},
		"setuid":              {false, 1000, true, standingOffSetuid},
		"an ordinary agent":   {false, 1000, false, ""},
	} {
		if got := standingOffReason(want.ownerOnly, want.uid, want.setuid); got != want.off {
			t.Errorf("%s: %q, want %q", name, got, want.off)
		}
	}
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{uid: 1000})
	first.ask(openReq("/srv/in/a.md"), true, true)
	first.end(g)
	// The agent now runs as root: the run starts, takes the earlier answer from nowhere, and writes no summary.
	root := g.mustRemember(rememberOpts{root: true})
	if d := root.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("a root agent was given an answer: %+v", d)
	}
	if not := root.gaps(record.GapStandingNotCarried); len(not) != 1 || not[0].Standing.Detail != standingOffRoot {
		t.Fatalf("the not-carried line = %+v, want %q", not, standingOffRoot)
	}
	if root.r.runStartAskRemember() != "" || root.r.standingSummary() != nil {
		t.Fatal("a root agent's run passes on answers")
	}
	root.end(g)
	for _, ev := range root.lines() {
		if (ev.Kind == record.KindRunStart && strings.Contains(string(ev.Payload), "ask_remember")) || (ev.Kind == record.KindRunEnd && strings.Contains(string(ev.Payload), `"standing"`)) {
			t.Fatalf("a root agent's %s names answers kept: %.200s", ev.Kind, ev.Payload)
		}
	}
	// Back as the agent's own user, the next run finds the root run kept nothing and carries nothing: no older run's answer
	// is taken over it.
	back := g.mustRemember(rememberOpts{})
	if d := back.use(openReq("/srv/in/a.md")); d.Approved || strings.HasPrefix(d.By, "standing:") {
		t.Fatalf("the answer of the run before a root run came back: %+v", d)
	}
}

// TestTheSummaryIsBoundedByItsEncodedSize: 256 answers whose targets are 4096 bytes of control characters, which JSON
// writes six bytes each, cannot be written whole: the summary keeps the newest that fit, counts the rest, stays inline and the
// run_end is written.
func TestTheSummaryIsBoundedByItsEncodedSize(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	var entries []record.StandingEntry
	for i := range record.MaxStandingEntries {
		entries = append(entries, record.StandingEntry{AskID: fmt.Sprintf("q-%032x", i+1), Run: string(first.r.id), At: g.clk.Now().Add(-time.Duration(1000-i) * time.Second),
			Approved: i%2 == 0, Op: "open", Rule: "fs.ask[0]", Target: fmt.Sprintf("/%03d", i) + strings.Repeat("\x01", record.MaxStandingTarget-4)})
	}
	opts := ask.Options{UID: uint32(os.Getuid()), Timeout: time.Minute, Authorize: func(ask.Peer) error { return nil }, Emit: func(ask.Event) error { return nil },
		Run: string(first.r.id), Remember: 7 * 24 * time.Hour, Carried: entries, Now: g.clk.Now}
	b, err := ask.New(t.TempDir(), opts)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	first.r.askBroker = b
	sum := first.r.standingSummary()
	if sum == nil || len(sum.Entries) == 0 || sum.LeftOut.TooLarge == 0 || len(sum.Entries)+sum.LeftOut.TooLarge != record.MaxStandingEntries {
		t.Fatalf("summary of %d entries, %d too large; want the newest that fit and the rest counted", len(sum.Entries), sum.LeftOut.TooLarge)
	}
	if last := sum.Entries[len(sum.Entries)-1]; !strings.HasPrefix(last.Target, "/255") {
		t.Fatalf("the newest answer was left out: the last kept is %.8q", last.Target)
	}
	first.r.stopAsk()
	first.r.pipe.drain()
	if err := first.r.writer.Close(record.RunEndPayload{Reason: record.RunEndExit, Standing: sum}); err != nil {
		t.Fatalf("run_end was refused: %v", err)
	}
	first.r.closeAgent()
	evs := first.lines()
	end := evs[len(evs)-1]
	if end.Kind != record.KindRunEnd || strings.Contains(string(end.Payload), "standing_blob") || !strings.Contains(string(end.Payload), `"standing":{`) {
		t.Fatalf("the run_end is %s %.200s", end.Kind, end.Payload)
	}
	if len(end.Payload) > record.MaxStandingBytes+8<<10 {
		t.Fatalf("run_end payload is %d bytes", len(end.Payload))
	}
}

// TestTheCarriedAnswersAreTracedToAPersonsAlwaysLine: a reader that shares no code with the reader of the launcher follows
// each use in a three-run chain through standing_run and ask_id to the answer line of the person, whose by ends in " always"
// and whose operation, target and approval are the use's.
func TestTheCarriedAnswersAreTracedToAPersonsAlwaysLine(t *testing.T) {
	g := newWindowRig(t)
	first := g.mustRemember(rememberOpts{})
	first.ask(openReq("/srv/in/a.md"), true, true)
	first.ask(connectReq("203.0.113.7:443"), false, true)
	first.end(g)
	second := g.mustRemember(rememberOpts{})
	second.use(openReq("/srv/in/a.md"))
	second.end(g)
	third := g.mustRemember(rememberOpts{})
	third.use(openReq("/srv/in/a.md"))
	third.use(connectReq("203.0.113.7:443"))
	third.end(g)

	type answer struct {
		AskID       string `json:"ask_id"`
		By          string `json:"by"`
		Approved    bool   `json:"approved"`
		Op          string `json:"op"`
		Target      string `json:"target"`
		StandingRun string `json:"standing_run"`
	}
	read := func(run string) (out []answer) {
		rd, err := ledger.OpenReader(filepath.Join(g.root, run))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rd.Close() }()
		for ev, err := range rd.Iter() {
			var a answer
			if err != nil {
				t.Fatal(err)
			}
			if ev.Kind == record.KindAnswer && ev.DecodePayload(&a) == nil {
				out = append(out, a)
			}
		}
		return out
	}
	uses := 0
	for _, run := range []string{string(second.r.id), string(third.r.id)} {
		for _, use := range read(run) {
			cited, ok := strings.CutPrefix(use.By, "standing:")
			if !ok {
				continue
			}
			uses++
			var origin *answer
			for _, a := range read(use.StandingRun) {
				if a.AskID == cited {
					origin = &a
				}
			}
			if use.StandingRun != string(first.r.id) || origin == nil || !strings.HasSuffix(origin.By, " always") ||
				origin.Op != use.Op || origin.Target != use.Target || origin.Approved != use.Approved {
				t.Fatalf("a use in %s (%+v) is not traced to a person's always line: standing_run %s, origin %+v", run, use, use.StandingRun, origin)
			}
		}
	}
	if uses != 3 {
		t.Fatalf("%d uses traced, want 3", uses)
	}
}

// keep the askproto import honest: the kinds a summary is made from are the socket's.
var _ = askproto.StandingAnswer
