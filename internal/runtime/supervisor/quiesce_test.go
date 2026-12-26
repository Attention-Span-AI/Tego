// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// gateKernel is a fakeKernel for the pause's gate: it counts RECV calls and the ones made while the gate was
// closed, and it can hold a relayed connect (a notification the loop has received and not answered) and the
// loop's poll.
type gateKernel struct {
	*fakeKernel
	loop *Loop

	recvs      atomic.Int64
	gatedRecvs atomic.Int64 // RECV calls made with the gate closed
	// window is set by a test between Quiesce's return and its resume; windowRecvs counts RECV calls inside it.
	window      atomic.Bool
	windowRecvs atomic.Int64
	// windowSends counts answers sent inside the same window: a Quiesce that returned has nothing received and
	// unanswered, so none may be sent between its return and its resume. onSend, when set, runs at each answer.
	windowSends atomic.Int64
	onSend      func()

	// connectEntered gets one value per relayed connect that started; connectRelease holds each until closed.
	connectEntered chan struct{}
	connectRelease chan struct{}

	// pollHold, when set, makes the next Wait signal pollEntered and wait for pollHold to be closed, then report a
	// pending notification: a worker inside poll when the gate closes.
	pollHold    chan struct{}
	pollEntered chan struct{}
	pollOnce    sync.Once
}

func (g *gateKernel) Recv(n *sysNotif) error {
	g.recvs.Add(1)
	if g.loop.reopen != nil { // read under gateMu: receive calls Recv only through recvCounted
		g.gatedRecvs.Add(1)
	}
	if g.window.Load() {
		g.windowRecvs.Add(1)
	}
	return g.fakeKernel.Recv(n)
}

func (g *gateKernel) Send(r *sysResp) error {
	if g.window.Load() {
		g.windowSends.Add(1)
	}
	if g.onSend != nil {
		g.onSend()
	}
	return g.fakeKernel.Send(r)
}

func (g *gateKernel) ConnectRaw(fd int, sa []byte) error {
	if g.connectEntered != nil {
		g.connectEntered <- struct{}{}
		<-g.connectRelease
	}
	return g.fakeKernel.ConnectRaw(fd, sa)
}

func (g *gateKernel) Wait(wake, timeoutMS int) (waitState, error) {
	if g.pollHold != nil {
		held := false
		g.pollOnce.Do(func() { held = true })
		if held {
			close(g.pollEntered)
			<-g.pollHold
			return waitReady, nil
		}
	}
	return g.fakeKernel.Wait(wake, timeoutMS)
}

// holdSink is a Sink whose Emit can be held, to keep a handler's line write open after its answer.
type holdSink struct {
	testSink
	entered chan struct{}
	hold    chan struct{}
	once    sync.Once
}

func (s *holdSink) Emit(ev *record.Event) {
	if s.hold != nil {
		s.once.Do(func() { close(s.entered) })
		<-s.hold
	}
	s.testSink.Emit(ev)
}

// gateLoop builds a loop over a gateKernel with one allowed destination (a relayed connect) and a creatable
// directory (a CONTINUEd mkdirat), and the given number of workers.
func gateLoop(t *testing.T, workers int, sink Sink) (*Loop, *gateKernel) {
	t.Helper()
	f := newFake()
	f.put(0x40000, sockaddrIn4("10.0.0.5", 8080))
	f.put(0x60000, cstr("/work/new"))
	g := &gateKernel{fakeKernel: f}
	pol := testPolicy([]agent.NetRule{netRule("10.0.0.5:8080", "", 8080, "10.0.0.5")}, nil, []netip.AddrPort{})
	if sink == nil {
		sink = &testSink{}
	}
	l, err := New(testListener(), pol, sink, Options{kernel: g, Workers: workers})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	g.loop = l
	return l, g
}

// holdConnects makes every relayed connect wait for release.
func (g *gateKernel) holdConnects() {
	g.connectEntered = make(chan struct{}, 64)
	g.connectRelease = make(chan struct{})
}

func connectNotif(id uint64, pid int32) sysNotif {
	return sysNotif{ID: id, Pid: uint32(pid), Data: sysData(connectNR(), 5, 0x40000, 16)}
}

func mkdirNotif(t *testing.T, id uint64, pid int32) sysNotif {
	return sysNotif{ID: id, Pid: uint32(pid), Data: sysData(nrFor(t, "mkdirat"), argCWD, 0x60000, 0o755)}
}

// runLoop starts l.Run and returns the function that ends it and waits for Run to return.
func runLoop(t *testing.T, l *Loop) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- l.Run(ctx) }()
	<-l.Armed()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			if err := testutil.Await(t, done, "Run returns"); err != nil {
				t.Errorf("Run: %v", err)
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

// quiesced is the result of a Quiesce running on its own goroutine.
type quiesced struct {
	resume func()
	err    error
}

func quiesceAsync(ctx context.Context, l *Loop, stop func() error) <-chan quiesced {
	out := make(chan quiesced, 1)
	go func() {
		resume, err := l.Quiesce(ctx, stop)
		out <- quiesced{resume, err}
	}()
	return out
}

// TestQuiesceWaitsForReceived: a notification the loop has received is waited for, a notification that arrives
// while the gate is closed is not received, and the loop receives it after resume.
func TestQuiesceWaitsForReceived(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	g.holdConnects()
	g.queue(connectNotif(1, 4242))
	runLoop(t, l)
	<-g.connectEntered // notification 1 is received and its handler is inside the relayed connect

	var released atomic.Bool
	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	res := quiesceAsync(ctx, l, nil)
	testutil.Eventually(t, l.draining.Load, "the pause is waiting for the received notification")
	g.queue(mkdirNotif(t, 2, 4243))

	released.Store(true)
	close(g.connectRelease)
	got := <-res
	if got.err != nil {
		t.Fatalf("Quiesce: %v", got.err)
	}
	if !released.Load() {
		t.Fatal("Quiesce returned before the received notification was released")
	}
	if n := l.inflight.Load(); n != 0 {
		t.Errorf("inflight = %d after Quiesce returned, want 0", n)
	}
	if n := g.recvs.Load(); n != 1 {
		t.Errorf("RECV was made %d times, want 1: the second notification must wait for the resume", n)
	}
	got.resume()
	testutil.Eventually(t, func() bool { return g.respCount() == 2 }, "both notifications are answered after the resume")
	if n := g.gatedRecvs.Load(); n != 0 {
		t.Errorf("%d RECV calls were made with the gate closed", n)
	}
}

// TestQuiesceStopsReceivingAfterPoll is the case the gate being one step with RECV exists for: a worker is inside
// poll when the gate closes and poll then reports a notification. The notification, queued after Quiesce returned,
// is not received until the resume.
func TestQuiesceStopsReceivingAfterPoll(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	g.pollHold, g.pollEntered = make(chan struct{}), make(chan struct{})
	runLoop(t, l)
	<-g.pollEntered // the one worker is inside poll, holding recvMu

	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	resume, err := l.Quiesce(ctx, nil)
	if err != nil {
		t.Fatalf("Quiesce: %v", err)
	}
	g.window.Store(true)
	g.queue(mkdirNotif(t, 1, 4242))
	close(g.pollHold) // poll reports the notification
	testutil.Never(t, func() bool { return g.recvs.Load() != 0 }, 100*time.Millisecond, "a RECV while the gate is closed")
	g.window.Store(false)
	if n := g.windowRecvs.Load(); n != 0 {
		t.Fatalf("%d RECV calls between Quiesce's return and the resume", n)
	}
	resume()
	testutil.Eventually(t, func() bool { return g.respCount() == 1 }, "the notification is answered after the resume")
}

// TestQuiesceStopCheckReopens: the stop check a caller passes is asked while the drain waits and ends it with its
// error; the gate is open again.
func TestQuiesceStopCheckReopens(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	g.holdConnects()
	g.queue(connectNotif(1, 4242))
	runLoop(t, l)
	<-g.connectEntered
	defer close(g.connectRelease)

	errAsk := errors.New("a person is asked")
	var asking atomic.Bool
	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	res := quiesceAsync(ctx, l, func() error {
		if asking.Load() {
			return errAsk
		}
		return nil
	})
	testutil.Eventually(t, l.draining.Load, "the pause is waiting")
	asking.Store(true)
	cancel() // the drain's deadline: the stop check is asked once more, and its error wins over the timeout
	got := <-res
	if !errors.Is(got.err, errAsk) {
		t.Fatalf("Quiesce error = %v, want the stop check's", got.err)
	}
	if got.resume != nil {
		t.Error("a failed Quiesce returned a resume")
	}
	g.queue(mkdirNotif(t, 2, 4243))
	testutil.Eventually(t, func() bool { return g.respCount() == 1 }, "a notification is received after the failed Quiesce")
}

// TestQuiesceDeadline: with a handler that never answers, the context ends the drain with ErrDrainTimeout, naming
// the count, and the gate is open again.
func TestQuiesceDeadline(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	g.holdConnects()
	g.queue(connectNotif(1, 4242))
	runLoop(t, l)
	<-g.connectEntered
	defer close(g.connectRelease)

	ctx, cancel := context.WithCancel(context.Background())
	res := quiesceAsync(ctx, l, nil)
	testutil.Eventually(t, l.draining.Load, "the pause is waiting")
	cancel()
	got := <-res
	if !errors.Is(got.err, ErrDrainTimeout) {
		t.Fatalf("Quiesce error = %v, want ErrDrainTimeout", got.err)
	}
	if !strings.Contains(got.err.Error(), "1 in flight; oldest: connect of thread 4242 for ") {
		t.Errorf("Quiesce error %q does not say which notification it waited for", got.err)
	}
	if l.draining.Load() {
		t.Error("the gate is still closed after a timed-out drain")
	}
	g.queue(mkdirNotif(t, 2, 4243))
	testutil.Eventually(t, func() bool { return g.respCount() == 1 }, "a notification is received after the timeout")
}

// TestQuiesceRunEnds: a Quiesce before Run, and one waiting when the run ends, return ErrNotRunning; Run returns
// although the gate was closed.
func TestQuiesceRunEnds(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	if _, err := l.Quiesce(context.Background(), nil); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Quiesce before Run = %v, want ErrNotRunning", err)
	}
	g.holdConnects()
	g.queue(connectNotif(1, 4242))
	stop := runLoop(t, l)
	<-g.connectEntered
	defer close(g.connectRelease)

	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	res := quiesceAsync(ctx, l, nil)
	testutil.Eventually(t, l.draining.Load, "the pause is waiting")
	stop()
	if got := <-res; !errors.Is(got.err, ErrNotRunning) {
		t.Fatalf("Quiesce error = %v, want ErrNotRunning", got.err)
	}
	if _, err := l.Quiesce(context.Background(), nil); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("Quiesce after Run = %v, want ErrNotRunning", err)
	}
}

// TestQuiesceTwiceAndResumeTwice: a second Quiesce before the resume is refused, and a second resume changes
// nothing, not even the gate of a later Quiesce.
func TestQuiesceTwiceAndResumeTwice(t *testing.T) {
	l, _ := gateLoop(t, 1, nil)
	runLoop(t, l)
	resume, err := l.Quiesce(context.Background(), nil)
	if err != nil {
		t.Fatalf("Quiesce: %v", err)
	}
	if _, err := l.Quiesce(context.Background(), nil); !errors.Is(err, ErrQuiesced) {
		t.Fatalf("second Quiesce = %v, want ErrQuiesced", err)
	}
	resume()
	second, err := l.Quiesce(context.Background(), nil)
	if err != nil {
		t.Fatalf("Quiesce after resume: %v", err)
	}
	resume() // the first one's, again: it must not open the second's gate
	if _, err := l.Quiesce(context.Background(), nil); !errors.Is(err, ErrQuiesced) {
		t.Fatalf("a stale resume opened the gate: Quiesce = %v", err)
	}
	second()
}

// TestDrainEndsAtTheAnswer: the count goes down when the answer is sent, not when the handler's lines are written:
// a line write held on a full ledger lane does not hold a pause, because the agent's thread is already released.
func TestDrainEndsAtTheAnswer(t *testing.T) {
	sink := &holdSink{entered: make(chan struct{}), hold: make(chan struct{})}
	l, g := gateLoop(t, 2, sink)
	g.queue(mkdirNotif(t, 1, 4242))
	runLoop(t, l)
	<-sink.entered // notification 1 is answered and its line write is held
	defer close(sink.hold)

	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	resume, err := l.Quiesce(ctx, nil)
	if err != nil {
		t.Fatalf("Quiesce while a line write is held: %v", err)
	}
	if g.respCount() != 1 {
		t.Errorf("answers = %d, want the one the line write follows", g.respCount())
	}
	resume()
}

// TestInflightIsExact: the count is back to 0 after each way a notification can end: a RECV that finds nothing, a
// handler that panics, one that returns without answering, a target that is gone, and one driven directly (never
// received, never counted).
func TestInflightIsExact(t *testing.T) {
	t.Run("a RECV that finds nothing", func(t *testing.T) {
		l, g := gateLoop(t, 1, nil)
		g.pollHold, g.pollEntered = make(chan struct{}), make(chan struct{})
		runLoop(t, l)
		<-g.pollEntered
		close(g.pollHold) // poll says ready, nothing is pending: ENOENT
		testutil.Eventually(t, func() bool { return g.recvs.Load() == 1 }, "the RECV that finds nothing")
		if n := l.inflight.Load(); n != 0 {
			t.Errorf("inflight = %d after an ENOENT RECV", n)
		}
	})
	for _, how := range []struct {
		name string
		fn   handlerFunc
	}{
		{"a panicking handler", func(*Loop, *notif) { panic("a handler bug") }},
		{"a handler that does not answer", func(*Loop, *notif) {}},
	} {
		t.Run(how.name, func(t *testing.T) {
			l, g := gateLoop(t, 1, nil)
			key := dispatchKey{arch: nativeAuditArch(), nr: nrFor(t, "mkdirat")}
			e := l.dispatch[key]
			e.fn = how.fn
			l.dispatch[key] = e
			g.queue(mkdirNotif(t, 1, 4242))
			runLoop(t, l)
			testutil.Eventually(t, func() bool { return g.respCount() == 1 }, "the notification is answered")
			testutil.Eventually(t, func() bool { return l.inflight.Load() == 0 }, "the count is back to 0")
		})
	}
	t.Run("a target that is gone", func(t *testing.T) {
		l, g := gateLoop(t, 1, nil)
		g.stale[1] = true
		g.queue(mkdirNotif(t, 1, 4242))
		runLoop(t, l)
		testutil.Eventually(t, func() bool { return l.metrics.notifications.Load() == 1 && l.inflight.Load() == 0 }, "the count is back to 0")
	})
	t.Run("a handler driven directly", func(t *testing.T) {
		l, g := gateLoop(t, 1, nil)
		g.put(0x70000, cstr("/work/direct"))
		l.handle(notifFor(nrFor(t, "mkdirat"), 42, argCWD, 0x70000, 0o755))
		if n := l.inflight.Load(); n != 0 {
			t.Errorf("inflight = %d after a handler driven directly, want 0 (never counted, never lowered)", n)
		}
	})
}

// TestNoRecvWhileGatedUnderLoad: many notifications against Quiesce and resume loops, with several workers. Every
// Quiesce returns with nothing in flight, no RECV happens between its return and the resume or at all with the gate
// closed, and every notification is answered. It is meant for -race.
func TestNoRecvWhileGatedUnderLoad(t *testing.T) {
	const notifications, cycles = 400, 150
	l, g := gateLoop(t, 4, nil)
	runLoop(t, l)
	fed := make(chan struct{})
	go func() {
		defer close(fed)
		for i := 0; i < notifications; i++ {
			g.queue(mkdirNotif(t, uint64(i+1), int32(5000+i)))
		}
	}()
	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	for i := 0; i < cycles; i++ {
		resume, err := l.Quiesce(ctx, nil)
		if err != nil {
			t.Fatalf("cycle %d: Quiesce: %v", i, err)
		}
		g.window.Store(true)
		if n := l.inflight.Load(); n != 0 {
			t.Fatalf("cycle %d: inflight = %d after Quiesce returned", i, n)
		}
		runtime.Gosched()
		// Anything received before the gate closed was counted before Quiesce looked, so it was waited for; one that
		// was not (a count raised after the gate opened again) answers a moment later, inside this window.
		testutil.Never(t, func() bool { return g.windowSends.Load() != 0 }, 3*time.Millisecond, "an answer between Quiesce's return and its resume")
		g.window.Store(false)
		resume()
	}
	<-fed
	testutil.Eventually(t, func() bool { return g.respCount() == notifications && l.inflight.Load() == 0 },
		"every received notification is answered and counted down")
	if n := g.windowRecvs.Load(); n != 0 {
		t.Errorf("%d RECV calls between a Quiesce's return and its resume", n)
	}
	if n := g.gatedRecvs.Load(); n != 0 {
		t.Errorf("%d RECV calls with the gate closed", n)
	}
	if n := g.windowSends.Load(); n != 0 {
		t.Errorf("%d answers sent between a Quiesce's return and its resume: it returned with a received notification unanswered", n)
	}
}

// TestAPlainAnswerLowersTheCountAfterTheSend: at the moment the kernel is given a plain answer (a CONTINUEd mkdirat)
// the notification is still counted in flight, so a drain that returned never leaves a task still waiting on its
// answer; the count is 0 once the answer is sent.
func TestAPlainAnswerLowersTheCountAfterTheSend(t *testing.T) {
	l, g := gateLoop(t, 1, nil)
	var atSend atomic.Int64
	atSend.Store(-1)
	g.onSend = func() { atSend.Store(l.inflight.Load()) }
	runLoop(t, l)
	g.queue(mkdirNotif(t, 1, 5000))
	testutil.Eventually(t, func() bool { return g.respCount() == 1 && l.inflight.Load() == 0 }, "the answer is sent and counted down")
	if n := atSend.Load(); n != 1 {
		t.Fatalf("in flight at the Send = %d, want 1: the count must fall after the kernel took the answer", n)
	}
}

// TestAHandlerInsideAnAskIsInFlightLikeAnyOther: a call decided by a standing answer spends a moment inside the ask
// and then answers. The pause waits for it as for any call and does not fail: the ask check the runtime passes is
// the broker's own (a request nobody has answered), not a count of handlers inside the ask.
func TestAHandlerInsideAnAskIsInFlightLikeAnyOther(t *testing.T) {
	x := newHeldAskFixture(t)
	x.pol.Rules.Gate = testGate(t, gate.ReadMatches, "token", 60).WithHeldCompletion()
	inAsk, answer := make(chan struct{}), make(chan struct{})
	l, _, _ := x.loop(t, func(ask.Request) ask.Decision {
		close(inAsk)
		<-answer
		return ask.Decision{Approved: true, By: "uid:1 pid:2"}
	})
	runLoop(t, l)
	x.addr += 0x2000
	x.f.put(0x10000+x.addr, cstr(x.target))
	n := notifFor(nrFor(t, "openat"), 42, argCWD, 0x10000+x.addr, uint64(unix.O_RDONLY|unix.O_CLOEXEC))
	countAsReceived(l, n)
	handled := make(chan struct{})
	go func() {
		defer close(handled)
		l.handle(n)
	}()
	<-inAsk

	ctx, cancel := context.WithCancel(testutil.Context(t))
	defer cancel()
	var checks atomic.Int64
	res := quiesceAsync(ctx, l, func() error { checks.Add(1); return nil })
	testutil.Eventually(t, func() bool { return checks.Load() > 0 }, "the pause asks its check while it waits")
	close(answer)
	got := <-res
	if got.err != nil {
		t.Fatalf("a call decided inside the ask failed the pause: %v", got.err)
	}
	got.resume()
	<-handled
}

// TestADrainThatLooksCleanBecauseTheRunIsEndingIsNotASuccess: a notification settled as the workers stop (a detached
// relay's, net.go) takes the count to 0 while the run ends. The Quiesce that sees both says the run is not running; it
// does not return success to a pause that would freeze a task still trapped. The count and the run's end are made
// ready together, many times over, so a wait that preferred the count would be seen.
func TestADrainThatLooksCleanBecauseTheRunIsEndingIsNotASuccess(t *testing.T) {
	for i := 0; i < 30; i++ {
		l, _ := gateLoop(t, 1, nil)
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- l.Run(ctx) }()
		<-l.Armed()
		n := notifFor(nrFor(t, "openat"), 42, argCWD, 0, 0)
		countAsReceived(l, n)
		resume, err := l.Quiesce(context.Background(), func() error {
			l.settle(n) // the relay's detach, as the run ends
			cancel()
			return nil
		})
		if !errors.Is(err, ErrNotRunning) || resume != nil {
			t.Fatalf("round %d: Quiesce = (%v, %v), want ErrNotRunning with no resume", i, resume != nil, err)
		}
		testutil.Await(t, done, "Run returns")
	}
}

// TestADrainTimeoutSaysWhereTheOldestCallWaits: the words of a drain that timed out name the stage the oldest
// unanswered handler is at and for how long, for the stages that wait on something outside the loop: the open deputy's
// reply, the thread's previous line and the answering ioctl; every other step is "deciding".
func TestADrainTimeoutSaysWhereTheOldestCallWaits(t *testing.T) {
	l, _ := gateLoop(t, 1, nil)
	raw := connectNotif(1, 4242)
	n := newNotif(&raw)
	n.recvAt = time.Now().Add(-1500 * time.Millisecond)
	atomic.StoreUint32(&n.counted, 1)
	l.flightAdd(n)
	for _, tc := range []struct {
		stage uint32
		want  string
	}{
		{stageDeciding, "deciding for "},
		{stageDeputy, "waiting for the deputy's reply for "},
		{stageOrder, "waiting for the thread's previous line for "},
		{stageSend, "answering for "},
	} {
		l.at(n, tc.stage)
		got := l.oldestInFlight()
		if !strings.Contains(got, "of thread 4242 for 1.") || !strings.Contains(got, ", "+tc.want) {
			t.Errorf("stage %d: %q does not say %q after the call's age", tc.stage, got, tc.want)
		}
	}
	// The time in the stage is counted from when the handler got there, not from the receipt.
	l.at(n, stageDeputy)
	if got := l.oldestInFlight(); !regexp.MustCompile(`for 1\.\d+s, waiting for the deputy's reply for (0s|\d{1,2}ms)$`).MatchString(got) {
		t.Errorf("a stage entered now: %q: want its own time near zero", got)
	}
}
