// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/policy/gate"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// countSink reads the loop's in-flight count at each line it is given, then passes the line on.
type countSink struct {
	inner    Sink
	l        *Loop
	inflight []int64
}

func (s *countSink) Emit(ev *record.Event) {
	s.inflight = append(s.inflight, s.l.inflight.Load())
	s.inner.Emit(ev)
}

// countAsReceived makes n count as a received notification, as receive does.
func countAsReceived(l *Loop, n *notif) {
	n.counted = 1
	l.inflight.Add(1)
}

// settledAtTheIoctl checks that the count went down when the kernel released the thread (ADDFD+SEND) and not at
// the handler's end: every line written after the delivery sees 0, the delivery itself still sees 1.
func settledAtTheIoctl(t *testing.T, l *Loop, probe *countSink, atIoctl *int64) {
	t.Helper()
	if *atIoctl != 1 {
		t.Errorf("in flight before the delivery returned = %d, want 1", *atIoctl)
	}
	if len(probe.inflight) == 0 {
		t.Fatal("the open wrote no line")
	}
	for i, got := range probe.inflight {
		if got != 0 {
			t.Errorf("line %d was written with %d in flight: the answer was sent, so the pause no longer waits", i, got)
		}
	}
	if n := l.inflight.Load(); n != 0 {
		t.Errorf("in flight at the end = %d, want 0", n)
	}
}

// TestADDFDAnswersSettleAtTheIoctl: an approved open (CompleteAskOpen), an alternate (DeliverFD) and a held open
// (DeliverHeld) each answer by one ADDFD+SEND ioctl; the count goes down when it returns, before the open's line.
func TestADDFDAnswersSettleAtTheIoctl(t *testing.T) {
	for _, tc := range []struct {
		name   string
		answer func(x *askReadFixture) ask.Decision
	}{
		{"approved open", func(*askReadFixture) ask.Decision { return ask.Decision{Approved: true, By: "uid:1 pid:2"} }},
		{"alternate", func(x *askReadFixture) ask.Decision { return alternateDecision(t, x.standIn) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newAskReadFixture(t)
			l, sink, _ := x.loop(t, func(ask.Request) ask.Decision { return tc.answer(x) })
			probe := &countSink{inner: sink, l: l}
			l.sink = probe
			x.f.put(0x10000, cstr(x.secret))
			n := notifFor(nrFor(t, "openat"), 42, argCWD, 0x10000, uint64(unix.O_RDONLY|unix.O_CLOEXEC))
			countAsReceived(l, n)
			var atIoctl int64
			x.k.onSend = func() { atIoctl = l.inflight.Load() }
			l.admit(n)
			l.handle(n)
			if !n.answered {
				t.Fatal("the open was not answered")
			}
			settledAtTheIoctl(t, l, probe, &atIoctl)
		})
	}
	t.Run("held open", func(t *testing.T) {
		x := newHeldAskFixture(t)
		x.pol.Rules.Gate = testGate(t, gate.ReadMatches, "*.env", 90).WithHeldCompletion()
		l, sink, _ := x.loop(t, func(ask.Request) ask.Decision { return ask.Decision{Approved: true, By: "uid:1 pid:2"} })
		probe := &countSink{inner: sink, l: l}
		l.sink = probe
		x.addr += 0x2000
		x.f.put(0x10000+x.addr, cstr(x.target))
		n := notifFor(nrFor(t, "openat"), 42, argCWD, 0x10000+x.addr, uint64(unix.O_RDONLY|unix.O_CLOEXEC))
		countAsReceived(l, n)
		var atIoctl int64
		x.k.onSend = func() { atIoctl = l.inflight.Load() }
		l.admit(n)
		l.handle(n)
		if !n.answered || len(x.k.heldDelivered) != 1 {
			t.Fatalf("answered=%v delivered=%q: want one held delivery", n.answered, x.k.heldDelivered)
		}
		settledAtTheIoctl(t, l, probe, &atIoctl)
	})
}

// TestAPtyDeliverySettlesAtTheIoctl is the same for the terminal peer's delivery (DeliverPty).
func TestAPtyDeliverySettlesAtTheIoctl(t *testing.T) {
	master, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(master) //nolint:errcheck // test terminal
	if err := unix.IoctlSetPointerInt(master, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	path := "/dev/pts/" + ptyIndex(master)
	flags := unix.O_RDWR | unix.O_NOCTTY
	slave, err := peerFromMaster(master, flags, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close() //nolint:errcheck // test peer
	pol := testPolicy(nil, []agent.FSRule{{Path: "/dev/pts", Raw: "/dev/pts/", Kind: agent.FSWrite}}, nil)
	pol.Rules.Tier, pol.Rules.Record = backend.TierLandlock, agent.RecordFull
	f := newFake()
	l, sink := newTestLoopOpts(t, f, pol, Options{})
	probe := &countSink{inner: sink, l: l}
	l.sink = probe
	var atIoctl int64
	k := &settlePtyKernel{fakeKernel: f, onDeliver: func() { atIoctl = l.inflight.Load() }}
	l.k = k
	n := notifFor(nrFor(t, "ioctl"), 42, 5, unix.TIOCGPTPEER, uint64(flags))
	countAsReceived(l, n)
	l.deliverPty(n, slave, flags, path)
	if !n.answered {
		t.Fatal("the delivery was not made")
	}
	settledAtTheIoctl(t, l, probe, &atIoctl)
}

type settlePtyKernel struct {
	*fakeKernel
	onDeliver func()
}

func (k *settlePtyKernel) DeliverPty(_ uint64, _ *sys.FD, _ int) error {
	k.onDeliver()
	return nil
}

// TestAGoneNotificationSettlesAtOnce: a notification the kernel reports gone (ID_VALID false, in valid or in the held
// open's wait) is not a wait of the task on this loop, so it stops counting where it is marked, not at finish.
func TestAGoneNotificationSettlesAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name string
		mark func(l *Loop, n *notif) bool
	}{
		{"valid", func(l *Loop, n *notif) bool { return l.valid(n) }},
		{"the held open's wait", func(l *Loop, n *notif) bool { return l.heldWait(n)() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			l, _ := newTestLoop(t, f, testPolicy(nil, nil, nil))
			n := notifFor(nrFor(t, "mkdirat"), 42, argCWD, 0x1000, 0o755)
			f.stale[n.id] = true
			countAsReceived(l, n)
			if tc.mark(l, n) {
				t.Fatal("a gone notification was reported live")
			}
			if got := l.inflight.Load(); got != 0 {
				t.Errorf("in flight = %d after the notification was marked gone, want 0", got)
			}
		})
	}
}
