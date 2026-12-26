// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// heldUnlink is one unlink of a name in an fs.ask scope, held by l: the pin and the completion are mk's.
type heldUnlink struct {
	x     *askReadFixture
	mk    *mutationKernel
	scope string
	sink  *testSink
	l     *Loop
}

func newHeldUnlink(t *testing.T, live func() *liveblock.Set, broker func(x *askReadFixture) func(context.Context, ask.Request) (ask.Decision, error)) *heldUnlink {
	t.Helper()
	x := newAskReadFixture(t)
	x.pol.Rules.Tier = backend.TierLandlock
	scope := filepath.Join(x.dir, "held")
	if err := os.Mkdir(scope, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(scope, "config"), []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	x.pol.Rules.FSAsk = []agent.FSRule{{Path: scope, Resolved: scope, Kind: agent.FSAsk, Raw: scope}}
	h := &heldUnlink{x: x, scope: scope, sink: &testSink{},
		mk: &mutationKernel{askReadKernel: x.k, end: mutationEnd{dir: -1, dirPath: scope, leaf: "config", present: true}}}
	l, err := New(testListener(), x.pol, h.sink, Options{kernel: h.mk, LiveBlocks: live, Ask: broker(x)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.closeAskScopes)
	h.l = l
	return h
}

func (h *heldUnlink) unlink(t *testing.T) {
	t.Helper()
	h.x.addr += 0x2000
	h.x.f.put(0x10000+h.x.addr, cstr(filepath.Join(h.scope, "config")))
	h.l.handle(notifFor(nrFor(t, "unlinkat"), 42, argCWD, 0x10000+h.x.addr, 0))
}

// refusedByTheBlock judges the outcome: EACCES, nothing removed, and one line under the write block's rule.
func (h *heldUnlink) refusedByTheBlock(t *testing.T) {
	t.Helper()
	if res, _ := h.x.f.lastResp(); res.Error != -int32(unix.EACCES) {
		t.Fatalf("answer %+v: want EACCES", res)
	}
	if h.mk.made != 0 {
		t.Fatalf("the held unlink was made %d times under a block", h.mk.made)
	}
	want := liveblock.Rule(liveblock.KindWrite, h.scope)
	ev := h.sink.one(t)
	if ev.Verdict != record.VerdictRefused || ev.Rule != want || ev.Reason != reasonFor(record.FSUnlink) || ev.Authority == record.AuthorityHuman {
		t.Fatalf("line %+v: want a refused unlink under %s", ev, want)
	}
}

// A live block outranks the answer about a held change wherever it lands: before the change is asked, while the person
// decides (the request is taken back, as a held open's is) and as the answer comes back.
func TestAHeldChangeAndALiveBlockInEveryOrder(t *testing.T) {
	for _, tc := range []struct {
		name string
		// inForce: the block stands before the unlink. waits: the person never answers, so only the block can end
		// the request. Otherwise the block lands and an approval comes back at once.
		inForce, waits bool
		asks           int
	}{
		{name: "the block lands before the request", inForce: true},
		{name: "the block lands while the person decides", waits: true, asks: 1},
		{name: "the block lands as the approval comes back", asks: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var cur atomic.Pointer[liveblock.Set]
			asks, withdrawn := 0, false
			var h *heldUnlink
			h = newHeldUnlink(t, cur.Load, func(*askReadFixture) func(context.Context, ask.Request) (ask.Decision, error) {
				return func(ctx context.Context, req ask.Request) (ask.Decision, error) {
					asks++
					cur.Store(liveBlockOf(liveblock.KindWrite, h.scope))
					if tc.waits {
						select {
						case <-ctx.Done(): // the broker's answer to a request its owner took back
							withdrawn = true
							return ask.Decision{AskID: req.AskID, Reason: ask.ReasonUnavailable, By: "cancelled"}, nil
						case <-time.After(time.Minute): // the person, still shown the request, answers Allow once
						}
					}
					return ask.Decision{AskID: req.AskID, Approved: true, By: "uid:1 pid:2"}, nil
				}
			})
			if tc.inForce {
				cur.Store(liveBlockOf(liveblock.KindWrite, h.scope))
			}
			h.unlink(t)
			if asks != tc.asks || withdrawn != tc.waits {
				t.Fatalf("asked %d times, taken back %v; want %d, %v", asks, withdrawn, tc.asks, tc.waits)
			}
			h.refusedByTheBlock(t)
		})
	}
}

// Through the real broker, a block that lands while a held change waits takes the request off the list of pending
// approvals, and the answer line says nobody decided it.
func TestAHeldChangeTakenBackByABlockLeavesApprovals(t *testing.T) {
	var cur atomic.Pointer[liveblock.Set]
	var lines []ask.Event
	runDir := t.TempDir()
	broker, err := ask.New(runDir, ask.Options{UID: uint32(os.Getuid()), Timeout: testutil.TimeLeft(t),
		Authorize: func(ask.Peer) error { return nil },
		Emit:      func(e ask.Event) error { lines = append(lines, e); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer broker.Close()
	h := newHeldUnlink(t, cur.Load, func(*askReadFixture) func(context.Context, ask.Request) (ask.Decision, error) {
		return broker.Request
	})
	pending := func() int {
		items, err := ask.ListFor(context.Background(), runDir, os.Getpid())
		if err != nil {
			return -1
		}
		return len(items)
	}
	done := make(chan struct{})
	go func() { h.unlink(t); close(done) }()
	testutil.Eventually(t, func() bool { return pending() == 1 }, "the held unlink is listed")
	cur.Store(liveBlockOf(liveblock.KindWrite, h.scope))
	testutil.Eventually(t, func() bool {
		select {
		case <-done:
			return true
		default:
			return false
		}
	}, "the held unlink ends once a block covers it")
	if n := pending(); n != 0 {
		t.Fatalf("pending after the block: %d", n)
	}
	if len(lines) != 2 || lines[1].Kind != "answer" || lines[1].Decision.Approved || lines[1].Decision.By != "cancelled" {
		t.Fatalf("broker lines %+v: want the ask and its answer by cancelled", lines)
	}
	h.refusedByTheBlock(t)
}
