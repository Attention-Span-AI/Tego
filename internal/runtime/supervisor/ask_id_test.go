// SPDX-License-Identifier: AGPL-3.0-only

//go:build amd64 || arm64

package supervisor

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/platform/dns"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/runtime/ask"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"golang.org/x/sys/unix"
)

// TestTheLineAnAskDecidesNamesTheAsk: the net line that records what a held connect came to (the person's allow, a
// refusal, a timeout) carries the id of the ask it followed (record revision 43), so a reader joins the two by id. A
// connect nobody was asked about has none, and the id of an earlier question the same notification no longer holds is
// never on its line: the last ask decides.
func TestTheLineAnAskDecidesNamesTheAsk(t *testing.T) {
	const addr = 0x40000
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	for _, tc := range []struct {
		name     string
		approved bool
		reason   string
		wantID   string
	}{
		{name: "approved", approved: true, wantID: "q-00000000000000000000000000000001"},
		{name: "denied", reason: ask.ReasonDenied, wantID: "q-00000000000000000000000000000001"},
		{name: "timed out", reason: ask.ReasonTimeout, wantID: "q-00000000000000000000000000000001"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			f.put(addr, sockaddrIn4(dst.Addr().String(), dst.Port()))
			f.sockType = unix.SOCK_STREAM
			f.sockProto = unix.IPPROTO_TCP
			r := netRule("tcp://93.184.216.34:443", "93.184.216.34", 443, "93.184.216.34")
			r.Proto, r.Verdict = agent.ProtoTCP, agent.VerdictAsk
			pol := testPolicy(nil, nil, nil)
			pol.Rules.Contract = &agent.Contract{Net: &agent.NetSection{}}
			pol.Rules.NetAsk = []agent.NetRule{r}
			pol.Rules.AskConfig = &agent.AskConfig{Hold: agent.AskHoldConnect, Timeout: agent.Duration(time.Second), MaxPending: 4}
			l, sink := newTestLoop(t, f, pol)
			l.askResolver = staticResolver{set: dns.NewSet(pol.Rules.NetAsk, nil, dns.Options{})}
			l.ask = func(context.Context, ask.Request) (ask.Decision, error) {
				return ask.Decision{AskID: tc.wantID, Approved: tc.approved, Reason: tc.reason}, nil
			}
			l.handle(notifFor(connectNR(), 42, 5, addr, 16))
			events := sink.all()
			if len(events) != 1 {
				t.Fatalf("%d events: %+v", len(events), events)
			}
			var p struct {
				AskID string `json:"ask_id"`
			}
			if err := json.Unmarshal(events[0].Payload, &p); err != nil || p.AskID != tc.wantID {
				t.Fatalf("the line %s names ask %q, want %q (%v)", events[0].Payload, p.AskID, tc.wantID, err)
			}
		})
	}
}

// TestALineNobodyWasAskedAboutNamesNoAsk: an ordinary allow carries no ask_id.
func TestALineNobodyWasAskedAboutNamesNoAsk(t *testing.T) {
	const addr = 0x40000
	dst := netip.MustParseAddrPort("93.184.216.34:443")
	f := newFake()
	f.put(addr, sockaddrIn4(dst.Addr().String(), dst.Port()))
	f.sockType = unix.SOCK_STREAM
	f.sockProto = unix.IPPROTO_TCP
	r := netRule("tcp://93.184.216.34:443", "93.184.216.34", 443, "93.184.216.34")
	r.Proto, r.Verdict = agent.ProtoTCP, agent.VerdictAllow
	pol := testPolicy([]agent.NetRule{r}, nil, nil)
	l, sink := newTestLoop(t, f, pol)
	l.ask = func(context.Context, ask.Request) (ask.Decision, error) {
		t.Fatal("asked")
		return ask.Decision{}, nil
	}
	l.handle(notifFor(connectNR(), 42, 5, addr, 16))
	for _, e := range sink.all() {
		if json.Valid(e.Payload) && len(e.Payload) > 0 {
			var p map[string]json.RawMessage
			_ = json.Unmarshal(e.Payload, &p)
			if _, ok := p["ask_id"]; ok {
				t.Fatalf("an unasked line names an ask: %s", e.Payload)
			}
		}
	}
}

// TestACallAskedTwiceNamesItsLastQuestion: the id of the earlier question is replaced by the later one's before the line is
// written, so the earlier ask has no consequence line and the later one has the line.
func TestACallAskedTwiceNamesItsLastQuestion(t *testing.T) {
	f := newFake()
	l, sink := newTestLoop(t, f, testPolicy(nil, nil, nil))
	n := notifFor(connectNR(), 42, 5, 0x40000, 16)
	ids := []string{"q-first", "q-second"}
	l.ask = func(context.Context, ask.Request) (ask.Decision, error) {
		id := ids[0]
		ids = ids[1:]
		return ask.Decision{AskID: id, Approved: true}, nil
	}
	req := ask.Request{Op: "connect", Target: "93.184.216.34:443", Rule: "net.ask[x]", Hold: "connect", PID: 42, TID: 42}
	for range 2 {
		if _, err := l.askHeldUnless(n, req, nil); err != nil {
			t.Fatal(err)
		}
	}
	if n.askID != "q-second" {
		t.Fatalf("askID %q, want the last question's", n.askID)
	}
	ev := l.event(n, "net", "supervisor")
	if ev.AskID != "q-second" {
		t.Errorf("the line's ask %q", ev.AskID)
	}
	_ = sink
}

// askIDOf is the ask_id member of a line's payload, "" for a line that names none.
func askIDOf(t *testing.T, ev *record.Event) string {
	t.Helper()
	var p struct {
		AskID string `json:"ask_id"`
	}
	if err := json.Unmarshal(ev.Payload, &p); err != nil {
		t.Fatalf("payload %s: %v", ev.Payload, err)
	}
	return p.AskID
}

// TestADatagramOnARememberedApprovalNamesTheAskItReuses: a person's approval of one socket's destination admits the
// socket's later datagrams unasked, and each of their lines names the ask whose answer it reuses (record revision 43),
// never the one of another socket's approval that was answered in between, and a datagram that had to be asked names its
// own question. A denial is remembered nowhere, so its refusal names its own ask and no later line names it.
func TestADatagramOnARememberedApprovalNamesTheAskItReuses(t *testing.T) {
	l, f, sink := udpAskLoop(t, backend.TierLandlock, "udp://93.184.216.34:53", agent.ProtoUDP, agent.AskHoldConnect)
	next := 0
	approve := true
	l.ask = func(context.Context, ask.Request) (ask.Decision, error) {
		next++
		return ask.Decision{AskID: fmt.Sprintf("q-%d", next), Approved: approve, Reason: ask.ReasonDenied}, nil
	}
	cookies := []uint64{100, 101}
	send := func(i int) {
		f.sockID = sockID{ino: cookies[i], cookie: cookies[i]}
		sendDatagram(l, 0)
	}
	// Socket 0 is asked (q-1), then socket 1 (q-2), and their later datagrams interleave.
	for _, i := range []int{0, 1, 0, 1, 1, 0} {
		send(i)
	}
	want := []string{"q-1", "q-2", "q-1", "q-2", "q-2", "q-1"}
	lines := netLines(sink)
	if len(lines) != len(want) || next != 2 {
		t.Fatalf("%d lines and %d asks, want %d and 2", len(lines), next, len(want))
	}
	for i, ev := range lines {
		if got := askIDOf(t, ev); got != want[i] {
			t.Errorf("line %d names ask %q, want %q: %s", i, got, want[i], ev.Payload)
		}
	}
	// A denial on a third socket: the refusal names its question, and nothing later does.
	approve = false
	cookies = append(cookies, 102)
	send(2)
	send(2)
	lines = netLines(sink)[len(want):]
	if len(lines) != 2 || askIDOf(t, lines[0]) != "q-3" || askIDOf(t, lines[1]) != "q-4" {
		t.Fatalf("two refused datagrams of one socket: %v", lines)
	}
}

// mutationKernel is askReadKernel that also pins and makes a held mutation: it pins the one end the test names and reports
// the mutation made.
type mutationKernel struct {
	*askReadKernel
	end  mutationEnd
	made int
}

func (k *mutationKernel) PrepareAskMutation(q mutationQuery) (*heldMutation, error) {
	creds, err := sys.ReadTaskCreds(k.tid)
	if err != nil {
		return nil, err
	}
	return &heldMutation{q: q, ends: []mutationEnd{k.end}, creds: creds, umask: 0o022}, nil
}

func (k *mutationKernel) CompleteAskMutation(*heldMutation) (bool, error) {
	k.made++
	return false, nil
}

// TestAnApprovedHeldOperationIsNeverTheKernelRecordersLine: at the root tiers, with a kernel recorder reading the run, a held
// read, write-open or mutation that a person approved is completed by this loop and recorded by this loop's one line, which
// names the ask; nothing of it is handed to the recorder (ContinuedFS), so no recorder line of an approved ask can lack the id.
func TestAnApprovedHeldOperationIsNeverTheKernelRecordersLine(t *testing.T) {
	for _, tier := range []backend.Tier{backend.TierCgroup, backend.TierBPFLSM} {
		for _, op := range []string{"read", "write-open", "unlink"} {
			t.Run(string(tier)+"/"+op, func(t *testing.T) {
				x := newAskReadFixture(t)
				x.pol.Rules.Tier = tier
				scope := filepath.Join(x.dir, "held")
				if err := os.Mkdir(scope, 0o700); err != nil {
					t.Fatal(err)
				}
				target := filepath.Join(scope, "config")
				if err := os.WriteFile(target, []byte("original"), 0o600); err != nil {
					t.Fatal(err)
				}
				x.pol.Rules.FSAsk = []agent.FSRule{{Path: scope, Resolved: scope, Kind: agent.FSAsk, Raw: scope}}
				var kern kernel = x.k
				mk := &mutationKernel{askReadKernel: x.k, end: mutationEnd{dir: -1, dirPath: scope, leaf: "config", present: true}}
				if op == "unlink" {
					kern = mk
				}
				sink := &testSink{}
				l, err := New(testListener(), x.pol, sink, Options{kernel: kern, KernelFS: func() bool { return true },
					Ask: func(context.Context, ask.Request) (ask.Decision, error) {
						return ask.Decision{AskID: "q-held", Approved: true, By: "uid:1 pid:2"}, nil
					}})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(l.closeAskScopes)
				name, fsop := "token", record.FSOpen
				switch op {
				case "read":
					x.open(t, l, x.secret, unix.O_RDONLY|unix.O_CLOEXEC)
				case "write-open":
					name = "config"
					x.open(t, l, target, unix.O_WRONLY|unix.O_TRUNC)
				case "unlink":
					name, fsop = "config", record.FSUnlink
					x.addr += 0x2000
					x.f.put(0x10000+x.addr, cstr(target))
					l.handle(notifFor(nrFor(t, "unlinkat"), 42, argCWD, 0x10000+x.addr, 0))
					if mk.made != 1 {
						t.Fatalf("the approved unlink was made %d times", mk.made)
					}
				}
				evs := sink.all()
				if len(evs) != 1 || evs[0].Kind != record.KindFS || askIDOf(t, evs[0]) != "q-held" {
					t.Fatalf("lines %+v, want this loop's one fs line naming the ask", evs)
				}
				if n, handed := l.ContinuedFS(42, fsop, name, "", monotonicNS()+1); handed {
					t.Fatalf("an approved held %s was handed to the kernel recorder: %+v", op, n)
				}
			})
		}
	}
}
