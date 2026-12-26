// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// panicOnceRand panics on its first read and reads like countingRand after: an injected fault in the first
// request's parse, where the exchange id is drawn.
type panicOnceRand struct {
	countingRand
	fired atomic.Bool
}

func (r *panicOnceRand) Read(p []byte) (int, error) {
	if r.fired.CompareAndSwap(false, true) {
		panic("injected parse fault")
	}
	return r.countingRand.Read(p)
}

// TestAPanicInOneRequestRefusesThatConnectionOnly: a panic while a request is parsed ended that connection with
// nothing on the run's record (net/http recovered it and logged to a log nobody reads). It now ends the connection,
// counts a malformed gap, and leaves the listener serving: the next request is forwarded.
func TestAPanicInOneRequestRefusesThatConnectionOnly(t *testing.T) {
	var upstream atomic.Int64
	h := newHarness(t, func(w http.ResponseWriter, _ *http.Request) {
		upstream.Add(1)
		okBody(w)
	}, Options{Rand: &panicOnceRand{}})
	req, err := http.NewRequest(http.MethodPost, h.listener.BaseURL()+"/v1/messages", nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := h.client.Do(req); err == nil {
		_ = resp.Body.Close()
		t.Fatalf("the request whose parse panicked was answered %d", resp.StatusCode)
	}
	h.sink.waitFor(t, record.KindGap, 1)
	if got := gapLines(t, h); got[GapMalformed] != 1 || len(got) != 1 {
		t.Errorf("gap lines %v, want one malformed", got)
	}
	if n := h.listener.parsePanics.Load(); n != 1 {
		t.Errorf("%d recovered panics, want 1", n)
	}
	if upstream.Load() != 0 {
		t.Error("the request whose parse panicked reached the upstream")
	}
	resp := h.post("/v1/messages", []byte(`{"model":"m","max_tokens":1,"messages":[]}`), nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || upstream.Load() != 1 {
		t.Fatalf("the next request: status %d, %d upstream calls", resp.StatusCode, upstream.Load())
	}
}

// panicReader panics on its first read: an injected fault in a tunnel's frame reader.
type panicReader struct{}

func (panicReader) Read([]byte) (int, error) { panic("injected frame fault") }

type nopCloser struct{}

func (nopCloser) Close() error { return nil }

// TestAPanicInATunnelPumpEndsThatTunnelOnly: both directions of a tunnel run on goroutines net/http does not own, so
// a panic in the frame reader ended the whole launcher. It now ends the tunnel as a framing refusal, and the process
// goes on.
func TestAPanicInATunnelPumpEndsThatTunnelOnly(t *testing.T) {
	for _, websocket := range []bool{true, false} {
		name := "connect"
		if websocket {
			name = "websocket"
		}
		t.Run(name, func(t *testing.T) {
			l, err := NewListener(agent.ModelEndpoint{Host: "api.example.com", Port: 443}, Options{})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = l.Close() })
			l.Bind(testRun, &fakeSink{})
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			tunnel := &proxyTunnel{client: nopCloser{}, upstream: nopCloser{}, cancel: cancel}
			bounds := agent.ProxyBounds{MaxTunnelBytes: 1 << 20, MaxFrameBytes: 1 << 16, TunnelIdle: time.Minute, TunnelWall: time.Minute}
			rule := l.runDuplex(ctx, tunnel, panicReader{}, io.Discard, eofReader{}, io.Discard, bounds, websocket)
			if want := map[bool]string{true: "net.proxy.websocket_framing", false: ""}[websocket]; rule != want {
				t.Errorf("refusal %q, want %q", rule, want)
			}
			if n := l.parsePanics.Load(); n != 1 {
				t.Errorf("%d recovered panics, want 1", n)
			}
		})
	}
}

type eofReader struct{}

func (eofReader) Read([]byte) (int, error) { return 0, io.EOF }
