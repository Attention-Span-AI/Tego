// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestPlaintextEntryIsForwardedOverHTTP: a models[] entry that says tls: false (a model server on this machine) is
// reached over plain HTTP by the leg a run builds, with its own host and port in the Host header, and its answer is
// recorded as any entry's is.
func TestPlaintextEntryIsForwardedOverHTTP(t *testing.T) {
	var host atomic.Value
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host.Store(r.Host)
		okBody(w)
	}))
	t.Cleanup(up.Close)
	addr, port := hostPort(t, up.Listener.Addr().String())
	off := false
	h := newEndpointHarness(t, up, agent.ModelEndpoint{Provider: "openai", Host: addr, Port: port, TLS: &off}, Options{})
	resp := h.post("/v1/chat/completions", []byte(`{"model":"m"}`), nil)
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d, %v: %s", resp.StatusCode, err, body)
	}
	if got := host.Load(); got != up.Listener.Addr().String() {
		t.Errorf("the server saw Host %q, want %q", got, up.Listener.Addr())
	}
	delivered(h.listener)
	if reqs := h.sink.of(record.KindSSLRequest); len(reqs) != 1 {
		t.Errorf("%d requests recorded, want 1", len(reqs))
	}
}

// TestPlaintextEntryStaysOnThisMachine: the leg a run builds for a tls: false entry closes a connection whose peer is
// not this machine's loopback, whatever name led there, as a tls: false route's leg does.
func TestPlaintextEntryStaysOnThisMachine(t *testing.T) {
	off := false
	for _, tc := range []struct {
		answer string
		ok     bool
	}{{"203.0.113.5", false}, {"127.0.0.1", true}} {
		var closed atomic.Bool
		l, err := NewListener(agent.ModelEndpoint{Provider: "openai", Host: "localhost", Port: 11434, TLS: &off}, Options{
			Resolver: fixedResolver{netip.MustParseAddr(tc.answer)},
			routeDial: func(_ context.Context, _, addr string) (net.Conn, error) {
				a, b := net.Pipe()
				t.Cleanup(func() { _ = b.Close() })
				return addrConn{Conn: closeNote{a, &closed}, remote: net.TCPAddrFromAddrPort(netip.MustParseAddrPort(addr))}, nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		tr, isTransport := l.transport.(*http.Transport)
		if !isTransport {
			t.Fatal("the entry's leg is not an *http.Transport")
		}
		c, err := tr.DialContext(context.Background(), "tcp", "localhost:11434")
		if tc.ok != (err == nil) || (err != nil && !errors.Is(err, errPlaintextOffLoopback)) {
			t.Fatalf("%s: %v", tc.answer, err)
		}
		if c != nil {
			_ = c.Close()
		} else if !closed.Load() {
			t.Fatalf("%s: the refused connection was left open", tc.answer)
		}
	}
}
