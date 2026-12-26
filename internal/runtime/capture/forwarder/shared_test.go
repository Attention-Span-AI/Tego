// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

// Helpers of more than one test file of this package. They stand apart from route_test.go, which an edition without
// live routes does not have.

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"time"
)

func okBody(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"m","content":[],"usage":{"input_tokens":1,"output_tokens":1}}`)
}

// delivered returns once every line l has queued so far has reached its sink. A handler queues its lines and answers
// the client without waiting for the ledger, so a client can hold its answer while the lines
// its request wrote are still in the queue: a check of the sink after a response waits for the queue, not a clock.
func delivered(l *Listener) { l.emitq.flush(5 * time.Second) }

// addrConn is a net.Conn that reports remote as its peer.
type addrConn struct {
	net.Conn
	remote net.Addr
}

func (c addrConn) RemoteAddr() net.Addr { return c.remote }

// closeNote notes its Close.
type closeNote struct {
	net.Conn
	closed *atomic.Bool
}

func (c closeNote) Close() error { c.closed.Store(true); return c.Conn.Close() }

// fixedResolver answers every lookup with its addresses.
type fixedResolver []netip.Addr

func (r fixedResolver) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return r, nil
}
