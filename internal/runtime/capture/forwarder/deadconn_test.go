// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// silentConn is a connection to an upstream. Once dead, what is written to it reaches nobody and nobody says so, as when
// the computer has slept or changed networks.
type silentConn struct {
	net.Conn
	dead atomic.Bool
}

func (c *silentConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

// TestADeadUpstreamConnectionIsLetGo: one HTTP/2 connection carries all calls to an upstream. When it dies without a word,
// the call on it ends and a later one goes over a new connection; each used to wait until TCP gave up.
func TestADeadUpstreamConnectionIsLetGo(t *testing.T) {
	t.Parallel()
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	host, _ := hostPort(t, up.Listener.Addr().String())
	tr := NewTransport(host)
	t.Cleanup(tr.CloseIdleConnections)
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	tr.TLSClientConfig.RootCAs.AddCert(up.Certificate())
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || tr.HTTP2.SendPingTimeout+tr.HTTP2.PingTimeout > time.Minute {
		t.Fatalf("a dead connection is not noticed within a minute: %+v", tr.HTTP2)
	}
	tr.HTTP2.SendPingTimeout, tr.HTTP2.PingTimeout = 50*time.Millisecond, time.Second

	dial := tr.DialContext
	conns := make(chan *silentConn, 8)
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		s := &silentConn{Conn: c}
		conns <- s
		return s, nil
	}
	call := func() (string, error) {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, up.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := tr.RoundTrip(req)
		if ctx.Err() != nil {
			t.Fatal("the call still waits on the dead connection")
		}
		if err != nil {
			return "", err
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}

	if got, err := call(); err != nil || got != "HTTP/2.0" {
		t.Fatalf("the first call: %q, %v; want it answered over HTTP/2", got, err)
	}
	(<-conns).dead.Store(true)
	if got, err := call(); err == nil && len(conns) == 0 {
		t.Fatalf("the dead connection answered %q", got)
	}
	if got, err := call(); err != nil || got != "HTTP/2.0" {
		t.Fatalf("the call after it: %q, %v; want it answered over a new connection", got, err)
	}
	if len(conns) == 0 {
		t.Error("no new connection was made")
	}
}
