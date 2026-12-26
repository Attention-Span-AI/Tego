// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/source"
	"github.com/attention-span-ai/tego/pkg/policy/httppolicy"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// These two targets drive the listener's whole request path (ServeHTTP) with arbitrary bytes parsed by net/http's own
// request reader, the reader the server uses. The server adds checks of its own around that reader (the Host field,
// connection reuse); the forwarder sees only requests that passed them, so an input the server would have refused
// earlier is a request the forwarder never meets, and a finding on one is checked against a real connection first.

// serveRecovering is serveDirect for a handler that may cut its connection (http.ErrAbortHandler, which net/http
// swallows and a direct call does not).
func serveRecovering(l *Listener, w http.ResponseWriter, r *http.Request) {
	defer func() {
		if p := recover(); p != nil && p != http.ErrAbortHandler {
			panic(p)
		}
	}()
	serveDirect(l, w, r)
}

// healthCheck is the one request the listener answers itself without a refusal.
func healthCheck(r *http.Request) bool {
	return r.Method == http.MethodHead && strings.TrimSuffix(r.URL.Path, "/") == HelloPath
}

// grantedConnectTarget reports a CONNECT target that names api.example.com:443, read without the listener's code:
// the host in any case or with a trailing dot, the port written plainly.
func grantedConnectTarget(target string) bool {
	host, port, err := net.SplitHostPort(target)
	return err == nil && port == "443" && agent.CanonicalHost(host) == "api.example.com"
}

type discardSink struct{}

func (discardSink) Emit(*record.Event) {}

var _ source.Sink = discardSink{}

// recordedUpstream is the upstream leg: it answers every request it is given and keeps what the last one looked like.
type recordedUpstream struct {
	mu                          sync.Mutex
	calls                       int
	method, escapedPath, host   string
	urlHost, upgrade, connected string
}

func (u *recordedUpstream) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		_, _ = io.Copy(io.Discard, req.Body)
		_ = req.Body.Close()
	}
	u.mu.Lock()
	u.calls++
	u.method, u.escapedPath, u.host, u.urlHost = req.Method, req.URL.EscapedPath(), req.Host, req.URL.Host
	u.upgrade, u.connected = req.Header.Get("Upgrade"), req.Header.Get("Connection")
	u.mu.Unlock()
	return &http.Response{
		StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header:  http.Header{"Content-Type": {"application/json"}},
		Body:    io.NopCloser(strings.NewReader(`{"id":"m","type":"message","role":"assistant","model":"m","content":[],"usage":{"input_tokens":1,"output_tokens":1}}`)),
		Request: req,
	}, nil
}

func (u *recordedUpstream) reset() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.calls = 0
	u.method, u.escapedPath, u.host, u.urlHost, u.upgrade, u.connected = "", "", "", "", "", ""
}

// FuzzServeRequest sends arbitrary request bytes to a listener under an HTTP policy that allows POST under
// /v1/messages and nothing else. Every request gets a decision: it is forwarded, or it is answered with an error
// (or the local health answer), and no panic in the parse is swallowed. A request that reached the upstream was a
// valid HTTP/1.1 POST under the allowed prefix, with no upgrade offer, and what the upstream received names the
// declared host and the path the policy decided on, whatever Host and target the agent wrote.
func FuzzServeRequest(f *testing.F) {
	policy, err := httppolicy.Compile([]httppolicy.Rule{{Host: "api.example.com", Port: 443, Allow: []string{"/v1/messages"}, Methods: []string{"POST"}}})
	if err != nil {
		f.Fatal(err)
	}
	up := &recordedUpstream{}
	l, err := NewListener(agent.ModelEndpoint{Provider: "anthropic", Host: "api.example.com", Port: 443},
		Options{HTTPPolicy: policy, Transport: up, Clock: newClock(), Rand: &countingRand{}, Bodies: true})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = l.Close() })
	l.Bind(testRun, discardSink{})
	for _, seed := range []string{
		"POST /v1/messages HTTP/1.1\r\nHost: forged.example\r\nContent-Length: 2\r\n\r\n{}",
		"POST /v1/messages?stream=true HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
		"POST /admin HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"POST /v1/messages/../admin HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"POST /v1/messages/..%2fadmin HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"POST http://other.example/v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"GET /v1/messages HTTP/1.1\r\nHost: x\r\n\r\n",
		"HEAD /api/hello HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
		"POST /v1/messages HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nContent-Length: 0\r\n\r\n",
		"POST /v1/messages HTTP/1.0\r\nContent-Length: 0\r\n\r\n",
		"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
		"POST /v1/messages HTTP/1.1\r\nHost: x\r\nAccept-Encoding: identity;q=0\r\nContent-Length: 0\r\n\r\n",
		"POST /v1/messages HTTP/1.1\r\nHost: x\r\nConnection: close, X-Run\r\nX-Tego-Run: forged\r\nContent-Length: 0\r\n\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return
		}
		up.reset()
		before := l.parsePanics.Load()
		w := httptest.NewRecorder()
		serveRecovering(l, w, r)
		if got := l.parsePanics.Load(); got != before {
			t.Fatalf("a panic in the request path was recovered: %q", raw)
		}
		up.mu.Lock()
		defer up.mu.Unlock()
		if up.calls == 0 {
			if w.Code < 400 && !healthCheck(r) {
				t.Fatalf("request answered %d with no upstream call and no refusal: %q", w.Code, raw)
			}
			return
		}
		if up.calls != 1 {
			t.Fatalf("%d upstream calls for one request: %q", up.calls, raw)
		}
		if r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.Method != http.MethodPost || hasUpgrade(r) {
			t.Fatalf("forwarded a %s %s request (upgrade %v): %q", r.Method, r.Proto, hasUpgrade(r), raw)
		}
		if _, allowed, _ := policy.Match("api.example.com:443", r.Method, r.URL.EscapedPath()); !allowed {
			t.Fatalf("forwarded %q, which the policy refuses: %q", r.URL.EscapedPath(), raw)
		}
		if up.urlHost != "api.example.com:443" || up.host != "api.example.com" || up.escapedPath != r.URL.EscapedPath() {
			t.Fatalf("upstream saw host %q url host %q path %q for request path %q: %q",
				up.host, up.urlHost, up.escapedPath, r.URL.EscapedPath(), raw)
		}
	})
}

// FuzzServeProxyRequest is FuzzServeRequest for a listener that grants a CONNECT tunnel to its own authority and a
// WebSocket route at /chat. A tunnel is dialled only for an HTTP/1.1 CONNECT to api.example.com:443 with no body,
// upgrade, Expect or transfer coding, and a WebSocket is offered upstream only for a request that passes the handshake
// check and whose path the proxy policy grants (segment by segment: not /chatroom, not /chat/../other).
func FuzzServeProxyRequest(f *testing.F) {
	model := agent.ModelEndpoint{Provider: "anthropic", Host: "api.example.com", Port: 443}
	c := &agent.Contract{Capture: agent.CaptureForwarder, Models: []agent.ModelEndpoint{model}, Net: &agent.NetSection{Proxy: &agent.ProxyPolicy{
		Connect: []string{"api.example.com:443"}, WebSocket: []agent.HTTPRule{{Host: "api.example.com", Allow: []string{"/chat"}}}}}}
	proxy, err := agent.CompileProxyPolicy(c)
	if err != nil {
		f.Fatal(err)
	}
	up := &recordedUpstream{}
	l, err := NewListener(model, Options{Proxy: proxy, Transport: up, Clock: newClock(), Rand: &countingRand{}, Bodies: true})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { _ = l.Close() })
	var mu sync.Mutex
	dials, sockets := 0, 0
	l.tunnelDial = func(context.Context, string, string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
		return nil, errors.New("fuzz: no upstream")
	}
	l.websocketTransport = roundTripFunc(func(*http.Request) (*http.Response, error) {
		mu.Lock()
		sockets++
		mu.Unlock()
		return nil, errors.New("fuzz: no upstream")
	})
	l.Bind(testRun, discardSink{})
	for _, seed := range []string{
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
		"CONNECT api.example.com:444 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
		"CONNECT API.EXAMPLE.COM.:0443 HTTP/1.1\r\nHost: x\r\n\r\n",
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\n\r\nabcd",
		"CONNECT other.example:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n",
		websocketRequest("/chat"),
		websocketRequest("/chat/../other"),
		websocketRequest("/chatroom"),
		websocketRequest("/other"),
		"GET /chat HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n",
		"POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n",
		"HEAD /api/hello HTTP/1.1\r\nHost: x\r\n\r\n",
		"HEAD /v1/messages HTTP/1.1\r\nHost: x\r\n\r\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return
		}
		up.reset()
		mu.Lock()
		dials, sockets = 0, 0
		mu.Unlock()
		before := l.parsePanics.Load()
		w := httptest.NewRecorder()
		serveRecovering(l, w, r)
		if got := l.parsePanics.Load(); got != before {
			t.Fatalf("a panic in the request path was recovered: %q", raw)
		}
		mu.Lock()
		defer mu.Unlock()
		if dials > 0 && (r.Method != http.MethodConnect || r.ProtoMajor != 1 || r.ProtoMinor != 1 || r.ContentLength != 0 ||
			hasUpgrade(r) || len(r.Header.Values("Expect")) != 0 || len(r.TransferEncoding) != 0) {
			t.Fatalf("tunnel dialled for a %s %s request with length %d: %q", r.Method, r.Proto, r.ContentLength, raw)
		}
		// The dial always goes to the listener's own upstream, so a dial says only that the CONNECT was admitted:
		// its target must have named the granted authority.
		if dials > 0 && !grantedConnectTarget(r.RequestURI) {
			t.Fatalf("tunnel dialled for CONNECT target %q: %q", r.RequestURI, raw)
		}
		if sockets > 0 {
			_, granted := proxy.WebSocket("api.example.com:443", r.URL.EscapedPath())
			if !validWebSocketRequest(r) || !granted {
				t.Fatalf("WebSocket offered upstream for %s %q: %q", r.Method, r.URL.EscapedPath(), raw)
			}
		}
		if dials+sockets == 0 && w.Code < 400 && up.calls == 0 && !healthCheck(r) {
			t.Fatalf("request answered %d with nothing dialled and no refusal: %q", w.Code, raw)
		}
	})
}
