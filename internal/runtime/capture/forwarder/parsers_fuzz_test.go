// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// The forwarder reads untrusted bytes in four places of its own: WebSocket frames, the request headers it rewrites,
// the WebSocket handshake of both ends, and the bodies it decodes for the record. net/http parses the request line,
// the header block and chunked bodies before the forwarder sees a request, so these targets start from what a
// parsed request holds, or from the raw bytes where the forwarder is the parser. Provider answers have targets in
// derive/anthropic, derive/openai and capture/httpstream; the forwarder's whole handler is FuzzServeRequest.

// FuzzWebsocketFrames reads arbitrary bytes as WebSocket frames from the agent (masked) or the model host (not). The
// reader must end in an error for every input, and what it passed on must be exactly the front of its input: it
// validates without changing a mask, a frame boundary or a byte of application data.
func FuzzWebsocketFrames(f *testing.F) {
	f.Add(maskedFrame(1, []byte("hello")), true, int64(1024))
	f.Add(maskedFrame(8, nil), true, int64(1024))
	f.Add([]byte{0x81, 5, 'w', 'o', 'r', 'l', 'd'}, false, int64(1024))
	f.Add([]byte{1, 2, 'a', 'b', 0x89, 0, 0x80, 2, 'c', 'd'}, false, int64(4))
	f.Add([]byte{0x88, 3, 3, 0xe8, 0xff}, false, int64(1024))
	f.Add([]byte{0x88, 2, 3, 0xe8}, false, int64(1024))
	f.Add([]byte{0x81, 126, 0, 200}, false, int64(1<<20))
	f.Add(append([]byte{0x82, 127, 0, 0, 0, 0, 0, 1, 0, 0}, make([]byte, 65536)...), false, int64(1<<20))
	f.Add([]byte{0x81, 0, 0x81}, false, int64(0))
	f.Fuzz(func(t *testing.T, data []byte, masked bool, maxFrame int64) {
		var out bytes.Buffer
		budget := &tunnelBudget{max: 1 << 20}
		err := websocketFrames(&out, bytes.NewReader(data), masked, maxFrame, budget)
		if err == nil {
			t.Fatal("websocketFrames returned nil: it ends only in an error")
		}
		if !bytes.HasPrefix(data, out.Bytes()) {
			t.Fatalf("passed on bytes that are not the front of the input: %x from %x", out.Bytes(), data)
		}
		if errors.Is(err, io.EOF) && !bytes.Equal(out.Bytes(), data) {
			t.Fatalf("a clean end between frames left %d of %d bytes unforwarded", len(data)-out.Len(), len(data))
		}
		if used := budget.used.Load(); used > budget.max || int64(out.Len()) > used {
			t.Fatalf("budget used %d of %d with %d bytes passed on", used, budget.max, out.Len())
		}
		if errors.Is(err, errWebSocketFrame) || errors.Is(err, errTunnelLimit) || errors.Is(err, errWebSocketClosed) ||
			errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return
		}
		t.Fatalf("an error outside the reader's own set: %v", err)
	})
}

// FuzzNarrowAcceptEncoding feeds the Accept-Encoding offers the agent sent (one per line). It must give an answer
// for every input, and a narrowed offer names only codings the record decodes with a decoder of fixed size, the
// identity refusal and the wildcard weight apart.
func FuzzNarrowAcceptEncoding(f *testing.F) {
	for _, seed := range []string{
		"gzip, br, zstd", "identity;q=0, br", "*;q=0", "*;q=0.5", "gzip;q=0, identity;q=0", "gzip;q=abc",
		"GZIP ; Q=1", "br;q=1\ngzip;q=0.5", "identity;q=0\n*;q=0", ",,,", ";q=1", "deflate;q=1.0000001",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, offers string) {
		narrowed, ok := narrowAcceptEncoding(strings.Split(offers, "\n"))
		if !ok {
			if narrowed != "" {
				t.Fatalf("refused offer carries %q", narrowed)
			}
			return
		}
		if narrowed == "" {
			t.Fatalf("accepted offer %q narrowed to nothing", offers)
		}
		for _, member := range strings.Split(narrowed, ",") {
			coding, _, _ := strings.Cut(strings.TrimSpace(member), ";")
			coding = strings.ToLower(strings.TrimSpace(coding))
			if !offeredCodings[coding] {
				t.Fatalf("narrowed offer %q of %q names %q, which the record cannot decode", narrowed, offers, coding)
			}
		}
		again, ok := narrowAcceptEncoding([]string{narrowed})
		if !ok || again != narrowed {
			t.Fatalf("narrowing is not stable: %q then %q (%v)", narrowed, again, ok)
		}
	})
}

// FuzzTraceHeaders feeds a client's traceparent and tracestate. Whatever they hold, the request the forwarder sends
// carries a valid traceparent, and a tracestate of at most 32 members that names this run exactly once, first.
func FuzzTraceHeaders(f *testing.F) {
	f.Add("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7")
	f.Add("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "tego=spoofed,a=b, tego =c")
	f.Add("00-00000000000000000000000000000000-00f067aa0ba902b7-01", "")
	f.Add("", strings.Repeat("k=v,", 40))
	f.Add("ff-zz", ",,, ,tego")
	f.Fuzz(func(t *testing.T, traceparent, tracestate string) {
		const runID = "r-3f9c2a1b-0dllq06ts7400-k7m2pq"
		in := http.Header{}
		in.Set(HeaderTraceparent, traceparent)
		tr, err := newTrace(runID, in, &countingRand{})
		if err != nil {
			t.Fatal(err)
		}
		if _, _, _, ok := derive.ParseTraceparent(tr.header()); !ok {
			t.Fatalf("traceparent %q sent for input %q is not valid", tr.header(), traceparent)
		}
		out := tracestateFor(runID, tracestate, tr.fresh())
		members := strings.Split(out, ",")
		if len(members) > maxTracestateMembers || members[0] != "tego="+runID {
			t.Fatalf("tracestate %q from %q: %d members, first %q", out, tracestate, len(members), members[0])
		}
		for _, m := range members[1:] {
			if key, _, ok := strings.Cut(m, "="); ok && strings.TrimSpace(key) == "tego" {
				t.Fatalf("tracestate %q holds a second tego member", out)
			}
		}
	})
}

// FuzzRequestHeaders parses arbitrary bytes as one HTTP request with net/http's own reader, the way the server
// does, and runs every header-level step the forwarder takes on it: copying headers upstream, rebuilding the target,
// the retry counter and key, the credential hash, and the WebSocket upgrade checks. None may panic; what is copied
// holds no hop-by-hop header and no header the Connection field names, and what is not dropped is copied whole.
func FuzzRequestHeaders(f *testing.F) {
	f.Add([]byte(websocketRequest("/chat")))
	f.Add([]byte("POST /v1/messages?a=b HTTP/1.1\r\nHost: x\r\nConnection: close, X-Secret\r\nX-Secret: 1\r\nKeep-Alive: 5\r\n" +
		"Accept-Encoding: gzip;q=0, identity;q=0\r\nx-stainless-retry-count: 2\r\nAuthorization: Bearer k\r\nContent-Length: 2\r\n\r\n{}"))
	f.Add([]byte("GET http://other.example/x?y HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"))
	f.Add([]byte("CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n"))
	f.Add([]byte("GET / HTTP/1.1\r\nHost: x\r\nUpgrade: h2c\r\nConnection: Upgrade, HTTP2-Settings\r\n\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(raw)))
		if err != nil {
			return
		}
		dst := http.Header{}
		copyHeader(dst, r.Header)
		named := map[string]bool{}
		for _, h := range hopByHop {
			named[http.CanonicalHeaderKey(h)] = true
		}
		for _, v := range r.Header.Values("Connection") {
			for _, name := range strings.Split(v, ",") {
				if name = strings.TrimSpace(name); name != "" {
					named[http.CanonicalHeaderKey(name)] = true
				}
			}
		}
		for name, values := range dst {
			if named[http.CanonicalHeaderKey(name)] {
				t.Fatalf("copied header %q, which is connection-scoped", name)
			}
			if !equalValues(values, r.Header[name]) {
				t.Fatalf("header %q copied as %q from %q", name, values, r.Header[name])
			}
		}
		for name, values := range r.Header {
			if !named[http.CanonicalHeaderKey(name)] && len(dst[name]) != len(values) {
				t.Fatalf("header %q lost: %q of %q", name, dst[name], values)
			}
		}
		if r.URL != nil {
			if target := requestTarget(r); !strings.HasPrefix(target, r.URL.EscapedPath()) {
				t.Fatalf("target %q does not start with the path %q", target, r.URL.EscapedPath())
			}
		}
		if n, ok := RetryCount(r.Header); ok && n < 0 {
			t.Fatalf("retry count %d", n)
		}
		_ = credential(r.Header)
		_ = hasUpgrade(r)
		if offer := r.Header.Values(headerAcceptEncoding); len(offer) > 0 {
			_, _ = narrowAcceptEncoding(offer)
		}
		if validWebSocketRequest(r) && (r.Method != http.MethodGet || !hasUpgrade(r)) {
			t.Fatalf("WebSocket request admitted with method %q, upgrade %v", r.Method, hasUpgrade(r))
		}
	})
}

func equalValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// FuzzWebSocketHandshake reads one request and one answer as bytes, the answer from the model host, and checks them
// against each other. An answer admitted must be a 101 with exactly one Upgrade: websocket, the accept value of this
// request's key, and no extension.
func FuzzWebSocketHandshake(f *testing.F) {
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	f.Add([]byte(websocketRequest("/chat")),
		[]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: "+websocketAccept(key)+"\r\nSec-WebSocket-Protocol: chat\r\n\r\n"))
	f.Add([]byte(websocketRequest("/chat")),
		[]byte("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: websocket\r\n\r\n"))
	f.Add([]byte(websocketRequest("/chat")), []byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"))
	f.Fuzz(func(t *testing.T, rawRequest, rawResponse []byte) {
		r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(rawRequest)))
		if err != nil {
			return
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(rawResponse)), r)
		if err != nil {
			return
		}
		_ = validWebSocketRequest(r)
		if !validWebSocketResponse(r, resp) {
			return
		}
		if resp.StatusCode != http.StatusSwitchingProtocols || len(resp.Header.Values("Upgrade")) != 1 ||
			resp.Header.Get("Sec-WebSocket-Accept") != websocketAccept(r.Header.Get("Sec-WebSocket-Key")) ||
			len(resp.Header.Values("Sec-WebSocket-Extensions")) != 0 {
			t.Fatalf("answer admitted: %d %v for key %q", resp.StatusCode, resp.Header, r.Header.Get("Sec-WebSocket-Key"))
		}
	})
}

// FuzzDecodeWith decodes an arbitrary body under an arbitrary Content-Encoding header, as the record does for the
// request and the answer. It must not panic, the output must stay under the limit, and every byte it reserved from
// the capture budget must go back when the caller lets the output go.
func FuzzDecodeWith(f *testing.F) {
	var gz, df bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"model":"m","max_tokens":1,"messages":[]}`))
	_ = zw.Close()
	fw, _ := flate.NewWriter(&df, flate.DefaultCompression)
	_, _ = fw.Write([]byte(strings.Repeat("a", 4096)))
	_ = fw.Close()
	f.Add("gzip", gz.Bytes())
	f.Add("gzip", gz.Bytes()[:gz.Len()/2])
	f.Add("deflate", df.Bytes())
	f.Add("gzip, br", gz.Bytes())
	f.Add("identity", []byte("plain"))
	f.Add("GZIP , gzip , gzip", gz.Bytes())
	f.Add("", []byte{})
	const limit = 1 << 14
	f.Fuzz(func(t *testing.T, encoding string, body []byte) {
		open, ok := decoderFor(encoding)
		if !ok {
			return
		}
		b := newBudget(0, DefaultMaxBody)
		out, _, limited, broken := decodeWith(b, body, limit, open)
		if out != nil {
			if len(out.bytes()) > limit {
				t.Fatalf("decoded %d bytes past the limit %d", len(out.bytes()), limit)
			}
			out.drop()
		}
		if limited && broken {
			t.Fatal("one decode is both limited and broken")
		}
		if used := b.used.Load(); used != 0 {
			t.Fatalf("decode of %q left %d bytes reserved", encoding, used)
		}
	})
}
