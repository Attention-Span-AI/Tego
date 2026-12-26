// SPDX-License-Identifier: AGPL-3.0-only

package httpstream

import (
	"fmt"
	"strconv"
	"testing"
)

// TestAStreamLeftAtItsClosingFrameIsWhole: a client that has read an answer's closing frame may close the connection
// before the server ends the body, and the bytes are then the whole answer (sse.Ended), as the forwarder takes them.
// A stream that ends anywhere before that frame stays cut, and so does one capture itself lost bytes of.
func TestAStreamLeftAtItsClosingFrameIsWhole(t *testing.T) {
	const (
		usage = `data: {"id":"c1","model":"m","choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14}}` + "\n\n"
		done  = "data: [DONE]\n\n"
	)
	chunked := func(contentType, body string) string {
		return "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nTransfer-Encoding: chunked\r\n\r\n" +
			fmt.Sprintf("%x\r\n%s\r\n", len(body), body)
	}
	length := func(contentType, body string) string {
		// The declared length covers bytes the client never read.
		return "HTTP/1.1 200 OK\r\nContent-Type: " + contentType + "\r\nContent-Length: " +
			strconv.Itoa(len(body)+5) + "\r\n\r\n" + body
	}
	for _, tc := range []struct {
		name  string
		resp  Chunk
		whole bool
	}{
		{"after [DONE], chunked", Chunk{Data: []byte(chunked("text/event-stream", usage+done))}, true},
		{"after [DONE], by length", Chunk{Data: []byte(length("text/event-stream", usage+done))}, true},
		{"after message_stop", Chunk{Data: []byte(chunked("text/event-stream; charset=utf-8",
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"))}, true},
		{"before [DONE]", Chunk{Data: []byte(chunked("text/event-stream", usage))}, false},
		{"[DONE] without its blank line", Chunk{Data: []byte(chunked("text/event-stream", usage+"data: [DONE]\n"))}, false},
		{"a chunk the kernel cut", Chunk{Data: []byte(chunked("text/event-stream", usage+done)), Truncated: true}, false},
		{"bytes lost to capture after it", Chunk{Data: []byte(length("text/event-stream", usage+done)), Skipped: 2}, false},
		{"not an event stream", Chunk{Data: []byte(chunked("text/plain", usage+done))}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := NewAssembler(Options{})
			if _, err := a.Feed(testKey, DirRequest, Chunk{Data: []byte(postRequest(`{"model":"m","stream":true}`))}); err != nil {
				t.Fatal(err)
			}
			if msgs, err := a.Feed(testKey, DirResponse, tc.resp); err != nil || len(msgs) != 0 {
				t.Fatalf("before the close: %d messages, %v", len(msgs), err)
			}
			msgs := a.Close(testKey)
			if len(msgs) != 1 || msgs[0].Dir != DirResponse {
				t.Fatalf("at the close: %d messages, want the response", len(msgs))
			}
			gaps := gapCount(a.Gaps(), GapMalformed)
			if tc.whole && (msgs[0].Truncated || gaps != 0) {
				t.Errorf("a whole answer is marked truncated=%v with %d gaps", msgs[0].Truncated, gaps)
			}
			if !tc.whole && (!msgs[0].Truncated || gaps != 1) {
				t.Errorf("a cut answer is marked truncated=%v with %d gaps, want truncated and 1", msgs[0].Truncated, gaps)
			}
		})
	}
}
