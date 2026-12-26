// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"bufio"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/openai"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestAClientThatLeavesAtTheEndOfAStreamHasTheWholeAnswer: a client that has read a chat completion's [DONE] leaves
// before the server ends the body (seen with the real Pi and a loaded local model server). The answer is whole and its
// usage is counted; it was recorded as cut off, which ended a run with a token limit after its last answer. A client
// that leaves before [DONE] is still cut off, its usage unread.
func TestAClientThatLeavesAtTheEndOfAStreamHasTheWholeAnswer(t *testing.T) {
	const usage = `data: {"id":"c1","model":"m","choices":[],"usage":{"prompt_tokens":11,"completion_tokens":3,"total_tokens":14}}` + "\n\n"
	for _, tc := range []struct {
		name, sent string
		whole      bool
	}{
		{"after [DONE]", usage + "data: [DONE]\n\n", true},
		{"before [DONE]", usage, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newProviderHarness(t, "openai", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, tc.sent)
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
				// A plain return would end the body, and the forwarder can still read that end before its own
				// connection is closed.
				panic(http.ErrAbortHandler)
			}, Options{Deriver: derive.NewDispatcher([]derive.Parser{openai.New()})})
			resp := h.post("/v1/chat/completions", []byte(`{"model":"m","stream":true}`), nil)
			read := bufio.NewReader(resp.Body)
			for got := 0; got < strings.Count(tc.sent, "\n"); got++ {
				if _, err := read.ReadString('\n'); err != nil {
					t.Fatal(err)
				}
			}
			_ = resp.Body.Close()
			p := payloadOf[record.SSLResponsePayload](t, h.sink.waitFor(t, record.KindSSLResponse, 1)[0])
			gaps := gapCount(h.listener, GapMalformed)
			if tc.whole && (p.Truncated || p.Usage == nil || p.Usage.Input != 11 || p.Usage.Output != 3 || gaps != 0) {
				t.Errorf("a whole answer is recorded truncated=%v usage=%+v with %d gaps", p.Truncated, p.Usage, gaps)
			}
			if !tc.whole && (!p.Truncated || p.Usage != nil || gaps != 1) {
				t.Errorf("an answer cut off is recorded truncated=%v usage=%+v with %d gaps", p.Truncated, p.Usage, gaps)
			}
		})
	}
}
