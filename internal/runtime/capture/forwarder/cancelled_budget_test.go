// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// cancelledCalls sends n streamed requests whose client leaves after the first bytes of the answer, and returns the n
// recorded answers.
func cancelledCalls(t *testing.T, n int, path, body string) (*meteredSink, []*record.Event) {
	t.Helper()
	left := make(chan struct{})
	h := newProviderHarness(t, "openai", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		rc := http.NewResponseController(w)
		_, _ = w.Write([]byte(": the answer begins\n\n"))
		_ = rc.Flush()
		<-left
		// Written until the forwarder finds its client gone and drops this leg.
		for range 4000 {
			if _, err := w.Write([]byte(": " + strings.Repeat("x", 4096) + "\n\n")); err != nil {
				return
			}
			if rc.Flush() != nil {
				return
			}
		}
	}, Options{Deriver: oaiDeriver()})
	m := meter(h)
	for i := range n {
		ctx, cancel := context.WithCancel(context.Background())
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.listener.BaseURL()+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := h.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := resp.Body.Read(make([]byte, 8)); err != nil {
			t.Fatalf("call %d: the first bytes did not arrive: %v", i, err)
		}
		cancel()
		_ = resp.Body.Close()
		left <- struct{}{}
		h.sink.waitFor(t, record.KindSSLResponse, i+1)
	}
	return m, h.sink.waitFor(t, record.KindSSLResponse, n)
}

// Cancelling is no way past a budget: each cancelled call is charged no less than the most it can have spent, so a
// budget that the same calls, finished, would cross is crossed by them cancelled, no later. The run goes on until
// then, where it used to end at the first one.
func TestManyCancelledCallsStillReachTheLimit(t *testing.T) {
	const maximum = 50
	for _, tc := range []struct{ path, body string }{
		{"/v1/chat/completions", `{"model":"gpt-x","stream":true,"max_tokens":50,"messages":[{"role":"user","content":"Say ok."}]}`},
		{"/v1/responses", `{"model":"gpt-x","stream":true,"max_output_tokens":50,"input":"Say ok."}`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			const calls, budget = 10, 400
			m, evs := cancelledCalls(t, calls, tc.path, tc.body)
			if got := m.reported(); len(got) != 0 {
				t.Fatalf("a bounded call was reported unmetered: %q", got)
			}
			for _, ev := range evs {
				u := payloadOf[record.SSLResponsePayload](t, ev).Usage
				if u == nil || u.Input != len(tc.body) || u.Output != maximum || !u.InputBound || !u.OutputBound {
					t.Fatalf("usage %+v, want the request's %d bytes and its maximum %d, both marked as bounds", u, len(tc.body), maximum)
				}
			}
			// The most a finished call of this request spends is its maximum of output and fewer input tokens than
			// it has bytes: budget/maximum calls cross the budget on output alone.
			_, crossed := watched(agent.ResolvedLimits{Tokens: budget, Set: agent.BudgetTokens}, evs)
			if crossed == 0 || crossed > budget/maximum {
				t.Fatalf("the budget of %d was crossed by cancelled call %d, want one of the first %d", budget, crossed, budget/maximum)
			}
		})
	}
}
