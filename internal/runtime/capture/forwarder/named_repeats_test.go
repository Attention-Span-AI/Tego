// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"io"
	"net/http"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/cohere"
	"github.com/attention-span-ai/tego/internal/runtime/derive/gemini"
	"github.com/attention-span-ai/tego/internal/runtime/derive/ollama"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// limits.repeats stops an agent that calls one tool with one input over and over on the wires that name no call, or
// stream it in pieces, as on the others.
func TestRepeatedCallsOfEveryWireReachTheRepeatsLimit(t *testing.T) {
	const cohereStream = `data: {"type":"tool-call-start","index":0,"delta":{"message":{"tool_calls":{"id":"ID","type":"function","function":{"name":"read_file","arguments":""}}}}}

data: {"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":"{\"path\":"}}}}}

data: {"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":"\"a\"}"}}}}}

data: {"type":"tool-call-end","index":0}

data: {"type":"message-end","delta":{"finish_reason":"TOOL_CALL","usage":{"tokens":{"input_tokens":1,"output_tokens":1}}}}

`
	for _, tc := range []struct{ provider, path, contentType, answer string }{
		{"gemini", "/v1beta/models/m:generateContent", "application/json",
			`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"read_file","args":{"path":"a"}}}]}}],"usageMetadata":{"promptTokenCount":1,"totalTokenCount":1}}`},
		{"ollama", "/api/chat", "application/json",
			`{"model":"m","message":{"role":"assistant","tool_calls":[{"function":{"name":"read_file","arguments":{"path":"a"}}}]},"done":true,"prompt_eval_count":1,"eval_count":1}`},
		{"cohere", "/v2/chat", "text/event-stream", cohereStream},
	} {
		t.Run(tc.provider, func(t *testing.T) {
			const repeats = 3
			h := newProviderHarness(t, tc.provider, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.Header().Set("Content-Type", tc.contentType)
				_, _ = w.Write([]byte(tc.answer))
			}, Options{Deriver: derive.NewDispatcher([]derive.Parser{gemini.New(), ollama.New(), cohere.New()})})
			for range repeats {
				drain(h.post(tc.path, []byte(`{"model":"m"}`), nil))
			}
			evs := h.sink.waitFor(t, record.KindDecision, repeats)
			for _, ev := range evs {
				d := payloadOf[record.DecisionPayload](t, ev)
				if d.Tool != "read_file" || d.InputHash == "" || d.Unparsed {
					t.Fatalf("decision %+v, want a call of read_file with its input's hash", d)
				}
			}
			limit := agent.ResolvedLimits{Repeats: repeats, Set: agent.BudgetRepeats}
			if which, _ := watched(limit, evs); which != record.LimitRepeats {
				t.Fatalf("%d equal calls did not reach the repeats limit", repeats)
			}
		})
	}
}
