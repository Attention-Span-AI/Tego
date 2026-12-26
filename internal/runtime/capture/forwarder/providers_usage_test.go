// SPDX-License-Identifier: AGPL-3.0-only

package forwarder

import (
	"encoding/binary"
	"hash/crc32"
	"net/http"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/anthropic"
	"github.com/attention-span-ai/tego/internal/runtime/derive/bedrock"
	"github.com/attention-span-ai/tego/internal/runtime/derive/cohere"
	"github.com/attention-span-ai/tego/internal/runtime/derive/gemini"
	"github.com/attention-span-ai/tego/internal/runtime/derive/ollama"
	"github.com/attention-span-ai/tego/internal/runtime/derive/openai"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The other providers' API styles through the listener (ADR 0037, amendment of 2026-12-21): for each, a whole answer is
// counted and a token budget ends the run at the limit it crosses, a streamed answer is counted, an error answer is not
// reported, and a shape no parser reads is reported unmetered, which ends a budgeted run at that answer.

func allProvidersDeriver() *derive.Dispatcher {
	return derive.NewDispatcher([]derive.Parser{anthropic.New(), openai.New(), openai.NewAzure(), openai.NewMistral(),
		gemini.New(), bedrock.New(), ollama.New(), cohere.New()})
}

// typedHandler answers every request with status, content type and body.
func typedHandler(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = r.Body.Read(make([]byte, 1))
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}
}

// eventStreamMessage is one AWS event-stream message, written as the format states it.
func eventStreamMessage(eventType, payload string) string {
	var h []byte
	for _, kv := range [][2]string{{":event-type", eventType}, {":content-type", "application/json"}, {":message-type", "event"}} {
		h = append(h, byte(len(kv[0])))
		h = append(h, kv[0]...)
		h = append(h, 7)
		h = binary.BigEndian.AppendUint16(h, uint16(len(kv[1])))
		h = append(h, kv[1]...)
	}
	b := binary.BigEndian.AppendUint32(nil, uint32(12+len(h)+len(payload)+4))
	b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
	b = binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b))
	b = append(append(b, h...), payload...)
	return string(binary.BigEndian.AppendUint32(b, crc32.ChecksumIEEE(b)))
}

type apiCase struct {
	name, provider, path, request string
	contentType, whole            string
	// stream is a streamed answer of the same usage, in the content type streamType.
	streamType, stream string
	// streamPath is the path of the streamed form where it differs from path.
	streamPath string
	// in and out are the counters of either answer.
	in, out int
}

var apiCases = []apiCase{
	{
		name: "gemini", provider: "gemini", path: "/v1beta/models/gemini-x:generateContent", request: `{"contents":[]}`,
		contentType: "application/json",
		whole:       `{"candidates":[],"usageMetadata":{"promptTokenCount":100,"candidatesTokenCount":20,"thoughtsTokenCount":10,"totalTokenCount":130},"modelVersion":"gemini-x"}`,
		streamType:  "text/event-stream", streamPath: "/v1beta/models/gemini-x:streamGenerateContent?alt=sse",
		stream: "data: {\"usageMetadata\":{\"promptTokenCount\":100,\"totalTokenCount\":100}}\n\n" +
			"data: {\"usageMetadata\":{\"promptTokenCount\":100,\"candidatesTokenCount\":20,\"thoughtsTokenCount\":10,\"totalTokenCount\":130}}\n\n",
		in: 100, out: 30,
	},
	{
		name: "bedrock", provider: "bedrock", path: "/model/anthropic.claude-x/converse", request: `{"messages":[]}`,
		contentType: "application/json",
		whole:       `{"output":{"message":{"role":"assistant","content":[{"text":"ok"}]}},"stopReason":"end_turn","usage":{"inputTokens":100,"outputTokens":30,"totalTokens":130}}`,
		streamType:  "application/vnd.amazon.eventstream", streamPath: "/model/anthropic.claude-x/converse-stream",
		stream: eventStreamMessage("messageStart", `{"role":"assistant"}`) +
			eventStreamMessage("metadata", `{"usage":{"inputTokens":100,"outputTokens":30,"totalTokens":130}}`),
		in: 100, out: 30,
	},
	{
		name: "ollama", provider: "ollama", path: "/api/chat", request: `{"model":"m","messages":[]}`,
		contentType: "application/json",
		whole:       `{"model":"m","message":{"role":"assistant","content":"ok"},"done":true,"prompt_eval_count":100,"eval_count":30}`,
		streamType:  "application/x-ndjson",
		stream: `{"model":"m","message":{"content":"o"},"done":false}` + "\n" +
			`{"model":"m","message":{"content":""},"done":true,"prompt_eval_count":100,"eval_count":30}` + "\n",
		in: 100, out: 30,
	},
	{
		name: "cohere", provider: "cohere", path: "/v2/chat", request: `{"model":"command-x","messages":[]}`,
		contentType: "application/json",
		whole:       `{"id":"x","finish_reason":"COMPLETE","message":{"role":"assistant"},"usage":{"billed_units":{"input_tokens":100,"output_tokens":30}}}`,
		streamType:  "text/event-stream",
		stream: "event: message-start\ndata: {\"id\":\"x\",\"type\":\"message-start\"}\n\n" +
			"event: message-end\ndata: {\"type\":\"message-end\",\"delta\":{\"finish_reason\":\"COMPLETE\",\"usage\":{\"billed_units\":{\"input_tokens\":100,\"output_tokens\":30}}}}\n\n",
		in: 100, out: 30,
	},
	{
		// Both places state counts and neither is larger in both directions: the budget meets the larger of each.
		name: "cohere, billed units beside tokens", provider: "cohere", path: "/v2/chat", request: `{"model":"command-x","messages":[]}`,
		contentType: "application/json",
		whole:       `{"id":"x","finish_reason":"COMPLETE","message":{"role":"assistant"},"usage":{"billed_units":{"input_tokens":40,"output_tokens":30},"tokens":{"input_tokens":100,"output_tokens":12}}}`,
		streamType:  "text/event-stream",
		stream: "event: message-start\ndata: {\"id\":\"x\",\"type\":\"message-start\"}\n\n" +
			"event: message-end\ndata: {\"type\":\"message-end\",\"delta\":{\"finish_reason\":\"COMPLETE\",\"usage\":{\"billed_units\":{\"input_tokens\":40,\"output_tokens\":30},\"tokens\":{\"input_tokens\":100,\"output_tokens\":12}}}}\n\n",
		in: 100, out: 30,
	},
	{
		name: "azure", provider: "azure", path: "/openai/deployments/d1/chat/completions?api-version=2024-10-21", request: `{"messages":[]}`,
		contentType: "application/json",
		whole:       `{"id":"c","model":"gpt-x","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":30}}`,
		streamType:  "text/event-stream",
		stream: "data: {\"id\":\"c\",\"model\":\"gpt-x\",\"choices\":[{\"delta\":{\"content\":\"o\"}}],\"usage\":null}\n\n" +
			"data: {\"id\":\"c\",\"model\":\"gpt-x\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30}}\n\ndata: [DONE]\n\n",
		in: 100, out: 30,
	},
	{
		name: "mistral", provider: "mistral", path: "/v1/chat/completions", request: `{"model":"m","messages":[]}`,
		contentType: "application/json",
		whole:       `{"id":"c","model":"m","choices":[],"usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}`,
		streamType:  "text/event-stream",
		stream: "data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[{\"delta\":{\"content\":\"o\"}}]}\n\n" +
			"data: {\"id\":\"c\",\"model\":\"m\",\"choices\":[],\"usage\":{\"prompt_tokens\":100,\"completion_tokens\":30}}\n\ndata: [DONE]\n\n",
		in: 100, out: 30,
	},
}

func (c apiCase) harness(t *testing.T, status int, contentType, body string) (*harness, *meteredSink) {
	h := newProviderHarness(t, c.provider, typedHandler(status, contentType, body), Options{Deriver: allProvidersDeriver()})
	return h, meter(h)
}

func (c apiCase) post(h *harness) {
	drain(h.post(c.path, []byte(c.request), http.Header{"Content-Type": {"application/json"}}))
}

func (c apiCase) postStream(h *harness) {
	path := c.path
	if c.streamPath != "" {
		path = c.streamPath
	}
	drain(h.post(path, []byte(c.request), http.Header{"Content-Type": {"application/json"}}))
}

// Each answer is 130 tokens, so a 300-token budget is crossed by the third, whole or streamed.
func TestOtherProvidersAreCountedAndTheBudgetEndsTheRunAtTheLimit(t *testing.T) {
	for _, c := range apiCases {
		for _, shape := range []string{"whole", "stream"} {
			t.Run(c.name+" "+shape, func(t *testing.T) {
				ct, body := c.contentType, c.whole
				if shape == "stream" {
					ct, body = c.streamType, c.stream
				}
				h, m := c.harness(t, 200, ct, body)
				for i := 0; i < 3; i++ {
					if shape == "stream" {
						c.postStream(h)
					} else {
						c.post(h)
					}
				}
				evs := h.sink.waitFor(t, record.KindSSLResponse, 3)
				p := payloadOf[record.SSLResponsePayload](t, evs[0])
				if p.Usage == nil || p.Usage.Input != c.in || p.Usage.Output != c.out {
					t.Fatalf("ssl_response usage = %+v, want %d in %d out", p.Usage, c.in, c.out)
				}
				if got := m.reported(); len(got) != 0 {
					t.Fatalf("an answer that stated its usage was reported unmetered: %q", got)
				}
				w := limits.NewWatcher(agent.ResolvedLimits{Tokens: 300, Set: agent.BudgetTokens}, nil, nil, cgroup.Cgroup{}, &r2clock{mono: 1}, &r2sink{})
				for _, ev := range h.sink.all() {
					w.Observe(ev)
				}
				if _, ok := w.Tripped(); !ok || w.Snapshot().Tokens() != 390 {
					t.Fatalf("watcher: tripped=%v tokens=%d, want tripped at 390", ok, w.Snapshot().Tokens())
				}
			})
		}
	}
}

// An error answer spent nothing and is not reported; an answer of a shape the parser does not read, on a path it does, is
// reported unmetered, which is the line that ends a run with a token or cost budget with [budget-uncounted]'s reason.
func TestOtherProvidersErrorAnswersAreFreeAndUnknownShapesAreUnmetered(t *testing.T) {
	for _, c := range apiCases {
		t.Run(c.name, func(t *testing.T) {
			h, m := c.harness(t, 429, "application/json", `{"error":{"message":"slow down"}}`)
			c.post(h)
			h.sink.waitFor(t, record.KindSSLResponse, 1)
			if got := m.reported(); len(got) != 0 {
				t.Fatalf("an error answer was reported unmetered: %q", got)
			}
			h, m = c.harness(t, 200, "application/json", `{"unexpected":true}`)
			c.post(h)
			h.sink.waitFor(t, record.KindSSLResponse, 1)
			if got := waitReported(t, m, 1); len(got) != 1 || !strings.Contains(got[0], "usage unreadable") {
				t.Fatalf("an answer of an unknown shape: reported %q", got)
			}
		})
	}
}

// A stream cut short by the capture cap is a prefix, whose usage may be an earlier count: reported unmetered, never counted.
func TestOtherProvidersStreamCutByTheCaptureCapIsUnmetered(t *testing.T) {
	filler := strings.Repeat("data: {\"usageMetadata\":{\"promptTokenCount\":1,\"totalTokenCount\":1}}\n\n", 2000)
	h := newProviderHarness(t, "gemini", sseHandler(filler), Options{MaxBody: 16 << 10, Deriver: allProvidersDeriver()})
	m := meter(h)
	drain(h.post("/v1beta/models/g:streamGenerateContent?alt=sse", []byte(`{}`), nil))
	h.sink.waitFor(t, record.KindSSLResponse, 1)
	if got := waitReported(t, m, 1); len(got) != 1 || !strings.Contains(got[0], "answer cut off") {
		t.Fatalf("reported %q", got)
	}
}
