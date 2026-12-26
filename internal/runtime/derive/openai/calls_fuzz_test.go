// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// refCall is a call as a plain decode of the answer reads it, written independently of the parser: encoding/json
// into generic maps, names matched case-sensitively.
type refCall struct{ id, name, hash string }

func refItemCall(item any) (refCall, bool) {
	m, _ := item.(map[string]any)
	typ, _ := m["type"].(string)
	argKey := map[string]string{itemFunctionCall: "arguments", itemCustomToolCall: "input"}[typ]
	if argKey == "" {
		return refCall{}, false
	}
	id, ok1 := m["call_id"].(string)
	name, ok2 := m["name"].(string)
	args, ok3 := m[argKey].(string)
	if !ok1 || !ok2 || !ok3 {
		return refCall{}, false
	}
	return refCall{id, name, sum(args)}, true
}

func refOutputCalls(output any) []refCall {
	var out []refCall
	list, _ := output.([]any)
	for _, it := range list {
		if c, ok := refItemCall(it); ok {
			out = append(out, c)
		}
	}
	return out
}

// refFrame is one frame of an event stream as a plain decode reads it: its event name and its data as one JSON object.
type refFrame struct {
	event string
	obj   map[string]any
}

var refLineEnd = regexp.MustCompile(`\r\n|\r|\n`)

// refFrames splits a stream into the frames whose data is one JSON object, the data lines of a frame joined by newlines.
func refFrames(body []byte) []refFrame {
	var out []refFrame
	var name string
	var data []string
	frame := func() {
		payload, event := data, name
		name, data = "", nil
		var obj map[string]any
		if payload != nil && json.Unmarshal([]byte(strings.TrimSpace(strings.Join(payload, "\n"))), &obj) == nil {
			out = append(out, refFrame{event, obj})
		}
	}
	for _, line := range refLineEnd.Split(strings.TrimPrefix(string(body), "\xef\xbb\xbf"), -1) {
		switch field, value, _ := strings.Cut(line, ":"); {
		case line == "":
			frame()
		case strings.HasPrefix(line, ":"):
		case field == "event":
			name = strings.TrimPrefix(value, " ")
		case field == "data":
			data = append(data, strings.TrimPrefix(value, " "))
		}
	}
	frame()
	return out
}

// refResponsesCalls is what a plain reading of the same bytes says the calls are: a whole answer's output array, or a
// stream's finished items (else the completed response's output).
func refResponsesCalls(body []byte, stream bool) []refCall {
	if !stream {
		var obj map[string]any
		if json.Unmarshal(body, &obj) != nil {
			return nil
		}
		return refOutputCalls(obj["output"])
	}
	var done, completed []refCall
	for _, f := range refFrames(body) {
		typ, ok := f.obj["type"].(string)
		if !ok {
			typ = f.event
		}
		switch typ {
		case eventItemDone:
			if c, ok := refItemCall(f.obj["item"]); ok {
				done = append(done, c)
			}
		case EventResponseCompleted:
			if resp, ok := f.obj["response"].(map[string]any); ok {
				completed = refOutputCalls(resp["output"])
			}
		}
	}
	if len(done) > 0 {
		return done
	}
	return completed
}

// refChatCalls is the same for a chat completion: the tool_calls of the message of the first choice (index 0 or none), or,
// for a stream, the pieces of its delta put together by the call's index (the id and the name of the last piece that
// states them, the arguments in order). otherCalls says some other choice carries a call, which the reader must not accept.
func refChatCalls(body []byte, stream bool) (out []refCall, otherCalls bool) {
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	first := func(m map[string]any) bool {
		i, has := m["index"]
		return !has || i == float64(0)
	}
	if !stream {
		var obj struct {
			Choices []struct {
				Index   *float64 `json:"index"`
				Message struct {
					ToolCalls []struct {
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
		}
		if json.Unmarshal(body, &obj) != nil {
			return nil, false
		}
		for _, c := range obj.Choices {
			if c.Index != nil && *c.Index != 0 {
				otherCalls = otherCalls || len(c.Message.ToolCalls) > 0
				continue
			}
			for _, tc := range c.Message.ToolCalls {
				out = append(out, refCall{tc.ID, tc.Function.Name, sum(tc.Function.Arguments)})
			}
		}
		return out, otherCalls
	}
	type part struct{ id, name, args string }
	parts := map[int]*part{}
	for _, f := range refFrames(body) {
		choices, _ := f.obj["choices"].([]any)
		for _, ch := range choices {
			choice, _ := ch.(map[string]any)
			delta, _ := choice["delta"].(map[string]any)
			pieces, _ := delta["tool_calls"].([]any)
			if !first(choice) {
				otherCalls = otherCalls || len(pieces) > 0
				continue
			}
			for _, pc := range pieces {
				m, _ := pc.(map[string]any)
				i, _ := m["index"].(float64)
				p := parts[int(i)]
				if p == nil {
					p = &part{}
					parts[int(i)] = p
				}
				fn, _ := m["function"].(map[string]any)
				if id := str(m, "id"); id != "" {
					p.id = id
				}
				if name := str(fn, "name"); name != "" {
					p.name = name
				}
				p.args += str(fn, "arguments")
			}
		}
	}
	idx := make([]int, 0, len(parts))
	for i := range parts {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	for _, i := range idx {
		out = append(out, refCall{parts[i].id, parts[i].name, sum(parts[i].args)})
	}
	return out, otherCalls
}

// checkDecisions holds what every reading of a model's tool calls keeps: at most MaxToolCalls decisions or the one
// unparsed marker alone, every id and name within its bound and no empty, a sha256 hash, and the calls a plain
// decode of the same bytes finds, in order.
func checkDecisions(t *testing.T, path string, body []byte, stream bool, ds []derive.Decision) {
	t.Helper()
	if len(ds) == 1 && ds[0].Unparsed {
		if ds[0] != (derive.Decision{Unparsed: true, Why: derive.WhySchema}) {
			t.Fatalf("%s: unparsed marker %+v", path, ds[0])
		}
		return
	}
	if len(ds) > MaxToolCalls {
		t.Fatalf("%s: %d decisions", path, len(ds))
	}
	var got []refCall
	for _, d := range ds {
		if d.Unparsed || d.Text || d.ToolUseID == "" || len(d.ToolUseID) > MaxToolIDLen || d.Tool == "" ||
			len(d.Tool) > MaxToolNameLen || len(d.InputHash) != 64 {
			t.Fatalf("%s: decision %+v is not a plain tool call", path, d)
		}
		got = append(got, refCall{d.ToolUseID, d.Tool, d.InputHash})
	}
	var want []refCall
	if path == ResponsesPath {
		want = refResponsesCalls(body, stream)
	} else {
		var other bool
		if want, other = refChatCalls(body, stream); other {
			t.Fatalf("%s: accepted an answer whose choice other than the first carries a call", path)
		}
	}
	// A call stated twice is one decision; one id naming two different calls is an answer the reader does not accept.
	var distinct []refCall
	for _, c := range want {
		i := slices.IndexFunc(distinct, func(d refCall) bool { return d.id == c.id })
		switch {
		case i < 0:
			distinct = append(distinct, c)
		case distinct[i] != c:
			t.Fatalf("%s: accepted an answer in which call id %q names two different calls", path, c.id)
		}
	}
	want = distinct
	if len(got) != len(want) {
		t.Fatalf("%s: %d decisions, a plain decode finds %d calls", path, len(got), len(want))
	}
	for i := range got {
		if got[i] != want[i] {
			t.Fatalf("%s: call %d is %+v, a plain decode says %+v", path, i, got[i], want[i])
		}
	}
}

func callSeeds(f *testing.F, extra ...string) {
	for _, s := range append(extra, []string{
		wholeAnswer(fcShell, ctcPatch, msgDone),
		streamAnswer(false, fcShell, ctcPatch),
		streamAnswer(true, fcShell),
		wholeAnswer(`{"type":"function_call","call_id":"c","name":"t","arguments":"{}"}`, `{"type":"local_shell_call","call_id":"d"}`),
		`{"output":[{"type":"function_call","call_id":"a","call_id":"b","name":"t","arguments":""}]}`,
		"event: response.output_item.done\ndata: {\"output_index\":0,\"item\":{\"type\":\"function_call\",\"call_id\":\"c\",\"name\":\"t\",\"arguments\":\"\"}}\n\n",
		`{"output":null}`, `{"output":7}`, `{"output":[null]}`, `{}`, ``,
	}...) {
		f.Add([]byte(s), false)
		f.Add([]byte(s), true)
	}
}

// FuzzChatToolCalls reads any bytes as a chat completion, whole and as a stream, for its tool calls, held to the same
// properties.
func FuzzChatToolCalls(f *testing.F) {
	callSeeds(f, chatWholeAnswer(chatQuery, chatWrite), chatStreamAnswer(chatQuery, chatWrite), chatStreamAnswer(chatQuery),
		`{"choices":[{"message":{"tool_calls":[{"id":"a","function":{"name":"n","arguments":"x"}}]}}]}`,
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"n\"}}]}}]}\n\n",
		`{"choices":[{"message":{"tool_calls":[{"id":"a","id":"b"}]}}]}`)
	f.Fuzz(func(t *testing.T, body []byte, sse bool) {
		req := &derive.Message{Method: "POST", Path: ChatCompletionsPath, Body: []byte(`{"model":"m"}`), Header: http.Header{}, Decoded: true}
		resp := &derive.Message{Status: 200, Body: body, Header: http.Header{}, Decoded: true, SSE: sse, WireSSE: true}
		facts, err := New().Parse(req, resp)
		checkFacts(t, ChatCompletionsPath, body, sse, false, facts, err)
		if err == nil {
			checkDecisions(t, ChatCompletionsPath, body, sse || isStream(false, "", body), facts.Decisions)
		}
	})
}

// FuzzResponsesToolCalls reads any bytes as a Responses answer, whole and as a stream, for its tool calls: it never
// panics, and what it accepts is what a plain decode of the same bytes finds.
func FuzzResponsesToolCalls(f *testing.F) {
	callSeeds(f)
	f.Fuzz(func(t *testing.T, body []byte, sse bool) {
		req := &derive.Message{Method: "POST", Path: ResponsesPath, Body: []byte(`{"model":"m"}`), Header: http.Header{}, Decoded: true}
		resp := &derive.Message{Status: 200, Body: body, Header: http.Header{}, Decoded: true, SSE: sse, WireSSE: true}
		facts, err := New().Parse(req, resp)
		checkFacts(t, ResponsesPath, body, sse, false, facts, err)
		if err == nil {
			checkDecisions(t, ResponsesPath, body, sse || isStream(false, "", body), facts.Decisions)
		}
	})
}

// BenchmarkResponsesCalls shows what reading the calls of an answer allocates when most of the answer is a member that is
// no call (a 4 MiB message beside one call). What it keeps is the calls alone, at most MaxToolCalls of an id, a name and a
// hash; B/op is the decoder's own buffers, which grow with the largest single member, not with the number of members.
func BenchmarkResponsesCalls(b *testing.B) {
	big := strings.Repeat("y", 4<<20)
	body := []byte(wholeAnswer(`{"type":"message","content":"`+big+`"}`, fcShell))
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		if calls, ok := responsesCalls(body); !ok || len(calls) != 1 {
			b.Fatalf("calls %+v, ok %v", calls, ok)
		}
	}
}
