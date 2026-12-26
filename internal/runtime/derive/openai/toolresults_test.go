// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// The requests below are written from OpenAI's API reference and from what Codex sends the stand-in
// test/workloads/model-stub/openai_responses.py: a stateless client re-sends the whole conversation with each turn.
const (
	userMsg    = `{"type":"message","role":"user","content":[{"type":"input_text","text":"find the orders"}]}`
	shortMsg   = `{"role":"user","content":"and then?"}`
	oldCall    = `{"type":"function_call","call_id":"call_old","name":"exec_command","arguments":"{}"}`
	oldResult  = `{"type":"function_call_output","call_id":"call_old","output":"old"}`
	callA      = `{"type":"function_call","call_id":"call_a1","name":"exec_command","arguments":"{}"}`
	callB      = `{"type":"custom_tool_call","call_id":"call_a2","name":"apply_patch","input":"*** Begin Patch"}`
	resultA    = `{"type":"function_call_output","call_id":"call_a1","output":"rows"}`
	resultB    = `{"type":"custom_tool_call_output","call_id":"call_a2","output":"Done!"}`
	reasonItem = `{"type":"reasoning","id":"rs_1","summary":[]}`
	assistant  = `{"type":"message","role":"assistant","content":[{"type":"output_text","text":"working"}]}`
)

func responsesRequest(items ...string) string {
	return `{"model":"gpt-x","store":false,"input":[` + strings.Join(items, ",") + `],"tools":[]}`
}

// TestResponsesToolResults reads the call ids the request's input reports results for: the results after the last
// call item, in wire order, whichever ids the earlier turns' results carry; and a body whose reading a server could take
// otherwise is not read at all, which the attribute stage treats as leaving every window of the run of unknown state.
func TestResponsesToolResults(t *testing.T) {
	long := strings.Repeat("x", MaxToolIDLen+1)
	for _, c := range []struct {
		name string
		body string
		want []string
		ok   bool
	}{
		{"first turn", responsesRequest(userMsg), nil, true},
		{"text input", `{"model":"m","input":"hello"}`, nil, true},
		{"empty input", `{"model":"m","input":[]}`, nil, true},
		{"the results of the last reply, not the earlier turns'", responsesRequest(userMsg, reasonItem, oldCall, oldResult, assistant, shortMsg,
			reasonItem, callA, callB, resultA, resultB), []string{"call_a1", "call_a2"}, true},
		{"a new user turn reports none of the earlier results", responsesRequest(userMsg, callA, resultA, assistant, shortMsg), nil, true},
		{"a system and a developer message start a turn too", responsesRequest(callA, resultA, `{"role":"system","content":"s"}`, callB, resultB, `{"type":"message","role":"developer","content":"d"}`), nil, true},
		{"results then calls then a user turn then a call", responsesRequest(userMsg, callA, resultA, shortMsg, callB, resultB), []string{"call_a2"}, true},
		{"interleaved calls and results", responsesRequest(userMsg, callA, resultA, callB, resultB), []string{"call_a1", "call_a2"}, true},
		{"grouped calls and results", responsesRequest(userMsg, callA, callB, resultA, resultB), []string{"call_a1", "call_a2"}, true},
		{"after one user message, call 1 then call 2", responsesRequest(userMsg, oldCall, oldResult, callA, resultA), []string{"call_old", "call_a1"}, true},
		{"an assistant message between two calls forgets nothing", responsesRequest(userMsg, callA, resultA, assistant, callB, resultB), []string{"call_a1", "call_a2"}, true},
		{"reasoning forgets nothing", responsesRequest(userMsg, callA, resultA, reasonItem, callB, resultB), []string{"call_a1", "call_a2"}, true},
		{"a repeated id is one entry, at the place of its last result", responsesRequest(userMsg, callA, resultA, resultA, resultB, resultA), []string{"call_a2", "call_a1"}, true},
		{"a role of another kind is neutral", responsesRequest(callA, resultA, `{"type":"message","role":"tool","content":"x"}`, `{"type":"message","content":"no role"}`), []string{"call_a1"}, true},
		{"role not a string", responsesRequest(userMsg, `{"type":"message","role":7}`), nil, false},
		{"role twice", responsesRequest(`{"role":"user","role":"assistant"}`), nil, false},
		{"role in another case", responsesRequest(`{"role":"assistant","Role":"user"}`), nil, false},
		{"a message between the call and its result", responsesRequest(callA, assistant, resultA), []string{"call_a1"}, true},
		{"results only (previous_response_id)", `{"model":"m","previous_response_id":"resp_1","input":[` + resultA + `,` + resultB + `]}`,
			[]string{"call_a1", "call_a2"}, true},
		{"an answer with no result yet", responsesRequest(userMsg, callA), nil, true},
		{"another output type is none and cuts nothing", responsesRequest(callA, `{"type":"local_shell_call_output","call_id":"x","output":"o"}`, resultA),
			[]string{"call_a1"}, true},
		{"a call the parser does not read forgets nothing", responsesRequest(oldCall, oldResult, `{"type":"local_shell_call","call_id":"l1","action":{}}`, resultA),
			[]string{"call_old", "call_a1"}, true},
		{"large and unrelated members skipped", `{"model":"m","tools":[{"type":"function","name":"a","parameters":{"x":1,"x":2}}],"input":[` + callA + `,` + resultA + `],"instructions":"` + strings.Repeat("i", 2000) + `"}`,
			[]string{"call_a1"}, true},
		{"no input", `{"model":"m"}`, nil, false},
		{"input null", `{"model":"m","input":null}`, nil, false},
		{"input an object", `{"model":"m","input":{"type":"message"}}`, nil, false},
		{"not an object", `[1,2]`, nil, false},
		{"cut body", `{"model":"m","input":[{"type":"function_call_output","call_id":"call_a1"`, nil, false},
		{"data after the object", `{"input":[]} {}`, nil, false},
		{"input twice", `{"input":[],"input":[` + resultA + `]}`, nil, false},
		{"input in another case", `{"Input":[` + resultA + `]}`, nil, false},
		{"item not an object", responsesRequest(callA, `null`, resultA), nil, false},
		{"item a string", responsesRequest(`"hi"`), nil, false},
		{"type twice", `{"input":[{"type":"message","type":"function_call_output","call_id":"call_a1"}]}`, nil, false},
		{"type in another case", `{"input":[{"Type":"function_call_output","call_id":"call_a1"}]}`, nil, false},
		{"type twice, one escaped", `{"input":[{"type":"function_call_output","call_id":"a","\u0074ype":"x"}]}`, nil, false},
		{"type not a string", `{"input":[{"type":7,"call_id":"call_a1"}]}`, nil, false},
		{"call_id twice", `{"input":[{"type":"function_call_output","call_id":"a","call_id":"b"}]}`, nil, false},
		{"call_id in another case", `{"input":[{"type":"function_call_output","call_id":"a","Call_Id":"b"}]}`, nil, false},
		{"result without an id", `{"input":[{"type":"function_call_output","output":"o"}]}`, nil, false},
		{"id not a string", `{"input":[{"type":"function_call_output","call_id":7}]}`, nil, false},
		{"id empty", `{"input":[{"type":"function_call_output","call_id":""}]}`, nil, false},
		{"id too long", `{"input":[{"type":"function_call_output","call_id":"` + long + `"}]}`, nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ResponsesToolResults([]byte(c.body))
			if ok != c.ok || !slices.Equal(got, c.want) {
				t.Fatalf("ResponsesToolResults = %q, %v; want %q, %v", got, ok, c.want, c.ok)
			}
		})
	}

	// A long turn after one user message: the last MaxToolCalls distinct ids are kept and the request is read.
	distinct := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"input":[` + userMsg)
		for i := range n {
			fmt.Fprintf(&b, `,{"type":"function_call_output","call_id":"call_%d"}`, i)
		}
		b.WriteString(`]}`)
		return b.String()
	}
	got, ok := ResponsesToolResults([]byte(distinct(300)))
	if !ok || len(got) != MaxToolCalls || got[0] != "call_44" || got[len(got)-1] != "call_299" {
		t.Fatalf("300 distinct results: ok %v, %d ids, first %q, last %q; want the last %d", ok, len(got), first(got), last(got), MaxToolCalls)
	}
	if got, ok := ResponsesToolResults([]byte(distinct(MaxToolCalls))); !ok || len(got) != MaxToolCalls || got[0] != "call_0" {
		t.Fatalf("exactly %d results: %d ids, ok %v", MaxToolCalls, len(got), ok)
	}
	// An id stated again is the newest: one more id then drops the oldest other one, never the one just answered
	// again (a server that uses a call id twice in one long turn).
	again := strings.TrimSuffix(distinct(MaxToolCalls), "]}") +
		`,{"type":"function_call_output","call_id":"call_0"},{"type":"function_call_output","call_id":"call_new"}]}`
	if got, ok := ResponsesToolResults([]byte(again)); !ok || len(got) != MaxToolCalls || !slices.Contains(got, "call_0") ||
		slices.Contains(got, "call_1") || got[len(got)-1] != "call_new" || got[len(got)-2] != "call_0" {
		t.Fatalf("an id stated again and one more: ok %v, %d ids, first %q, last two %q; want call_0 kept, call_1 dropped",
			ok, len(got), first(got), got[max(0, len(got)-2):])
	}
	// A history of repeats stays small, and one that outgrows the bound before a new user turn still reads.
	old := strings.Repeat(oldCall+","+oldResult+",", MaxToolCalls+10)
	if got, ok := ResponsesToolResults([]byte(`{"input":[` + old + callA + `,` + resultA + `]}`)); !ok || !slices.Equal(got, []string{"call_old", "call_a1"}) {
		t.Fatalf("a long history of one id: %q, %v", got, ok)
	}
}

func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func last(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[len(s)-1]
}

// TestParserToolResultsReadsModelTurnsAlone: only a Responses turn whose body capture kept whole and decoded is read;
// any other request is not read, and says so.
func TestParserToolResultsReadsModelTurnsAlone(t *testing.T) {
	body := []byte(responsesRequest(callA, resultA))
	p := New()
	for _, c := range []struct {
		name string
		req  derive.Message
		ok   bool
	}{
		{"responses turn", derive.Message{Method: "POST", Path: "/v1/responses", Body: body}, true},
		{"with a query", derive.Message{Method: "POST", Path: "/v1/responses?x=1", Body: body}, true},
		{"cut", derive.Message{Method: "POST", Path: "/v1/responses", Body: body, Truncated: true}, false},
		{"coded", derive.Message{Method: "POST", Path: "/v1/responses", Body: body, ContentEncoding: "zstd"}, false},
		{"decoded", derive.Message{Method: "POST", Path: "/v1/responses", Body: body, ContentEncoding: "zstd", Decoded: true}, true},
		{"a GET", derive.Message{Method: "GET", Path: "/v1/responses", Body: body}, false},
		{"another path", derive.Message{Method: "POST", Path: "/v1/embeddings", Body: body}, false},
		{"a prefixed path", derive.Message{Method: "POST", Path: "/openai/v1/responses", Body: body}, true},
		{"the root", derive.Message{Method: "POST", Path: "/", Body: body}, false},
	} {
		ids, ok := p.ToolResults(&c.req)
		if ok != c.ok || (ok && !slices.Equal(ids, []string{"call_a1"})) {
			t.Errorf("%s: ToolResults = %q, %v; want ok %v", c.name, ids, ok, c.ok)
		}
	}
	if _, ok := p.ToolResults(nil); ok {
		t.Error("a nil request was read")
	}
}

// refResponsesResults is what a plain decode of the same bytes says a Responses request reports: the distinct ids of the
// result items after the last message of the user, the system or the developer, the last MaxToolCalls of them. It is
// written without the reader's helpers.
func refResponsesResults(body []byte) ([]string, bool) {
	var req struct {
		Input any `json:"input"`
	}
	if json.Unmarshal(body, &req) != nil {
		return nil, false
	}
	items, _ := req.Input.([]any)
	var ids []string
	for _, v := range items {
		it, _ := v.(map[string]any)
		typ, hasType := it["type"].(string)
		role, _ := it["role"].(string)
		switch {
		case (!hasType || typ == "message") && (role == "user" || role == "system" || role == "developer"):
			ids = nil
		case typ == itemFunctionCallOutput || typ == itemCustomToolCallOutput:
			id, ok := it["call_id"].(string)
			if !ok {
				continue
			}
			if at := slices.Index(ids, id); at >= 0 {
				ids = slices.Delete(ids, at, at+1) // stated again: it moves to the end
			}
			ids = append(ids, id)
			if len(ids) > MaxToolCalls {
				ids = ids[1:]
			}
		}
	}
	return ids, req.Input != nil
}

// FuzzResponsesToolResults: the reader never panics; what it returns is no ids beside an unread body, at most
// MaxToolCalls non-empty ids within the bound; and what it accepts is what a plain decode of the same bytes finds.
func FuzzResponsesToolResults(f *testing.F) {
	for _, s := range []string{
		responsesRequest(userMsg, callA, callB, resultA, resultB), responsesRequest(oldCall, oldResult, callA, resultA, shortMsg),
		`{"input":"x"}`, `{"input":[{"type":"function_call_output","call_id":"a","call_id":"b"}]}`, `{"input":null}`, `{"input":[null]}`, `{}`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		ids, ok := ResponsesToolResults(body)
		if !ok {
			if ids != nil {
				t.Fatalf("unread body returned ids %q", ids)
			}
			return
		}
		if len(ids) > MaxToolCalls {
			t.Fatalf("%d ids", len(ids))
		}
		for _, id := range ids {
			if id == "" || len(id) > MaxToolIDLen {
				t.Fatalf("id %q", id)
			}
		}
		if want, wok := refResponsesResults(body); !wok || !slices.Equal(ids, want) {
			t.Fatalf("read %q; a plain decode of the same bytes says %q (%v)", ids, want, wok)
		}
	})
}

const (
	chatUser   = `{"role":"user","content":"find the orders"}`
	chatAsk1   = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_c1","type":"function","function":{"name":"db_query","arguments":"{}"}}]}`
	chatTool1  = `{"role":"tool","tool_call_id":"call_c1","content":"rows"}`
	chatAsk2   = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_c2","type":"function","function":{"name":"db_query","arguments":"{}"}},{"id":"call_c3","type":"function","function":{"name":"write_file","arguments":"{}"}}]}`
	chatTool2  = `{"role":"tool","tool_call_id":"call_c2","content":"rows"}`
	chatTool3  = `{"role":"tool","tool_call_id":"call_c3","content":[{"type":"text","text":"ok"}]}`
	chatSystem = `{"role":"system","content":"be brief"}`
)

func chatRequestBody(msgs ...string) string {
	return `{"model":"gpt-x","stream":true,"messages":[` + strings.Join(msgs, ",") + `]}`
}

// TestChatToolResults reads the tool_call_id of each tool message after the last assistant message, in wire order.
func TestChatToolResults(t *testing.T) {
	long := strings.Repeat("x", MaxToolIDLen+1)
	for _, c := range []struct {
		name string
		body string
		want []string
		ok   bool
	}{
		{"first turn", chatRequestBody(chatSystem, chatUser), nil, true},
		{"the last reply's results only", chatRequestBody(chatSystem, chatUser, chatAsk1, chatTool1, chatAsk2, chatTool2, chatTool3),
			[]string{"call_c2", "call_c3"}, true},
		{"a user message after the results", chatRequestBody(chatUser, chatAsk2, chatTool2, chatTool3, chatUser), []string{"call_c2", "call_c3"}, true},
		{"an answer with no result yet", chatRequestBody(chatUser, chatAsk1), nil, true},
		{"the deprecated function role is none", chatRequestBody(chatUser, chatAsk1, `{"role":"function","name":"f","content":"x"}`), nil, true},
		{"other members skipped, repeated or not", `{"messages":[{"role":"tool","tool_call_id":"a","content":"x","content":"y","extra":{"k":1,"k":2}}],"tools":[{"a":1,"a":2}]}`,
			[]string{"a"}, true},
		{"no messages", `{"model":"m"}`, nil, false},
		{"messages null", `{"messages":null}`, nil, false},
		{"messages not an array", `{"messages":{}}`, nil, false},
		{"not an object", `[1]`, nil, false},
		{"cut body", `{"messages":[{"role":"tool","tool_call_id":"a"`, nil, false},
		{"data after the object", `{"messages":[]} 1`, nil, false},
		{"messages twice", `{"messages":[],"messages":[]}`, nil, false},
		{"messages in another case", `{"Messages":[{"role":"tool","tool_call_id":"a"}]}`, nil, false},
		{"message not an object", chatRequestBody(chatUser, `null`), nil, false},
		{"message with no role", chatRequestBody(`{"content":"x"}`), nil, false},
		{"role not a string", chatRequestBody(`{"role":1}`), nil, false},
		{"role twice", chatRequestBody(`{"role":"user","role":"tool","tool_call_id":"a"}`), nil, false},
		{"role in another case", chatRequestBody(`{"Role":"tool","role":"user","tool_call_id":"a"}`), nil, false},
		{"tool_call_id twice", chatRequestBody(`{"role":"tool","tool_call_id":"a","tool_call_id":"b"}`), nil, false},
		{"tool_call_id in another case", chatRequestBody(`{"role":"tool","tool_call_id":"a","Tool_Call_Id":"b"}`), nil, false},
		{"tool message without an id", chatRequestBody(`{"role":"tool","content":"x"}`), nil, false},
		{"id not a string", chatRequestBody(`{"role":"tool","tool_call_id":7}`), nil, false},
		{"id too long", chatRequestBody(`{"role":"tool","tool_call_id":"` + long + `"}`), nil, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, ok := ChatToolResults([]byte(c.body))
			if ok != c.ok || !slices.Equal(got, c.want) {
				t.Fatalf("ChatToolResults = %q, %v; want %q, %v", got, ok, c.want, c.ok)
			}
		})
	}
	tools := func(n int) string {
		return `{"messages":[` + strings.Repeat(`{"role":"tool","tool_call_id":"c"},`, n-1) + `{"role":"tool","tool_call_id":"c"}]}`
	}
	if got, ok := ChatToolResults([]byte(tools(MaxToolCalls))); !ok || len(got) != MaxToolCalls {
		t.Fatalf("a request reporting exactly %d results: %d ids, ok %v", MaxToolCalls, len(got), ok)
	}
	if got, ok := ChatToolResults([]byte(tools(MaxToolCalls + 1))); ok || got != nil {
		t.Fatalf("a request reporting more than %d results was read: %d ids", MaxToolCalls, len(got))
	}
	old := strings.Repeat(chatAsk1+","+chatTool1+",", MaxToolCalls+10)
	if got, ok := ChatToolResults([]byte(`{"messages":[` + old + chatAsk2 + `,` + chatTool2 + `]}`)); !ok || !slices.Equal(got, []string{"call_c2"}) {
		t.Fatalf("a long history: %q, %v", got, ok)
	}
}

// TestParserToolResultsReadsChatTurns: a chat completions turn is read the same way, and only a POST to that path.
func TestParserToolResultsReadsChatTurns(t *testing.T) {
	body := []byte(chatRequestBody(chatUser, chatAsk1, chatTool1))
	p := New()
	for _, c := range []struct {
		name string
		req  derive.Message
		ok   bool
	}{
		{"chat turn", derive.Message{Method: "POST", Path: "/v1/chat/completions", Body: body}, true},
		{"cut", derive.Message{Method: "POST", Path: "/v1/chat/completions", Body: body, Truncated: true}, false},
		{"coded", derive.Message{Method: "POST", Path: "/v1/chat/completions", Body: body, ContentEncoding: "gzip"}, false},
		{"a GET", derive.Message{Method: "GET", Path: "/v1/chat/completions", Body: body}, false},
		{"a gateway prefix", derive.Message{Method: "POST", Path: "/openai/v1/chat/completions", Body: body}, true},
		{"embeddings", derive.Message{Method: "POST", Path: "/v1/embeddings", Body: body}, false},
	} {
		ids, ok := p.ToolResults(&c.req)
		if ok != c.ok || (ok && !slices.Equal(ids, []string{"call_c1"})) {
			t.Errorf("%s: ToolResults = %q, %v; want ok %v", c.name, ids, ok, c.ok)
		}
	}
}

// refChatResults is what a plain decode of the same bytes says a chat request reports.
func refChatResults(body []byte) ([]string, bool) {
	var req struct {
		Messages []map[string]any `json:"messages"`
	}
	if json.Unmarshal(body, &req) != nil || req.Messages == nil {
		return nil, false
	}
	var ids []string
	for _, m := range req.Messages {
		switch role, _ := m["role"].(string); role {
		case "assistant":
			ids = nil
		case "tool":
			if id, ok := m["tool_call_id"].(string); ok {
				ids = append(ids, id)
			}
		}
	}
	return ids, true
}

// FuzzChatToolResults: the reader never panics; what it returns is no ids beside an unread body, at most MaxToolCalls
// non-empty ids within the bound; and what it accepts is what a plain decode of the same bytes finds.
func FuzzChatToolResults(f *testing.F) {
	for _, s := range []string{
		chatRequestBody(chatUser, chatAsk1, chatTool1, chatAsk2, chatTool2, chatTool3), chatRequestBody(chatUser),
		`{"messages":[{"role":"tool","tool_call_id":"a","tool_call_id":"b"}]}`, `{"messages":null}`, `{"messages":[null]}`, `{}`, ``,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		ids, ok := ChatToolResults(body)
		if !ok {
			if ids != nil {
				t.Fatalf("unread body returned ids %q", ids)
			}
			return
		}
		if len(ids) > MaxToolCalls {
			t.Fatalf("%d ids", len(ids))
		}
		for _, id := range ids {
			if id == "" || len(id) > MaxToolIDLen {
				t.Fatalf("id %q", id)
			}
		}
		if want, wok := refChatResults(body); !wok || !slices.Equal(ids, want) {
			t.Fatalf("read %q; a plain decode of the same bytes says %q (%v)", ids, want, wok)
		}
	})
}
