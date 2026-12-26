// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The bodies below are written from OpenAI's API reference. They are not recorded provider answers.

const chatUsageJSON = `"usage":{"prompt_tokens":120,"completion_tokens":30}`

// chatSpec is one call of a chat completion: the id, the function, and the arguments text.
type chatSpec struct{ id, name, args string }

var (
	chatQuery = chatSpec{"call_c1", "db_query", `{"sql":"select count(*) from orders"}`}
	chatWrite = chatSpec{"call_c2", "write_file", `{"path":"out.txt","body":"line one\nline \"two\""}`}
)

func (c chatSpec) json() string {
	return fmt.Sprintf(`{"id":%q,"type":"function","function":{"name":%q,"arguments":%s}}`, c.id, c.name, jsonString(c.args))
}

func chatWholeAnswer(calls ...chatSpec) string {
	var tc []string
	for _, c := range calls {
		tc = append(tc, c.json())
	}
	msg := `{"role":"assistant","content":null`
	if len(tc) > 0 {
		msg += `,"tool_calls":[` + strings.Join(tc, ",") + `]`
	}
	return `{"id":"chatcmpl-1","object":"chat.completion","model":"gpt-x","choices":[{"index":0,"message":` + msg + `},"finish_reason":"tool_calls"}],` +
		chatUsageJSON + `}`
}

func chatChunk(delta string) string {
	return "data: " + `{"id":"chatcmpl-1","object":"chat.completion.chunk","model":"gpt-x","choices":[{"index":0,"delta":` + delta + `}],"usage":null}` + "\n\n"
}

// chatStreamAnswer streams the calls as the API does: a chunk per call that names it, then its arguments in three
// pieces, the calls' pieces interleaved, then the finish chunk and the usage chunk stream_options.include_usage adds.
func chatStreamAnswer(calls ...chatSpec) string {
	var b strings.Builder
	b.WriteString(chatChunk(`{"role":"assistant","content":null}`))
	pieces := make([][]string, len(calls))
	for i, c := range calls {
		b.WriteString(chatChunk(fmt.Sprintf(`{"tool_calls":[{"index":%d,"id":%q,"type":"function","function":{"name":%q,"arguments":""}}]}`, i, c.id, c.name)))
		n := len(c.args)
		pieces[i] = []string{c.args[:n/3], c.args[n/3 : 2*n/3], c.args[2*n/3:]}
	}
	for k := range 3 {
		for i := range calls {
			b.WriteString(chatChunk(fmt.Sprintf(`{"tool_calls":[{"index":%d,"function":{"arguments":%s}}]}`, i, jsonString(pieces[i][k]))))
		}
	}
	b.WriteString("data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}],"usage":null}` + "\n\n")
	b.WriteString("data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[],` + chatUsageJSON + `}` + "\n\n")
	b.WriteString("data: [DONE]\n\n")
	return b.String()
}

func parseChatAnswer(t *testing.T, resp *derive.Message) derive.Facts {
	t.Helper()
	f, err := New().Parse(request(ChatCompletionsPath, chatReq), resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !sameUsage(f.Usage, record.Usage{Input: 120, Output: 30}) {
		t.Fatalf("usage = %+v: reading the calls must not change what is counted", f.Usage)
	}
	return f
}

var wantChatCalls = []derive.Decision{
	{ToolUseID: "call_c1", Tool: "db_query", InputHash: sum(chatQuery.args)},
	{ToolUseID: "call_c2", Tool: "write_file", InputHash: sum(chatWrite.args)},
}

// A tool call of a chat completion is a decision with the call's id, the function's name and the hash of its arguments
// text; the same answer streamed, with its calls' arguments in pieces and interleaved by index, gives the same decisions.
func TestChatToolCallsAreDecisionsWholeAndStreamed(t *testing.T) {
	for _, c := range []struct {
		name string
		resp *derive.Message
	}{
		{"whole", answer(200, "application/json", chatWholeAnswer(chatQuery, chatWrite))},
		{"streamed", answer(200, "text/event-stream", chatStreamAnswer(chatQuery, chatWrite))},
		{"streamed, CRLF", answer(200, "text/event-stream", strings.ReplaceAll(chatStreamAnswer(chatQuery, chatWrite), "\n", "\r\n"))},
	} {
		t.Run(c.name, func(t *testing.T) {
			if f := parseChatAnswer(t, c.resp); !reflect.DeepEqual(f.Decisions, wantChatCalls) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, wantChatCalls)
			}
		})
	}
}

func TestChatAnswerWithoutCallsHasNoDecision(t *testing.T) {
	for _, body := range []string{
		chatWholeAnswer(),
		`{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","content":"hi","tool_calls":null}}],` + chatUsageJSON + `}`,
		`{"id":"c","model":"m","choices":[],` + chatUsageJSON + `}`,
		`{"id":"c","model":"m",` + chatUsageJSON + `}`,
	} {
		if f := parseChatAnswer(t, answer(200, "application/json", body)); len(f.Decisions) != 0 {
			t.Fatalf("decisions %+v from %s", f.Decisions, body)
		}
	}
	if f := parseChatAnswer(t, answer(200, "text/event-stream", chatStreamAnswer())); len(f.Decisions) != 0 {
		t.Fatalf("decisions %+v from a stream of text", f.Decisions)
	}
}

// What cannot be read for its calls keeps its usage and records one unparsed decision.
func TestChatAnswerNotReadForCallsIsOneUnparsedDecision(t *testing.T) {
	long := strings.Repeat("x", MaxToolIDLen+1)
	wrap := func(calls string) string {
		return `{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","tool_calls":[` + calls + `]}}],` + chatUsageJSON + `}`
	}
	var many []string
	for i := range MaxToolCalls + 1 {
		many = append(many, fmt.Sprintf(`{"id":"c%d","type":"function","function":{"name":"t","arguments":"{}"}}`, i))
	}
	wholes := map[string]string{
		"no id":                    wrap(`{"type":"function","function":{"name":"t","arguments":"{}"}}`),
		"id too long":              wrap(`{"id":"` + long + `","type":"function","function":{"name":"t","arguments":"{}"}}`),
		"no name":                  wrap(`{"id":"c","type":"function","function":{"arguments":"{}"}}`),
		"no arguments":             wrap(`{"id":"c","type":"function","function":{"name":"t"}}`),
		"arguments an object":      wrap(`{"id":"c","type":"function","function":{"name":"t","arguments":{}}}`),
		"no function":              wrap(`{"id":"c","type":"function"}`),
		"a custom call":            wrap(`{"id":"c","type":"custom","custom":{"name":"t","input":"x"}}`),
		"id twice":                 wrap(`{"id":"a","id":"b","type":"function","function":{"name":"t","arguments":"{}"}}`),
		"name in another case":     wrap(`{"id":"c","type":"function","function":{"name":"t","Name":"u","arguments":"{}"}}`),
		"a call that is no object": wrap(`7`),
		"the deprecated form":      `{"id":"c","model":"m","choices":[{"index":0,"message":{"role":"assistant","function_call":{"name":"t","arguments":"{}"}}}],` + chatUsageJSON + `}`,
		"too many calls":           wrap(strings.Join(many, ",")),
		"two choices that call": `{"id":"c","model":"m","choices":[` +
			`{"index":0,"message":{"tool_calls":[` + chatQuery.json() + `]}},{"index":1,"message":{"tool_calls":[` + chatWrite.json() + `]}}],` + chatUsageJSON + `}`,
		"choices twice": `{"id":"c","model":"m","choices":[],"choices":[],` + chatUsageJSON + `}`,
	}
	for name, body := range wholes {
		t.Run("whole/"+name, func(t *testing.T) {
			f := parseChatAnswer(t, answer(200, "application/json", body))
			if want := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}; !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("decisions = %+v, want one unparsed", f.Decisions)
			}
		})
	}

	head := chatChunk(`{"tool_calls":[{"index":0,"id":"c1","type":"function","function":{"name":"t","arguments":""}}]}`)
	tail := "data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[],` + chatUsageJSON + `}` + "\n\ndata: [DONE]\n\n"
	piece := func(s string) string { return chatChunk(`{"tool_calls":[` + s + `]}`) }
	streams := map[string]string{
		"a call that never names itself":    piece(`{"index":0,"function":{"arguments":"{}"}}`) + tail,
		"a call that names no function":     piece(`{"index":0,"id":"c1"}`) + tail,
		"the id changes":                    head + piece(`{"index":0,"id":"c2","function":{"arguments":"{}"}}`) + tail,
		"the name changes":                  head + piece(`{"index":0,"function":{"name":"u","arguments":"{}"}}`) + tail,
		"a piece with no index":             head + piece(`{"function":{"arguments":"{}"}}`) + tail,
		"an index past the bound":           head + piece(fmt.Sprintf(`{"index":%d,"id":"z","function":{"name":"t","arguments":""}}`, MaxToolCalls)) + tail,
		"a negative index":                  head + piece(`{"index":-1,"id":"z","function":{"name":"t"}}`) + tail,
		"a piece of arguments not a string": head + piece(`{"index":0,"function":{"arguments":7}}`) + tail,
		"a custom call":                     head + piece(`{"index":1,"id":"c3","type":"custom","custom":{"name":"t"}}`) + tail,
		"the deprecated form":               chatChunk(`{"function_call":{"name":"t","arguments":"{}"}}`) + tail,
		"two choices that call": head + "data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[{"index":1,"delta":{"tool_calls":[{"index":0,"id":"c9","function":{"name":"t","arguments":""}}]}}],"usage":null}` +
			"\n\n" + tail,
		"choices twice": "data: " + `{"choices":[],"choices":[]}` + "\n\n" + tail,
	}
	for name, body := range streams {
		t.Run("stream/"+name, func(t *testing.T) {
			f := parseChatAnswer(t, answer(200, "text/event-stream", body))
			if want := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}; !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("decisions = %+v, want one unparsed", f.Decisions)
			}
		})
	}
}

// A server that repeats the id and the name on every chunk, and sends the type and the id as null on later ones, is read.
func TestChatStreamToleratesRepeatedNamesAndNulls(t *testing.T) {
	body := chatChunk(`{"tool_calls":[{"index":0,"id":"call_c1","type":"function","function":{"name":"db_query","arguments":"{\"sql\":"}}]}`) +
		chatChunk(`{"tool_calls":[{"index":0,"id":"call_c1","type":null,"function":{"name":"db_query","arguments":"\"x\"}"}}]}`) +
		chatChunk(`{"tool_calls":[{"index":0,"id":null,"type":null,"function":{"name":null,"arguments":null}}]}`) +
		"data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[],` + chatUsageJSON + `}` + "\n\ndata: [DONE]\n\n"
	f := parseChatAnswer(t, answer(200, "text/event-stream", body))
	want := []derive.Decision{{ToolUseID: "call_c1", Tool: "db_query", InputHash: sum(`{"sql":"x"}`)}}
	if !reflect.DeepEqual(f.Decisions, want) {
		t.Fatalf("decisions = %+v, want %+v", f.Decisions, want)
	}
}

// Calls are read from the first choice only (index 0, or no index): a client acts on it. A call in any other choice makes
// the answer unread, whether or not the first choice calls, since which choice the agent ran is not known.
func TestChatCallsAreReadFromTheFirstChoiceOnly(t *testing.T) {
	text := func(i int) string {
		return fmt.Sprintf(`{"index":%d,"message":{"role":"assistant","content":"hi"}}`, i)
	}
	calling := func(i int, c chatSpec) string {
		return fmt.Sprintf(`{"index":%d,"message":{"role":"assistant","tool_calls":[%s]}}`, i, c.json())
	}
	wrap := func(choices ...string) string {
		return `{"id":"c","model":"m","choices":[` + strings.Join(choices, ",") + `],` + chatUsageJSON + `}`
	}
	unread := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	for _, c := range []struct {
		name string
		body string
		want []derive.Decision
	}{
		{"first calls, second text", wrap(calling(0, chatQuery), text(1)), wantChatCalls[:1]},
		{"a choice with no index is the first", wrap(`{"message":{"tool_calls":[`+chatQuery.json()+`]}}`, text(1)), wantChatCalls[:1]},
		{"first text, second calls", wrap(text(0), calling(1, chatWrite)), unread},
		{"first calls, second calls", wrap(calling(0, chatQuery), calling(1, chatWrite)), unread},
		{"the calling choice written first, with index 1", wrap(calling(1, chatWrite), text(0)), unread},
		{"a text choice with index 1 before the first", wrap(text(1), calling(0, chatQuery)), wantChatCalls[:1]},
		{"a choice index that is no number", wrap(`{"index":"a","message":{}}`), unread},
	} {
		t.Run("whole/"+c.name, func(t *testing.T) {
			if f := parseChatAnswer(t, answer(200, "application/json", c.body)); !reflect.DeepEqual(f.Decisions, c.want) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, c.want)
			}
		})
	}
	piece := func(choice int, body string) string {
		return "data: " + fmt.Sprintf(`{"id":"chatcmpl-1","model":"gpt-x","choices":[{"index":%d,"delta":%s}],"usage":null}`, choice, body) + "\n\n"
	}
	tail := "data: " + `{"id":"chatcmpl-1","model":"gpt-x","choices":[],` + chatUsageJSON + `}` + "\n\ndata: [DONE]\n\n"
	head := func(choice int) string {
		return piece(choice, `{"tool_calls":[{"index":0,"id":"call_c1","type":"function","function":{"name":"db_query","arguments":"{}"}}]}`)
	}
	for _, c := range []struct {
		name string
		body string
		want []derive.Decision
	}{
		{"first choice calls", head(0) + piece(1, `{"content":"hi"}`) + tail, []derive.Decision{{ToolUseID: "call_c1", Tool: "db_query", InputHash: sum("{}")}}},
		{"only the second choice calls", piece(0, `{"content":"hi"}`) + head(1) + tail, unread},
		{"both choices call", head(0) + head(1) + tail, unread},
	} {
		t.Run("stream/"+c.name, func(t *testing.T) {
			if f := parseChatAnswer(t, answer(200, "text/event-stream", c.body)); !reflect.DeepEqual(f.Decisions, c.want) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, c.want)
			}
		})
	}
}
