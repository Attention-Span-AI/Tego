// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"errors"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The two ends of a Responses stream that are not response.completed, with the event shapes of the API reference's
// streaming-events page (developers.openai.com/api/reference/resources/responses/streaming-events, read 2026-12-24):
// each holds the whole response object, whose usage is null in the page's examples and may state the counts.
func endedEvent(typ, usage string) string {
	return `{"type":"` + typ + `","sequence_number":1,"response":{"id":"resp_1","object":"response","status":"` +
		strings.TrimPrefix(typ, "response.") + `","model":"gpt-x","output":[],"usage":` + usage + `}}`
}

func sseBody(frames ...string) string {
	var b strings.Builder
	for _, f := range frames {
		b.WriteString("data: " + f + "\n\n")
	}
	return b.String()
}

func TestAResponsesAnswerThatEndsIncompleteOrFailedIsCounted(t *testing.T) {
	const usage = `{"input_tokens":50,"input_tokens_details":{"cached_tokens":20},"output_tokens":9}`
	for _, typ := range []string{"response.incomplete", "response.failed"} {
		f, err := parse(t, ResponsesPath, `{"model":"gpt-x","input":"hi"}`,
			answer(200, "text/event-stream", sseBody(endedEvent(typ, usage))))
		if err != nil || !sameUsage(f.Usage, record.Usage{Input: 30, Output: 9, CacheRead: 20}) || f.ResponseID != "resp_1" {
			t.Errorf("%s: usage %+v id %q err %v, want the counts the event states", typ, f.Usage, f.ResponseID, err)
		}
		// Two ends of one response are two usage reports.
		body := sseBody(endedEvent(typ, usage), endedEvent("response.completed", usage))
		if f, err := parse(t, ResponsesPath, `{"model":"gpt-x"}`, answer(200, "text/event-stream", body)); !errors.Is(err, ErrSchema) || f.Usage != nil {
			t.Errorf("%s then response.completed: usage %+v err %v, want unreadable", typ, f.Usage, err)
		}
	}
}

// An end that states no usage (the reference's own examples) is charged the most its request can have cost, and says
// so; a request that does not bound it stays unreadable, as before.
func TestAResponsesEndWithoutUsageIsChargedItsRequestsBound(t *testing.T) {
	const req = `{"model":"gpt-x","input":"hi","max_output_tokens":400,"stream":true}`
	for _, typ := range []string{"response.incomplete", "response.failed"} {
		resp := answer(200, "text/event-stream", sseBody(endedEvent(typ, "null")))
		f, err := parse(t, ResponsesPath, req, resp)
		want := record.Usage{Input: len(req), Output: 400, InputBound: true, OutputBound: true}
		if err != nil || !sameUsage(f.Usage, want) {
			t.Errorf("%s: usage %+v err %v, want %+v", typ, f.Usage, err, want)
		}
		if f, err := parse(t, ResponsesPath, `{"model":"gpt-x","input":"hi"}`, resp); !errors.Is(err, ErrSchema) || f.Usage != nil {
			t.Errorf("%s, no maximum: usage %+v err %v, want unreadable", typ, f.Usage, err)
		}
	}
	// response.completed without usage is a server that breaks the reference, not an answer to estimate.
	resp := answer(200, "text/event-stream", sseBody(endedEvent("response.completed", "null")))
	if f, err := parse(t, ResponsesPath, req, resp); !errors.Is(err, ErrSchema) || f.Usage != nil {
		t.Errorf("response.completed without usage: usage %+v err %v, want unreadable", f.Usage, err)
	}
}

const (
	cutChat      = "data: " + `{"id":"c1","object":"chat.completion.chunk","model":"gpt-x-2026","choices":[{"index":0,"delta":{"content":"he"}}]}` + "\n\n" + `data: {"id":"c1","cho`
	cutResponses = "data: " + `{"type":"response.created","response":{"id":"resp_1","model":"gpt-x-2026","usage":null}}` + "\n\n" +
		"data: " + `{"type":"response.output_text.delta","delta":"he"}` + "\n\n" + "data: {\"type\":\"response.out"
)

func cutAnswer(body string) *derive.Message {
	resp := answer(200, "text/event-stream", body)
	resp.Truncated = true
	return resp
}

// A stream that ends before its usage is charged the request's bytes as input and the maximum it states as output, both
// marked as bounds. The answer's model and id are read from the frames that arrived.
func TestACutStreamIsChargedItsRequestsBound(t *testing.T) {
	for name, tc := range map[string]struct {
		path, req, body string
		output          int
		id              string
	}{
		"chat, max_completion_tokens": {ChatCompletionsPath,
			`{"model":"gpt-x","stream":true,"max_completion_tokens":300,"messages":[{"role":"user","content":"hi"}]}`, cutChat, 300, "c1"},
		"chat, max_tokens": {ChatCompletionsPath,
			`{"model":"gpt-x","stream":true,"max_tokens":200,"stream_options":{"include_usage":true},"messages":[{"role":"system","content":[{"type":"text","text":"s"}]},{"role":"user","content":"hi"}]}`, cutChat, 200, "c1"},
		"chat, both maxima: the larger": {ChatCompletionsPath,
			`{"model":"gpt-x","stream":true,"max_tokens":900,"max_completion_tokens":200,"messages":[]}`, cutChat, 900, "c1"},
		"chat, three choices": {ChatCompletionsPath,
			`{"model":"gpt-x","stream":true,"n":3,"max_tokens":100,"messages":[]}`, cutChat, 300, "c1"},
		"chat, a history with tool calls": {ChatCompletionsPath,
			`{"model":"gpt-x","stream":true,"max_tokens":10,"previous_response_id":null,"tools":[{"type":"function","function":{"name":"f","parameters":{}}}],"messages":[` +
				`{"role":"assistant","content":null,"tool_calls":[{"id":"a","type":"function","function":{"name":"f","arguments":"{}"}}]},` +
				`{"role":"tool","tool_call_id":"a","content":"out"}]}`, cutChat, 10, "c1"},
		"responses, a string input": {ResponsesPath,
			`{"model":"gpt-x","stream":true,"max_output_tokens":500,"instructions":"be brief","input":"hi"}`, cutResponses, 500, "resp_1"},
		"responses, items": {ResponsesPath,
			`{"model":"gpt-x","stream":true,"max_output_tokens":64,"store":false,"tools":[{"type":"function","name":"f","parameters":{}},{"type":"custom","name":"g"}],"input":[` +
				`{"role":"developer","content":"d"},{"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]},` +
				`{"type":"function_call","call_id":"a","name":"f","arguments":"{}"},{"type":"function_call_output","call_id":"a","output":"o"},` +
				`{"type":"custom_tool_call","call_id":"b","name":"g","input":"x"},{"type":"custom_tool_call_output","call_id":"b","output":[{"type":"input_text","text":"o"}]}]}`, cutResponses, 64, "resp_1"},
		"nothing of the body had arrived": {ResponsesPath,
			`{"model":"gpt-x","stream":true,"max_output_tokens":20,"input":"hi"}`, "", 20, ""},
	} {
		f, err := parse(t, tc.path, tc.req, cutAnswer(tc.body))
		want := record.Usage{Input: len(tc.req), Output: tc.output, InputBound: true, OutputBound: true}
		model := "gpt-x-2026"
		if tc.body == "" {
			model = "gpt-x"
		}
		if err != nil || !sameUsage(f.Usage, want) || f.Model != model || f.ResponseID != tc.id || !f.Stream {
			t.Errorf("%s: usage %+v model %q id %q err %v, want %+v", name, f.Usage, f.Model, f.ResponseID, err, want)
			continue
		}
		// The answer was not read whole, and the record says so.
		if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
			t.Errorf("%s: decisions %+v, want the one unparsed marker", name, f.Decisions)
		}
	}
}

// What the request's bytes cannot bound stays unreadable, which ends a budgeted run: no maximum, content the server
// holds or computes, a member nobody here knows, a maximum spelled or stated so that which one is read is not certain.
func TestACutStreamWhoseRequestDoesNotBoundItStaysUnreadable(t *testing.T) {
	chat := func(members string) string { return `{"model":"gpt-x","stream":true,` + members + `}` }
	chatMax := func(members string) string { return chat(`"max_tokens":50,` + members) }
	respMax := func(members string) string { return chat(`"max_output_tokens":50,` + members) }
	for name, tc := range map[string]struct{ path, req string }{
		"chat, no maximum":              {ChatCompletionsPath, chat(`"messages":[]`)},
		"responses, no maximum":         {ResponsesPath, chat(`"input":"hi"`)},
		"responses, a null maximum":     {ResponsesPath, chat(`"max_output_tokens":null,"input":"hi"`)},
		"chat maximum on responses":     {ResponsesPath, chat(`"max_tokens":5,"input":"hi"`)},
		"zero":                          {ChatCompletionsPath, chat(`"max_tokens":0,"messages":[]`)},
		"a string":                      {ChatCompletionsPath, chat(`"max_tokens":"9","messages":[]`)},
		"a fraction":                    {ChatCompletionsPath, chat(`"max_tokens":9.5,"messages":[]`)},
		"past any answer":               {ChatCompletionsPath, chat(`"max_tokens":99999999999,"messages":[]`)},
		"one of two unreadable":         {ChatCompletionsPath, chat(`"max_tokens":5,"max_completion_tokens":-1,"messages":[]`)},
		"stated twice":                  {ChatCompletionsPath, chat(`"max_tokens":5,"max_tokens":50000,"messages":[]`)},
		"another case beside it":        {ChatCompletionsPath, chatMax(`"Max_Tokens":50000,"messages":[]`)},
		"n is not a count":              {ChatCompletionsPath, chatMax(`"n":-2,"messages":[]`)},
		"n past the bound":              {ChatCompletionsPath, chatMax(`"n":100000,"messages":[]`)},
		"a stored response":             {ResponsesPath, respMax(`"previous_response_id":"resp_0","input":"hi"`)},
		"a stored conversation":         {ResponsesPath, respMax(`"conversation":"conv_1","input":"hi"`)},
		"a prompt template":             {ResponsesPath, respMax(`"prompt":{"id":"pmpt_1"}`)},
		"an item by reference":          {ResponsesPath, respMax(`"input":[{"type":"item_reference","id":"msg_1"}]`)},
		"an item with no content":       {ResponsesPath, respMax(`"input":[{"id":"msg_1"}]`)},
		"reasoning":                     {ResponsesPath, respMax(`"input":[{"type":"reasoning","encrypted_content":"abc","summary":[]}]`)},
		"an image":                      {ResponsesPath, respMax(`"input":[{"role":"user","content":[{"type":"input_image","image_url":"https://example.invalid/a.png"}]}]`)},
		"a file as a call's output":     {ResponsesPath, respMax(`"input":[{"type":"function_call_output","call_id":"a","output":[{"type":"input_file","file_id":"f"}]}]`)},
		"a chat image":                  {ChatCompletionsPath, chatMax(`"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,AA"}}]}]`)},
		"an earlier audio answer":       {ChatCompletionsPath, chatMax(`"messages":[{"role":"assistant","audio":{"id":"audio_1"}}]`)},
		"a web search tool":             {ResponsesPath, respMax(`"tools":[{"type":"web_search"}],"input":"hi"`)},
		"a remote tool server":          {ResponsesPath, respMax(`"tools":[{"type":"mcp","server_url":"https://example.invalid"}],"input":"hi"`)},
		"chat web search":               {ChatCompletionsPath, chatMax(`"web_search_options":{},"messages":[]`)},
		"a predicted output":            {ChatCompletionsPath, chatMax(`"prediction":{"type":"content","content":"x"},"messages":[]`)},
		"a member nobody here knows":    {ChatCompletionsPath, chatMax(`"plugins":[{"id":"web"}],"messages":[]`)},
		"not an object":                 {ChatCompletionsPath, `[1]`},
		"two objects":                   {ChatCompletionsPath, chatMax(`"messages":[]`) + `{}`},
		"a request cut short of an end": {ChatCompletionsPath, `{"model":"gpt-x","max_tokens":5,"messages":[`},
	} {
		f, err := parse(t, tc.path, tc.req, cutAnswer(cutChat))
		if !errors.Is(err, derive.ErrSchema) || f.Usage != nil || noteOf(err) != derive.NoteAnswerCutOff {
			t.Errorf("%s: usage %+v err %v, want unreadable and cut off", name, f.Usage, err)
		}
	}
	// A request capture kept as a prefix, or could not decode, bounds nothing.
	const req = `{"model":"gpt-x","stream":true,"max_tokens":5,"messages":[]}`
	for name, change := range map[string]func(*derive.Message){
		"a prefix":    func(m *derive.Message) { m.Truncated = true },
		"not decoded": func(m *derive.Message) { m.ContentEncoding, m.Decoded = "zstd", false },
	} {
		r := request(ChatCompletionsPath, req)
		change(r)
		if f, err := New().Parse(r, cutAnswer(cutChat)); !errors.Is(err, derive.ErrSchema) || f.Usage != nil {
			t.Errorf("request %s: usage %+v err %v, want unreadable", name, f.Usage, err)
		}
	}
	// An answer that is not a stream is not estimated: it is the server's whole answer or it is nothing.
	whole := answer(200, "application/json", `{"id":"c","choi`)
	whole.Truncated = true
	if f, err := parse(t, ChatCompletionsPath, req, whole); !errors.Is(err, derive.ErrSchema) || f.Usage != nil {
		t.Errorf("a cut whole answer: usage %+v err %v, want unreadable", f.Usage, err)
	}
}

// A count the part that arrived states above the request's bound is what was spent, or more: it is charged.
func TestACutStreamThatStatedMoreThanTheBoundIsChargedWhatItStated(t *testing.T) {
	const req = `{"model":"gpt-x","stream":true,"max_tokens":5,"messages":[]}`
	body := sseBody(`{"id":"c","choices":[{"delta":{"content":"o"}}],"usage":{"prompt_tokens":7000,"completion_tokens":900}}`)
	f, err := parse(t, ChatCompletionsPath, req, cutAnswer(body))
	want := record.Usage{Input: 7000, Output: 900, InputBound: true, OutputBound: true}
	if err != nil || !sameUsage(f.Usage, want) {
		t.Fatalf("usage %+v err %v, want %+v", f.Usage, err, want)
	}
}

// The stated maximum is what a server that applies it can have produced. One that applies only max_tokens, sent
// max_completion_tokens (or the other way round), produces more, and the frames that arrived show it: every byte of
// text, reasoning and tool arguments in them is charged where that is more than the maximum (a byte is no fewer than a
// token).
func TestACutStreamThatDeliveredMoreThanItsMaximumIsChargedWhatItDelivered(t *testing.T) {
	const chatReq = `{"model":"gpt-x","stream":true,"max_completion_tokens":1,"messages":[]}`
	const respReq = `{"model":"gpt-x","stream":true,"max_output_tokens":1,"input":"hi"}`
	const word = "abcdefghij" // 10 bytes
	long := strings.Repeat(word, 10)
	chunks := func(delta string, n int) []string {
		frames := make([]string, n)
		for i := range frames {
			frames[i] = `{"id":"c","object":"chat.completion.chunk","obfuscation":"xxxxxxxxxxxxxxxx","choices":[{"index":0,"delta":` + delta + `}]}`
		}
		return frames
	}
	const stop = `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}`
	event := func(typ, rest string) string { return `{"type":"` + typ + `",` + rest + `}` }
	for name, tc := range map[string]struct {
		path, req string
		frames    []string
		// delivered is the bytes generated; over is what else a count of the frames' strings may hold (ids, kinds).
		delivered, over int
	}{
		"chat content, the role repeated in every chunk": {ChatCompletionsPath, chatReq,
			append(chunks(`{"role":"assistant","content":"`+word+`"}`, 5000), stop), 50000, 0},
		"chat reasoning_content": {ChatCompletionsPath, chatReq, chunks(`{"reasoning_content":"`+word+`","content":null}`, 100), 1000, 0},
		"chat reasoning":         {ChatCompletionsPath, chatReq, chunks(`{"reasoning":"`+word+`"}`, 100), 1000, 0},
		"chat refusal":           {ChatCompletionsPath, chatReq, chunks(`{"refusal":"`+word+`"}`, 100), 1000, 0},
		"chat, a whole message in a choice": {ChatCompletionsPath, chatReq,
			[]string{`{"id":"c","choices":[{"index":0,"message":{"role":"assistant","content":"` + long + `"}}]}`}, 100, 0},
		"chat, two choices": {ChatCompletionsPath, chatReq, []string{`{"id":"c","choices":[{"index":0,"delta":{"content":"` + long +
			`"}},{"index":1,"delta":{"content":"` + long + `"}}]}`}, 200, 0},
		"chat tool arguments": {ChatCompletionsPath, chatReq, []string{`{"id":"c","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read","arguments":"` +
			long + `"}}]}}]}`, `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`}, 104, 16},
		"responses text, reasoning and refusal deltas": {ResponsesPath, respReq, []string{
			event("response.output_text.delta", `"output_index":0,"delta":"`+long+`","obfuscation":"xxxxxxxx"`),
			event("response.reasoning_summary_text.delta", `"output_index":1,"delta":"`+long+`"`),
			event("response.reasoning_text.delta", `"output_index":1,"delta":"`+long+`"`),
			event("response.refusal.delta", `"output_index":2,"delta":"`+long+`"`),
		}, 400, 0},
		"responses argument deltas and their finished item, counted once": {ResponsesPath, respReq, []string{
			event("response.function_call_arguments.delta", `"output_index":0,"delta":"`+long+`"`),
			event("response.output_item.done", `"output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"read","arguments":"`+long+`"}`),
		}, 100, 40},
		"responses, a finished item with no delta": {ResponsesPath, respReq, []string{
			event("response.output_item.done", `"output_index":0,"item":{"type":"message","role":"assistant","content":[{"type":"output_text","text":"`+long+
				`","logprobs":[{"token":"`+long+`"}]}]}`),
		}, 100, 0},
		"responses, only the closing event holds the text": {ResponsesPath, respReq, []string{
			event("response.incomplete", `"response":{"id":"resp_1","model":"gpt-x","usage":null,"output":[{"type":"message","content":[{"type":"output_text","text":"`+long+`"}]}]}`),
		}, 100, 0},
	} {
		resp := cutAnswer(sseBody(tc.frames...))
		resp.Truncated = !strings.HasPrefix(name, "responses, only the closing")
		f, err := parse(t, tc.path, tc.req, resp)
		if err != nil || f.Usage == nil || !f.Usage.OutputBound || f.Usage.Output < tc.delivered || f.Usage.Output > tc.delivered+tc.over {
			t.Errorf("%s: usage %+v err %v, want an output of %d to %d", name, f.Usage, err, tc.delivered, tc.delivered+tc.over)
		}
	}
}

// A cut stream's tool calls count toward limits.repeats where they can be told whole, so cancelling after a call is
// read is no way past it. Where a call may not be whole, or cannot be read, the answer stays unreadable.
func TestACutStreamCountsItsWholeToolCalls(t *testing.T) {
	const chatReq = `{"model":"gpt-x","stream":true,"max_tokens":50,"messages":[]}`
	const respReq = `{"model":"gpt-x","stream":true,"max_output_tokens":50,"input":"hi"}`
	const (
		piece  = `{"id":"c","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read","arguments":"{}"}}]}}]}`
		finish = `{"id":"c","choices":[{"index":0,"delta":{},"finish_reason":"tool_calls"}]}`
		added  = `{"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"read","arguments":""}}`
		done   = `{"type":"response.output_item.done","output_index":0,"item":{"type":"function_call","call_id":"call_1","name":"read","arguments":"{}"}}`
	)
	for name, tc := range map[string]struct{ path, req, body string }{
		"chat, finished":      {ChatCompletionsPath, chatReq, sseBody(piece, finish)},
		"responses, finished": {ResponsesPath, respReq, sseBody(added, done)},
	} {
		f, err := parse(t, tc.path, tc.req, cutAnswer(tc.body))
		if err != nil || f.Usage == nil || len(f.Decisions) != 2 || f.Decisions[0].Tool != "read" ||
			f.Decisions[0].ToolUseID != "call_1" || f.Decisions[0].InputHash == "" || !f.Decisions[1].Unparsed {
			t.Errorf("%s: usage %+v decisions %+v err %v, want the call and the unparsed marker", name, f.Usage, f.Decisions, err)
		}
	}
	for name, tc := range map[string]struct{ path, req, body string }{
		"chat, a call that may go on": {ChatCompletionsPath, chatReq, sseBody(piece)},
		// Calls are read from the first choice: another choice's end says nothing of them.
		"chat, only another choice finished": {ChatCompletionsPath, `{"model":"gpt-x","stream":true,"n":2,"max_tokens":50,"messages":[]}`,
			sseBody(piece, `{"id":"c","choices":[{"index":1,"delta":{},"finish_reason":"stop"}]}`)},
		"responses, a call not finished": {ResponsesPath, respReq, sseBody(added)},
		"responses, a call not read": {ResponsesPath, respReq,
			sseBody(`{"type":"response.output_item.done","item":{"type":"local_shell_call","call_id":"x"}}`)},
		"a frame that is no object": {ChatCompletionsPath, chatReq, "data: nonsense\n\n"},
	} {
		if f, err := parse(t, tc.path, tc.req, cutAnswer(tc.body)); !errors.Is(err, derive.ErrSchema) || f.Usage != nil {
			t.Errorf("%s: usage %+v err %v, want unreadable", name, f.Usage, err)
		}
	}
}

// A request for a dearer tier is priced at the table's upper bound under a cost budget.
func TestACutStreamOfADearerTierIsMarkedModified(t *testing.T) {
	for tier, want := range map[string]bool{`"priority"`: true, `"scale"`: true, `"default"`: false, `"auto"`: false, `"flex"`: false, `null`: false} {
		req := `{"model":"gpt-x","max_tokens":5,"service_tier":` + tier + `,"messages":[]}`
		f, err := parse(t, ChatCompletionsPath, req, cutAnswer(cutChat))
		if err != nil || f.Usage == nil || f.Usage.Modified != want {
			t.Errorf("service_tier %s: usage %+v err %v, want modified %v", tier, f.Usage, err, want)
		}
	}
}
