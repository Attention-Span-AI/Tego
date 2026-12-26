// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The bodies below are written from OpenAI's API reference and from the shape the stand-in
// test/workloads/model-stub/openai_responses.py answers Codex with. They are not recorded provider answers: what a
// real provider sends is owed to the guest row that runs a real client.

const usageJSON = `"usage":{"input_tokens":120,"output_tokens":30,"input_tokens_details":{"cached_tokens":0}}`

const (
	shellArgs = `{"cmd":"cat notes.txt","yield_time_ms":30000}`
	patchText = "*** Begin Patch\n*** Add File: held/report.txt\n+first report\n*** End Patch\n"
)

var (
	// fcShell is a function_call item as the stand-in writes it: arguments is a string holding JSON.
	fcShell = `{"id":"fc_1","type":"function_call","status":"completed","call_id":"call_a1","name":"exec_command","arguments":` +
		jsonString(shellArgs) + `}`
	ctcPatch = `{"id":"ctc_1","type":"custom_tool_call","status":"completed","call_id":"call_a2","name":"apply_patch","input":` +
		jsonString(patchText) + `}`
	msgDone = `{"id":"msg_1","type":"message","status":"completed","role":"assistant","content":[{"type":"output_text","text":"ok","annotations":[]}]}`
	reasons = `{"id":"rs_1","type":"reasoning","summary":[]}`
	webCall = `{"id":"ws_1","type":"web_search_call","status":"completed"}`
)

func jsonString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func sum(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func wholeAnswer(items ...string) string {
	return `{"id":"resp_1","object":"response","status":"completed","model":"gpt-x","output":[` + strings.Join(items, ",") +
		`],` + usageJSON + `}`
}

// sseEvent is one frame of a Responses stream.
func sseEvent(typ, data string) string { return "event: " + typ + "\ndata: " + data + "\n\n" }

// streamAnswer is the stream of the items: each is announced with its arguments empty, its arguments come in two
// deltas, and it is finished whole; the completed response repeats them unless emptyOutput is set (the ChatGPT
// backend Codex can use leaves it empty).
func streamAnswer(emptyOutput bool, items ...string) string {
	var b strings.Builder
	b.WriteString(sseEvent("response.created", `{"type":"response.created","response":{"id":"resp_1","status":"in_progress","output":[],"usage":null}}`))
	for i, it := range items {
		b.WriteString(sseEvent(eventItemAdded, fmt.Sprintf(`{"type":%q,"output_index":%d,"item":%s}`, eventItemAdded, i, blankArguments(it))))
		b.WriteString(sseEvent("response.function_call_arguments.delta", fmt.Sprintf(`{"type":"response.function_call_arguments.delta","output_index":%d,"delta":"{\"cm"}`, i)))
		b.WriteString(sseEvent(eventItemDone, fmt.Sprintf(`{"type":%q,"output_index":%d,"item":%s}`, eventItemDone, i, it)))
	}
	out := strings.Join(items, ",")
	if emptyOutput {
		out = ""
	}
	b.WriteString(sseEvent(EventResponseCompleted, `{"type":"response.completed","response":{"id":"resp_1","model":"gpt-x","status":"completed","output":[`+
		out+`],`+usageJSON+`}}`))
	return b.String()
}

// blankArguments is an item as its added event shows it: arguments and input not yet written.
func blankArguments(item string) string {
	if !strings.Contains(item, `"call_id"`) {
		return item
	}
	item = strings.Replace(item, jsonString(shellArgs), `""`, 1)
	return strings.Replace(item, jsonString(patchText), `""`, 1)
}

func parseResponses(t *testing.T, resp *derive.Message) derive.Facts {
	t.Helper()
	f, err := New().Parse(request(ResponsesPath, `{"model":"gpt-x","input":"hi"}`), resp)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !sameUsage(f.Usage, record.Usage{Input: 120, Output: 30}) {
		t.Fatalf("usage = %+v: reading the calls must not change what is counted", f.Usage)
	}
	return f
}

var wantCalls = []derive.Decision{
	{ToolUseID: "call_a1", Tool: "exec_command", InputHash: sum(shellArgs)},
	{ToolUseID: "call_a2", Tool: "apply_patch", InputHash: sum(patchText)},
}

// A function_call is a decision with the call's id, the tool and the hash of the arguments text; a custom tool call
// the same with its input; items that call nothing the agent runs (a message, reasoning, a provider's own web search)
// are none. The same answer streamed gives the same decisions, whether or not the completed response repeats the output.
func TestResponsesToolCallsAreDecisionsWholeAndStreamed(t *testing.T) {
	items := []string{reasons, fcShell, msgDone, webCall, ctcPatch}
	for _, c := range []struct {
		name string
		resp *derive.Message
	}{
		{"whole", answer(200, "application/json", wholeAnswer(items...))},
		{"streamed", answer(200, "text/event-stream", streamAnswer(false, items...))},
		{"streamed, completed output empty", answer(200, "text/event-stream", streamAnswer(true, items...))},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := parseResponses(t, c.resp)
			if !reflect.DeepEqual(f.Decisions, wantCalls) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, wantCalls)
			}
		})
	}
}

// An answer with no tool call has no decision, and neither has an error answer.
func TestResponsesAnswerWithoutCallsHasNoDecision(t *testing.T) {
	for _, body := range []string{wholeAnswer(msgDone), wholeAnswer(), strings.Replace(wholeAnswer(), `"output":[]`, `"output":null`, 1)} {
		if f := parseResponses(t, answer(200, "application/json", body)); len(f.Decisions) != 0 {
			t.Fatalf("decisions %+v from %s", f.Decisions, body)
		}
	}
	if f := parseResponses(t, answer(200, "text/event-stream", streamAnswer(false, msgDone))); len(f.Decisions) != 0 {
		t.Fatalf("decisions %+v from a stream of one message", f.Decisions)
	}
	f, err := New().Parse(request(ResponsesPath, `{}`), answer(429, "application/json", `{"error":{"message":"slow down"}}`))
	if err != nil || len(f.Decisions) != 0 {
		t.Fatalf("error answer: decisions %+v, err %v", f.Decisions, err)
	}
}

// The hash is of the arguments text as written, so one call written twice hashes alike, and an argument that differs
// by one byte, or by spacing, does not.
func TestResponsesCallHashIsOfTheArgumentsText(t *testing.T) {
	call := func(args string) derive.Decision {
		item := `{"type":"function_call","call_id":"c","name":"t","arguments":` + jsonString(args) + `}`
		ds := parseResponses(t, answer(200, "application/json", wholeAnswer(item))).Decisions
		if len(ds) != 1 {
			t.Fatalf("decisions = %+v", ds)
		}
		return ds[0]
	}
	if a, b := call(`{"x":1}`), call(`{"x":1}`); a.InputHash != b.InputHash {
		t.Fatalf("one text, two hashes")
	}
	if a, b := call(`{"x":1}`), call(`{"x": 1}`); a.InputHash == b.InputHash {
		t.Fatalf("spacing is part of the bytes the model wrote (R31)")
	}
	if d := call(``); d.InputHash != sum("") || d.Tool != "t" {
		t.Fatalf("a call with empty arguments is a call: %+v", d)
	}
}

// What cannot be read for its calls keeps its usage and records one unparsed decision (why schema), and no call:
// the run goes on, and the record says the answer was not read for them.
func TestResponsesAnswerNotReadForCallsIsOneUnparsedDecision(t *testing.T) {
	long := strings.Repeat("x", MaxToolIDLen+1)
	var many []string
	for i := range MaxToolCalls + 1 {
		many = append(many, fmt.Sprintf(`{"type":"function_call","call_id":"c%d","name":"t","arguments":"{}"}`, i))
	}
	wholes := map[string][]string{
		"no call_id":              {`{"type":"function_call","name":"t","arguments":"{}"}`},
		"empty call_id":           {`{"type":"function_call","call_id":"","name":"t","arguments":"{}"}`},
		"call_id too long":        {`{"type":"function_call","call_id":"` + long + `","name":"t","arguments":"{}"}`},
		"no name":                 {`{"type":"function_call","call_id":"c","arguments":"{}"}`},
		"name too long":           {`{"type":"function_call","call_id":"c","name":"` + long + `","arguments":"{}"}`},
		"arguments an object":     {`{"type":"function_call","call_id":"c","name":"t","arguments":{"a":1}}`},
		"arguments missing":       {`{"type":"function_call","call_id":"c","name":"t"}`},
		"arguments null":          {`{"type":"function_call","call_id":"c","name":"t","arguments":null}`},
		"call_id twice":           {`{"type":"function_call","call_id":"a","call_id":"b","name":"t","arguments":"{}"}`},
		"call_id in another case": {`{"type":"function_call","call_id":"a","Call_Id":"b","name":"t","arguments":"{}"}`},
		"type twice":              {`{"type":"message","type":"function_call","call_id":"c","name":"t","arguments":"{}"}`},
		"type not a string":       {`{"type":7,"call_id":"c","name":"t","arguments":"{}"}`},
		"item not an object":      {`null`},
		"a call the agent runs":   {`{"type":"local_shell_call","call_id":"c","action":{"type":"exec","command":["ls"]}}`},
		"custom call, no input":   {`{"type":"custom_tool_call","call_id":"c","name":"t"}`},
		"too many calls":          many,
	}
	for name, items := range wholes {
		t.Run("whole/"+name, func(t *testing.T) {
			f := parseResponses(t, answer(200, "application/json", wholeAnswer(items...)))
			want := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
			if !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("decisions = %+v, want one unparsed", f.Decisions)
			}
		})
	}
	t.Run("whole/output twice", func(t *testing.T) {
		f := parseResponses(t, answer(200, "application/json", `{"id":"r","model":"m","output":[`+fcShell+`],"output":[],`+usageJSON+`}`))
		if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
			t.Fatalf("decisions = %+v", f.Decisions)
		}
	})
	t.Run("whole/output in another case", func(t *testing.T) {
		f := parseResponses(t, answer(200, "application/json", `{"id":"r","model":"m","Output":[`+fcShell+`],`+usageJSON+`}`))
		if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
			t.Fatalf("decisions = %+v", f.Decisions)
		}
	})

	done := func(i int, item string) string {
		return sseEvent(eventItemDone, fmt.Sprintf(`{"type":%q,"output_index":%d,"item":%s}`, eventItemDone, i, item))
	}
	completed := func(items string) string {
		return sseEvent(EventResponseCompleted, `{"type":"response.completed","response":{"id":"r","model":"m","output":[`+items+`],`+usageJSON+`}}`)
	}
	streams := map[string]string{
		"added, never finished":     sseEvent(eventItemAdded, `{"output_index":0,"item":`+blankArguments(fcShell)+`}`) + completed(""),
		"done and completed differ": done(0, fcShell) + completed(ctcPatch),
		"the same index twice":      done(0, fcShell) + done(0, ctcPatch) + completed(""),
		"index not a number":        sseEvent(eventItemDone, `{"output_index":"a","item":`+fcShell+`}`) + completed(""),
		"done without an item":      sseEvent(eventItemDone, `{"output_index":0}`) + completed(""),
		"item with no call_id":      done(0, `{"type":"function_call","name":"t","arguments":"{}"}`) + completed(""),
		"completed twice":           completed(fcShell) + completed(fcShell),
		"event type twice":          sseEvent(eventItemDone, `{"type":"x","type":"`+eventItemDone+`","output_index":0,"item":`+fcShell+`}`) + completed(""),
		"event not an object":       "data: [1]\n\n" + completed(""),
	}
	for name, body := range streams {
		t.Run("stream/"+name, func(t *testing.T) {
			resp := answer(200, "text/event-stream", body)
			f, err := New().Parse(request(ResponsesPath, `{}`), resp)
			if err != nil {
				// The usage reader refuses these streams first: the whole exchange is then one unparsed decision.
				if name == "event not an object" || name == "completed twice" || name == "event type twice" {
					return
				}
				t.Fatal(err)
			}
			want := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
			if !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("decisions = %+v, want one unparsed", f.Decisions)
			}
			if f.Usage == nil {
				t.Fatalf("usage lost")
			}
		})
	}
}

// A call read from one stream's frames reads the same however the frames are cut: CRLF, several data lines.
func TestResponsesStreamFramingDoesNotChangeTheCalls(t *testing.T) {
	body := strings.ReplaceAll(streamAnswer(false, fcShell, ctcPatch), "\n", "\r\n")
	f := parseResponses(t, answer(200, "text/event-stream", body))
	if !reflect.DeepEqual(f.Decisions, wantCalls) {
		t.Fatalf("decisions = %+v", f.Decisions)
	}
}

// A call an answer states twice (a done event sent again with no index to tell it from a second call, or a completed
// response beside it) is one decision, as it is one call the client runs; one call id naming two different calls is an
// answer whose calls cannot be told apart, so it is not read.
func TestResponsesCallStatedTwiceIsOneDecisionAndTwoDifferentOnesAreUnread(t *testing.T) {
	doneNoIndex := sseEvent(eventItemDone, `{"type":"`+eventItemDone+`","item":`+fcShell+`}`)
	completed := func(items string) string {
		return sseEvent(EventResponseCompleted, `{"type":"response.completed","response":{"id":"r","model":"gpt-x","output":[`+items+`],`+usageJSON+`}}`)
	}
	otherArgs := strings.Replace(fcShell, jsonString(shellArgs), jsonString(`{"cmd":"ls"}`), 1)
	otherName := strings.Replace(fcShell, `"exec_command"`, `"other_tool"`, 1)
	one := wantCalls[:1]
	unread := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	for _, c := range []struct {
		name string
		resp *derive.Message
		want []derive.Decision
	}{
		{"whole, twice", answer(200, "application/json", wholeAnswer(fcShell, fcShell)), one},
		{"whole, twice around another call", answer(200, "application/json", wholeAnswer(fcShell, ctcPatch, fcShell)), wantCalls},
		{"whole, same id and a different name", answer(200, "application/json", wholeAnswer(fcShell, otherName)), unread},
		{"whole, same id and different arguments", answer(200, "application/json", wholeAnswer(fcShell, otherArgs)), unread},
		{"stream, done twice without an index", answer(200, "text/event-stream", doneNoIndex+doneNoIndex+completed("")), one},
		{"stream, done twice and completed once", answer(200, "text/event-stream", doneNoIndex+doneNoIndex+completed(fcShell)), one},
		{"stream, completed lists it twice", answer(200, "text/event-stream", doneNoIndex+completed(fcShell+","+fcShell)), one},
		{"stream, done with different arguments", answer(200, "text/event-stream", doneNoIndex+
			sseEvent(eventItemDone, `{"type":"`+eventItemDone+`","item":`+otherArgs+`}`)+completed("")), unread},
		{"stream, done and completed differ in the name", answer(200, "text/event-stream", doneNoIndex+completed(otherName)), unread},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, err := New().Parse(request(ResponsesPath, `{}`), c.resp)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(f.Decisions, c.want) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, c.want)
			}
		})
	}
}
