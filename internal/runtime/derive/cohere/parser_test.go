// SPDX-License-Identifier: AGPL-3.0-only

package cohere

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

const chatReq = `{"model":"command-test","messages":[{"role":"user","content":"hi"}]}`

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t *testing.T, contentType, body string, status int) (derive.Facts, error) {
	t.Helper()
	h := http.Header{}
	h.Set("Content-Type", contentType)
	sseBody := strings.HasPrefix(contentType, "text/event-stream")
	req := &derive.Message{Method: "POST", Path: ChatPath, Body: []byte(chatReq), Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: status, Header: h, Body: []byte(body), Decoded: true, SSE: sseBody, WireSSE: sseBody}
	return New().Parse(req, resp)
}

func noteOf(err error) string {
	var n derive.UnmeteredNoter
	if errors.As(err, &n) {
		return n.UnmeteredNote()
	}
	return ""
}

// Where an answer states both, the count is the larger of the billed units and the model's own counts, per direction
// (the golden states billed 5 and 31 against tokens 71 and 35); and the request names the model, which the answer does not.
func TestWholeAnswerUsageAndCall(t *testing.T) {
	f, err := parse(t, "application/json", read(t, "chat-whole.json"), 200)
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 71, Output: 35}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) || f.Model != "command-test" || f.Stream || f.StopReason != "TOOL_CALL" {
		t.Fatalf("facts = %+v usage %+v, want %+v", f, f.Usage, want)
	}
	if len(f.Decisions) != 1 || f.Decisions[0].ToolUseID != "read_file_abc" || f.Decisions[0].Tool != "read_file" || f.Decisions[0].InputHash == "" {
		t.Fatalf("decisions = %+v", f.Decisions)
	}
}

func TestStreamUsageIsMessageEnds(t *testing.T) {
	f, err := parse(t, "text/event-stream", read(t, "chat-stream.sse"), 200)
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 80, Output: 6} // the golden's billed units are 9 and 4
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) || !f.Stream || f.ResponseID == "" || len(f.Decisions) != 0 {
		t.Fatalf("facts = %+v usage %+v, want %+v", f, f.Usage, want)
	}
}

// Where an answer states no billed units, the model's own counts are the usage; a billed search or classification unit
// marks the answer modified, which no price table prices.
func TestTokensWithoutBilledUnitsAndExtraUnits(t *testing.T) {
	f, err := parse(t, "application/json", `{"usage":{"tokens":{"input_tokens":7.0,"output_tokens":8}}}`, 200)
	if err != nil || f.Usage == nil || f.Usage.Input != 7 || f.Usage.Output != 8 {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
	f, err = parse(t, "application/json", `{"usage":{"billed_units":{"input_tokens":1,"output_tokens":2,"search_units":1}}}`, 200)
	if err != nil || !f.Usage.Modified {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
}

// Each direction counts the larger of the billed units and the model's own counts, so the budget never sees less than
// either states: the billed ones when they are larger, the other's when it is, and each direction on its own.
func TestLargerOfBilledAndTokensPerDirection(t *testing.T) {
	cases := map[string]struct {
		body    string
		in, out int
	}{
		"billed larger":                 {`{"usage":{"billed_units":{"input_tokens":10,"output_tokens":12},"tokens":{"input_tokens":7,"output_tokens":8}}}`, 10, 12},
		"tokens larger":                 {`{"usage":{"billed_units":{"input_tokens":5,"output_tokens":31},"tokens":{"input_tokens":71,"output_tokens":35}}}`, 71, 35},
		"each its own":                  {`{"usage":{"billed_units":{"input_tokens":5,"output_tokens":40},"tokens":{"input_tokens":71,"output_tokens":35}}}`, 71, 40},
		"equal":                         {`{"usage":{"billed_units":{"input_tokens":3,"output_tokens":4},"tokens":{"input_tokens":3,"output_tokens":4}}}`, 3, 4},
		"a count of tokens only in one": {`{"usage":{"billed_units":{"input_tokens":5,"output_tokens":6},"tokens":{"input_tokens":9}}}`, 9, 6},
		"a billed count only in one":    {`{"usage":{"billed_units":{"input_tokens":90},"tokens":{"input_tokens":7,"output_tokens":8}}}`, 90, 8},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f, err := parse(t, "application/json", c.body, 200)
			if err != nil || f.Usage == nil || f.Usage.Input != c.in || f.Usage.Output != c.out {
				t.Fatalf("usage %+v err %v, want %d in, %d out", f.Usage, err, c.in, c.out)
			}
		})
	}
	// A count the answer states wrongly in either place is still unreadable, whichever is larger, and so is an answer
	// where each place states one direction only: neither then states a whole answer's usage.
	for _, body := range []string{
		`{"usage":{"billed_units":{"input_tokens":5,"output_tokens":6},"tokens":{"input_tokens":-9,"output_tokens":6}}}`,
		`{"usage":{"billed_units":{"input_tokens":5,"output_tokens":6},"tokens":{"input_tokens":9.5,"output_tokens":6}}}`,
		`{"usage":{"billed_units":{"input_tokens":-5,"output_tokens":6},"tokens":{"input_tokens":9,"output_tokens":9}}}`,
		`{"usage":{"billed_units":{"input_tokens":5},"tokens":{"output_tokens":6}}}`,
	} {
		if _, err := parse(t, "application/json", body, 200); !errors.Is(err, derive.ErrSchema) {
			t.Errorf("%s: err = %v, want a schema error", body, err)
		}
	}
}

func TestErrorAnswerSpentNothing(t *testing.T) {
	f, err := parse(t, "application/json", `{"message":"invalid api token"}`, 401)
	if err != nil || f.Usage != nil {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
}

func TestUnreadableAnswers(t *testing.T) {
	cases := map[string]string{
		"no usage":                `{"id":"x","message":{}}`,
		"no counts":               `{"usage":{"billed_units":{"input_tokens":1}}}`,
		"a negative count":        `{"usage":{"billed_units":{"input_tokens":-1,"output_tokens":2}}}`,
		"a fractional count":      `{"usage":{"billed_units":{"input_tokens":1.5,"output_tokens":2}}}`,
		"a count no API states":   `{"usage":{"billed_units":{"input_tokens":9007199254740991,"output_tokens":2}}}`,
		"a name in another case":  `{"Usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}`,
		"a counter written twice": `{"usage":{"billed_units":{"input_tokens":1,"input_tokens":3,"output_tokens":2}}}`,
		"not an object":           `[1]`,
		"an empty body":           ``,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(t, "application/json", body, 200); !errors.Is(err, derive.ErrSchema) {
				t.Fatalf("err = %v, want a schema error", err)
			}
		})
	}
}

// A stream with no message-end event ended before its end: the answer cut short, whose usage is not known.
func TestStreamWithoutMessageEndIsCutOff(t *testing.T) {
	body := strings.Split(read(t, "chat-stream.sse"), "event: message-end")[0]
	_, err := parse(t, "text/event-stream", body, 200)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

// A streamed call comes in pieces (tool-call-start, -delta, -end) and is read as the whole answer's is: the same id,
// name and hash of the arguments text.
func TestStreamedCallsAreReadLikeWholeOnes(t *testing.T) {
	const whole = `{"message":{"tool_calls":[{"id":"a","type":"function","function":{"name":"f","arguments":"{\"p\":\"x\"}"}},{"id":"b","type":"function","function":{"name":"g","arguments":""}}]},"usage":{"tokens":{"input_tokens":1,"output_tokens":2}}}`
	want, err := parse(t, "application/json", whole, 200)
	if err != nil || len(want.Decisions) != 2 || want.Decisions[0].Unparsed {
		t.Fatalf("the whole answer: %+v err %v", want.Decisions, err)
	}
	f, err := parse(t, "text/event-stream", events(
		`{"type":"message-start","id":"r","delta":{"message":{"role":"assistant","content":[],"tool_calls":[]}}}`,
		`{"type":"tool-plan-delta","delta":{"message":{"tool_plan":"p"}}}`,
		`{"type":"tool-call-start","index":0,"delta":{"message":{"tool_calls":{"id":"a","type":"function","function":{"name":"f","arguments":""}}}}}`,
		`{"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":"{\"p\":"}}}}}`,
		`{"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":"\"x\"}"}}}}}`,
		`{"type":"tool-call-end","index":0}`,
		`{"type":"tool-call-start","index":1,"delta":{"message":{"tool_calls":{"id":"b","type":"function","function":{"name":"g","arguments":""}}}}}`,
		`{"type":"tool-call-end","index":1}`,
		`{"type":"message-end","delta":{"finish_reason":"TOOL_CALL","usage":{"tokens":{"input_tokens":1,"output_tokens":2}}}}`,
	), 200)
	if err != nil || !reflect.DeepEqual(f.Decisions, want.Decisions) {
		t.Fatalf("streamed decisions %+v err %v, want %+v", f.Decisions, err, want.Decisions)
	}
}

// events is an event stream of the given data lines.
func events(data ...string) string {
	return "data: " + strings.Join(data, "\n\ndata: ") + "\n\n"
}

// A call the reader cannot take with certainty keeps the usage and records one unparsed decision: a call with no id, a
// call whose arguments are not text, and streamed events that do not add up to whole calls.
func TestUnreadableCallsKeepUsage(t *testing.T) {
	for name, body := range map[string]string{
		"no id":       `{"message":{"tool_calls":[{"function":{"name":"f","arguments":"{}"}}]},"usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}`,
		"object args": `{"message":{"tool_calls":[{"id":"a","function":{"name":"f","arguments":{}}}]},"usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}`,
		"the same id": `{"message":{"tool_calls":[{"id":"a","function":{"name":"f","arguments":"{}"}},{"id":"a","function":{"name":"g","arguments":"{}"}}]},"usage":{"billed_units":{"input_tokens":1,"output_tokens":2}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			f, err := parse(t, "application/json", body, 200)
			if err != nil || f.Usage == nil || f.Usage.Output != 2 {
				t.Fatalf("usage %+v err %v", f.Usage, err)
			}
			if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
				t.Fatalf("decisions = %+v", f.Decisions)
			}
		})
	}
	const (
		start = `{"type":"tool-call-start","index":0,"delta":{"message":{"tool_calls":{"id":"a","function":{"name":"f","arguments":""}}}}}`
		delta = `{"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":"{}"}}}}}`
		end   = `{"type":"tool-call-end","index":0}`
		last  = `{"type":"message-end","delta":{"usage":{"tokens":{"input_tokens":1,"output_tokens":2}}}}`
	)
	for name, seq := range map[string][]string{
		"a start with no call":     {`{"type":"tool-call-start","index":1}`, last},
		"no end":                   {start, delta, last},
		"a delta before its start": {delta, start, end, last},
		"an end with no start":     {end, last},
		"an index used twice":      {start, start, end, last},
		"a delta after its end":    {start, end, delta, last},
		"no id":                    {`{"type":"tool-call-start","index":0,"delta":{"message":{"tool_calls":{"function":{"name":"f"}}}}}`, end, last},
		"arguments that are no text": {start,
			`{"type":"tool-call-delta","index":0,"delta":{"message":{"tool_calls":{"function":{"arguments":{}}}}}}`, end, last},
		"an event of a call not read": {`{"type":"tool-call-other","index":0}`, last},
	} {
		t.Run("streamed "+name, func(t *testing.T) {
			f, err := parse(t, "text/event-stream", events(seq...), 200)
			if err != nil || f.Usage == nil || f.Usage.Output != 2 || len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
				t.Fatalf("decisions %+v usage %+v err %v", f.Decisions, f.Usage, err)
			}
		})
	}
}

func TestCutOffAnswerIsNotRead(t *testing.T) {
	req := &derive.Message{Method: "POST", Path: ChatPath, Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: []byte(read(t, "chat-stream.sse")), Decoded: true, SSE: true, WireSSE: true, Truncated: true}
	_, err := New().Parse(req, resp)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

func TestPathsAndDispatcher(t *testing.T) {
	p := New()
	if !p.Silent("GET", "/") || p.Silent("POST", ChatPath) || p.Silent("POST", "/v1/chat") {
		t.Fatal("silent paths")
	}
	d := derive.NewDispatcher([]derive.Parser{New("api.cohere.com")})
	req := &derive.Message{Method: "POST", Path: "/v1/chat", Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: []byte(`{}`), Decoded: true}
	res, err := d.Handle(req, resp, derive.Meta{Run: "r", Provider: Provider})
	if err != nil || !res.Facts.Unmetered || len(res.Facts.Decisions) != 1 || !res.Facts.Decisions[0].Unparsed {
		t.Fatalf("facts = %+v err %v", res.Facts, err)
	}
}
