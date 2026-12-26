// SPDX-License-Identifier: AGPL-3.0-only

package ollama

import (
	"crypto/sha256"
	"encoding/hex"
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

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t *testing.T, path string, status int, body string) (derive.Facts, error) {
	t.Helper()
	req := &derive.Message{Method: "POST", Path: path, Body: []byte(`{}`), Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: status, Header: http.Header{}, Body: []byte(body), Decoded: true}
	return New().Parse(req, resp)
}

func noteOf(err error) string {
	var n derive.UnmeteredNoter
	if errors.As(err, &n) {
		return n.UnmeteredNote()
	}
	return ""
}

func TestWholeAnswerUsage(t *testing.T) {
	f, err := parse(t, "/api/chat", 200, read(t, "chat-whole.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 26, Output: 298}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) || f.Model != "llama-test" || f.Stream || f.StopReason != "stop" {
		t.Fatalf("facts = %+v usage %+v, want %+v", f, f.Usage, want)
	}
}

// A stream is counted by the one object that says done, and the counts of no other object are added.
func TestStreamUsage(t *testing.T) {
	f, err := parse(t, "/api/generate", 200, read(t, "generate-stream.ndjson"))
	if err != nil {
		t.Fatal(err)
	}
	want := record.Usage{Input: 46, Output: 113}
	if f.Usage == nil || !reflect.DeepEqual(*f.Usage, want) || !f.Stream {
		t.Fatalf("usage = %+v stream %v, want %+v", f.Usage, f.Stream, want)
	}
}

func TestErrorAnswerSpentNothing(t *testing.T) {
	f, err := parse(t, "/api/chat", 404, `{"error":"model 'x' not found"}`)
	if err != nil || f.Usage != nil {
		t.Fatalf("usage %+v err %v", f.Usage, err)
	}
}

func TestUnreadableAnswers(t *testing.T) {
	cases := map[string]string{
		"no prompt count":         `{"model":"m","done":true,"eval_count":3}`,
		"no eval count":           `{"model":"m","done":true,"prompt_eval_count":3}`,
		"a negative count":        `{"model":"m","done":true,"prompt_eval_count":-3,"eval_count":1}`,
		"a count no API states":   `{"model":"m","done":true,"prompt_eval_count":9007199254740991,"eval_count":1}`,
		"two final objects":       `{"model":"m","done":true,"prompt_eval_count":1,"eval_count":1}` + "\n" + `{"model":"m","done":true,"prompt_eval_count":1,"eval_count":1}`,
		"an error line":           `{"model":"m","response":"a","done":false}` + "\n" + `{"error":"out of memory"}`,
		"a counter written twice": `{"model":"m","done":true,"eval_count":1,"eval_count":2,"prompt_eval_count":1}`,
		"a name in another case":  `{"model":"m","Done":true,"Eval_count":1,"prompt_eval_count":1}`,
		"a changed model":         `{"model":"a","done":false}` + "\n" + `{"model":"b","done":true,"prompt_eval_count":1,"eval_count":1}`,
		"not an object":           `[1]`,
		"an empty body":           ``,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(t, "/api/chat", 200, body); !errors.Is(err, derive.ErrSchema) {
				t.Fatalf("err = %v, want a schema error", err)
			}
		})
	}
}

// A stream with no object that says done ended before its end: it is the answer cut short.
func TestStreamWithoutDoneIsCutOff(t *testing.T) {
	_, err := parse(t, "/api/chat", 200, `{"model":"m","done":false}`)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

// A call has no id on this wire: it is read by its name and the hash of its arguments as written, in a whole answer and
// across a stream's objects alike.
func TestToolCallsAreReadByNameAndArguments(t *testing.T) {
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	want := []derive.Decision{{Tool: "f", InputHash: sum(`{"a": 1}`)}, {Tool: "g", InputHash: sum("")}}
	for name, body := range map[string]string{
		"whole": `{"model":"m","message":{"role":"assistant","tool_calls":[{"function":{"name":"f","arguments":{"a": 1}}},{"function":{"name":"g"}}]},"done":true,"prompt_eval_count":5,"eval_count":6}`,
		"streamed": `{"model":"m","message":{"role":"assistant","tool_calls":[{"function":{"name":"f","arguments":{"a": 1}}}]},"done":false}
{"model":"m","message":{"role":"assistant","tool_calls":[{"function":{"name":"g"}}]},"done":false}
{"model":"m","message":{"role":"assistant","content":""},"done":true,"prompt_eval_count":5,"eval_count":6}
`,
	} {
		t.Run(name, func(t *testing.T) {
			f, err := parse(t, "/api/chat", 200, body)
			if err != nil || f.Usage == nil || f.Usage.Output != 6 || !reflect.DeepEqual(f.Decisions, want) {
				t.Fatalf("usage %+v err %v decisions %+v, want %+v", f.Usage, err, f.Decisions, want)
			}
		})
	}
	empty := `{"model":"m","message":{"role":"assistant","tool_calls":[]},"done":true,"prompt_eval_count":5,"eval_count":6}`
	if f, err := parse(t, "/api/chat", 200, empty); err != nil || len(f.Decisions) != 0 {
		t.Fatalf("an empty tool_calls is no call: %+v err %v", f.Decisions, err)
	}
}

// An answer with a call that cannot be told keeps its usage, counts none of its calls and records one unparsed decision.
func TestUnreadableToolCallsKeepUsage(t *testing.T) {
	const good = `{"function":{"name":"f","arguments":{}}},`
	for name, calls := range map[string]string{
		"no name":             `[` + good + `{"function":{"arguments":{}}}]`,
		"no function":         `[` + good + `{}]`,
		"arguments as text":   `[{"function":{"name":"f","arguments":"{}"}}]`,
		"name written twice":  `[{"function":{"name":"f","name":"g"}}]`,
		"not a list of calls": `{"function":{"name":"f"}}`,
		"too long a name":     `[{"function":{"name":"` + strings.Repeat("n", 257) + `"}}]`,
		"too many calls":      `[` + strings.Repeat(good, 256) + `{"function":{"name":"f"}}]`,
	} {
		t.Run(name, func(t *testing.T) {
			body := `{"model":"m","message":{"role":"assistant","tool_calls":` + calls + `},"done":true,"prompt_eval_count":5,"eval_count":6}`
			f, err := parse(t, "/api/chat", 200, body)
			if err != nil || f.Usage == nil || f.Usage.Output != 6 {
				t.Fatalf("usage %+v err %v", f.Usage, err)
			}
			if len(f.Decisions) != 1 || !f.Decisions[0].Unparsed {
				t.Fatalf("decisions = %+v", f.Decisions)
			}
		})
	}
}

func TestCutOffAnswerIsNotRead(t *testing.T) {
	req := &derive.Message{Method: "POST", Path: "/api/generate", Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: []byte(read(t, "generate-stream.ndjson")), Decoded: true, Truncated: true}
	_, err := New().Parse(req, resp)
	if !errors.Is(err, derive.ErrSchema) || noteOf(err) != derive.NoteAnswerCutOff {
		t.Fatalf("err = %v note %q", err, noteOf(err))
	}
}

func TestSilentPaths(t *testing.T) {
	p := New()
	for _, tc := range []struct {
		method, target string
		silent         bool
	}{
		{"GET", "/", true}, {"GET", "/api/tags", true}, {"GET", "/api/version", true}, {"POST", "/api/show", true},
		{"POST", "/api/chat", false}, {"POST", "/api/generate", false}, {"POST", "/api/embed", false},
		{"POST", "/", false}, {"GET", "/api/chat", false}, {"POST", "/api/pull", false},
	} {
		if got := p.Silent(tc.method, tc.target); got != tc.silent {
			t.Errorf("%s %s: silent %v, want %v", tc.method, tc.target, got, tc.silent)
		}
	}
}

func TestDispatcherMakesAnUnreadableAnswerUnmetered(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{New("localhost")})
	req := &derive.Message{Method: "POST", Path: "/api/embed", Decoded: true, Header: http.Header{}}
	resp := &derive.Message{Status: 200, Header: http.Header{}, Body: []byte(`{}`), Decoded: true}
	res, err := d.Handle(req, resp, derive.Meta{Run: "r", Provider: Provider})
	if err != nil || !res.Facts.Unmetered || len(res.Facts.Decisions) != 1 || !res.Facts.Decisions[0].Unparsed {
		t.Fatalf("facts = %+v err %v", res.Facts, err)
	}
}
