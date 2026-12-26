// SPDX-License-Identifier: AGPL-3.0-only

package derive_test

import (
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/runtime/cgroup"
	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/openai"
	"github.com/attention-span-ai/tego/internal/runtime/limits"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The conversation below has the shape of what Codex sends the stand-in test/workloads/model-stub/openai_responses.py:
// a stateless client that sends the whole history with every request. The bodies are written from OpenAI's reference,
// not recorded from a provider.

const openaiHost = "api.openai.com"

func openaiMeta(tid int) derive.Meta {
	m := testMeta("openai", openaiHost)
	m.TID = tid
	return m
}

// codexCall is the reply's one function_call, every time with the same arguments.
func codexCall(n int) string {
	return `{"id":"fc_` + strconv.Itoa(n) + `","type":"function_call","status":"completed","call_id":"call_` + strconv.Itoa(n) +
		`","name":"exec_command","arguments":"{\"cmd\":\"cat orders.txt\"}"}`
}

func codexResult(n int) string {
	return `{"type":"function_call_output","call_id":"call_` + strconv.Itoa(n) + `","output":"rows"}`
}

const codexUser = `{"type":"message","role":"user","content":[{"type":"input_text","text":"count the orders"}]}`

// codexRequest is turn n's request: the user's message, then every earlier call with its result.
func codexRequest(n int) string {
	items := []string{codexUser}
	for i := 1; i < n; i++ {
		items = append(items, codexCall(i), codexResult(i))
	}
	return `{"model":"gpt-x","store":false,"input":[` + strings.Join(items, ",") + `]}`
}

// codexReply is turn n's whole answer: one call, or only text when withCall is false.
func codexReply(n int, withCall bool) string {
	out := `{"id":"msg","type":"message","role":"assistant","content":[{"type":"output_text","text":"done"}]}`
	if withCall {
		out = codexCall(n)
	}
	return `{"id":"resp_` + strconv.Itoa(n) + `","model":"gpt-x","status":"completed","output":[` + out +
		`],"usage":{"input_tokens":100,"output_tokens":20}}`
}

// callsOff is the parser as it was before tool calls were read: it reads usage and nothing else.
type callsOff struct{ *openai.Parser }

func (c callsOff) Parse(req, resp *derive.Message) (derive.Facts, error) {
	f, err := c.Parser.Parse(req, resp)
	f.Decisions = nil
	return f, err
}

func (c callsOff) ToolResults(*derive.Message) ([]string, bool) { return nil, false }

// exchange derives one turn as a capture source does: the request read alone, then the pair, and returns the three
// events of it in the order a ledger holds them: ssl_request, ssl_response, then the decisions.
func exchange(t *testing.T, d *derive.Dispatcher, tid int, reqBody, respBody string) []*record.Event {
	t.Helper()
	return exchangeOn(t, d, tid, "/v1/responses", reqBody, respBody)
}

func exchangeAt(t *testing.T, d *derive.Dispatcher, path, reqBody, respBody string) []*record.Event {
	t.Helper()
	return exchangeOn(t, d, 0, path, reqBody, respBody)
}

func exchangeOn(t *testing.T, d *derive.Dispatcher, tid int, path, reqBody, respBody string) []*record.Event {
	t.Helper()
	req := &derive.Message{Method: "POST", Path: path, Header: http.Header{}, Body: []byte(reqBody), Decoded: true}
	resp := &derive.Message{Status: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: []byte(respBody), Decoded: true}
	meta := openaiMeta(tid)
	p := record.SSLRequestPayload{Endpoint: "openai", Method: "POST", Path: path, Host: openaiHost}
	d.ReadRequest(req, meta).Apply(&p)
	out := []*record.Event{ev(record.KindSSLRequest, tid, p), sslResponse(tid)}
	res, err := d.Handle(req, resp, meta)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range res.Events {
		var dp record.DecisionPayload
		if err := e.DecodePayload(&dp); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev(record.KindDecision, tid, dp))
	}
	return out
}

func foldAll(s *derive.Steps, events []*record.Event) {
	for _, e := range events {
		s.Apply(e)
	}
}

// TestOpenAIResponsesActionsAreTiedToTheirCalls is the debt's two halves met: a function_call of the answer opens a window
// carrying the call's id, an action of the tool is that call's, and the next request's function_call_output closes it.
// Before the OpenAI parser read tool calls the same conversation was attributed by time, with no tool_use_id.
func TestOpenAIResponsesActionsAreTiedToTheirCalls(t *testing.T) {
	for _, c := range []struct {
		name   string
		parser derive.Parser
		tied   bool
	}{
		{"after", openai.New(openaiHost), true},
		{"before", callsOff{openai.New(openaiHost)}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := derive.NewDispatcher([]derive.Parser{c.parser})
			s := derive.NewSteps(openaiHost)
			var got []record.Attribution
			for n := 1; n <= 3; n++ {
				foldAll(s, exchange(t, d, 0, codexRequest(n), codexReply(n, n < 3)))
				a := attributed(s, action(0))
				got = append(got, a)
			}
			for i, a := range got {
				want := a.Method == record.MethodToolID
				if i < 2 && want != c.tied {
					t.Errorf("turn %d: attribution %+v, tied to the call: %v, want %v", i+1, a, want, c.tied)
				}
				if i < 2 && c.tied && a.ToolUseID != "call_"+strconv.Itoa(i+1) {
					t.Errorf("turn %d: tool_use_id %q", i+1, a.ToolUseID)
				}
			}
			if last := got[2]; last.Method == record.MethodToolID {
				t.Errorf("after a text-only reply the action is time's: %+v", last)
			}
		})
	}
}

type countKiller struct{ n atomic.Int64 }

func (k *countKiller) Kill(cgroup.Cgroup) error { k.n.Add(1); return nil }

type nopSink struct{}

func (nopSink) Emit(*record.Event) {}

type stepClock struct{ n atomic.Uint64 }

func (c *stepClock) Now() time.Time { return time.Unix(0, int64(c.n.Load())).UTC() }
func (c *stepClock) MonoNS() uint64 { return c.n.Load() }

// TestOpenAIRepeatsCountsToolCallsNow: a contract with limits.repeats: 3 and an OpenAI-shaped agent that makes the same
// call three times in a row. Before, the exchanges were counted (tokens) and the calls were not: the streak stayed 0 and
// the run was never stopped for looping. Now the third identical call is the third in the streak and ends the run.
func TestOpenAIRepeatsCountsToolCallsNow(t *testing.T) {
	for _, c := range []struct {
		name       string
		parser     derive.Parser
		wantStreak int
		wantStop   bool
	}{
		{"before", callsOff{openai.New(openaiHost)}, 0, false},
		{"after", openai.New(openaiHost), 3, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			killer := &countKiller{}
			w := limits.NewWatcher(agent.ResolvedLimits{Repeats: 3, Set: agent.BudgetRepeats}, nil, killer,
				cgroup.Cgroup{Path: "/sys/fs/cgroup/test"}, &stepClock{}, nopSink{})
			d := derive.NewDispatcher([]derive.Parser{c.parser})
			mono := uint64(1)
			for n := 1; n <= 3; n++ {
				for _, e := range exchange(t, d, 0, codexRequest(n), codexReply(n, true)) {
					mono++
					e.MonoNS = mono
					w.Observe(e)
				}
			}
			if got := w.Snapshot().RepeatCount; got != c.wantStreak {
				t.Errorf("the streak is %d, want %d", got, c.wantStreak)
			}
			if _, stopped := w.Tripped(); stopped != c.wantStop {
				t.Errorf("stopped for repeats: %v, want %v", stopped, c.wantStop)
			}
		})
	}
}

// chatTurn is the n-th request of a chat completions conversation with the same call every turn, and its answer.
func chatTurn(n int, withCall bool) (req, resp string) {
	msgs := []string{`{"role":"user","content":"count the orders"}`}
	for i := 1; i < n; i++ {
		id := strconv.Itoa(i)
		msgs = append(msgs, `{"role":"assistant","content":null,"tool_calls":[{"id":"call_`+id+`","type":"function","function":{"name":"exec_command","arguments":"{\"cmd\":\"cat orders.txt\"}"}}]}`,
			`{"role":"tool","tool_call_id":"call_`+id+`","content":"rows"}`)
	}
	req = `{"model":"gpt-x","messages":[` + strings.Join(msgs, ",") + `]}`
	msg := `{"role":"assistant","content":"done"}`
	if withCall {
		msg = `{"role":"assistant","content":null,"tool_calls":[{"id":"call_` + strconv.Itoa(n) +
			`","type":"function","function":{"name":"exec_command","arguments":"{\"cmd\":\"cat orders.txt\"}"}}]}`
	}
	resp = `{"id":"chatcmpl-` + strconv.Itoa(n) + `","model":"gpt-x","choices":[{"index":0,"message":` + msg + `}],"usage":{"prompt_tokens":100,"completion_tokens":20}}`
	return req, resp
}

// TestOpenAIChatActionsAreTiedToTheirCalls and the repeats count, for the Chat Completions form.
func TestOpenAIChatActionsAreTiedToTheirCalls(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{openai.New(openaiHost)})
	s := derive.NewSteps(openaiHost)
	killer := &countKiller{}
	w := limits.NewWatcher(agent.ResolvedLimits{Repeats: 3, Set: agent.BudgetRepeats}, nil, killer,
		cgroup.Cgroup{Path: "/sys/fs/cgroup/test"}, &stepClock{}, nopSink{})
	mono := uint64(1)
	for n := 1; n <= 3; n++ {
		reqBody, respBody := chatTurn(n, n < 3)
		events := exchangeAt(t, d, "/v1/chat/completions", reqBody, respBody)
		for _, e := range events {
			s.Apply(e)
			mono++
			e.MonoNS = mono
			w.Observe(e)
		}
		a := attributed(s, action(0))
		switch {
		case n < 3 && (a.Method != record.MethodToolID || a.ToolUseID != "call_"+strconv.Itoa(n)):
			t.Errorf("turn %d: attribution %+v, want the call call_%d", n, a, n)
		case n == 3 && a.Method == record.MethodToolID:
			t.Errorf("turn 3 (text only): attribution %+v is still tied to a call", a)
		}
	}
	if got := w.Snapshot().RepeatCount; got != 2 {
		t.Errorf("the streak is %d, want 2 (two identical calls, then a text answer that does not break it)", got)
	}
}

// TestOpenAIInterleavedHistoryLeavesNoWindowOpen: one answer asks for two calls, and the client records each call
// with its result beside it. Both results are in the next request, so both windows close and a later action that no call
// caused is not tied to either of them.
func TestOpenAIInterleavedHistoryLeavesNoWindowOpen(t *testing.T) {
	d := derive.NewDispatcher([]derive.Parser{openai.New(openaiHost)})
	s := derive.NewSteps(openaiHost)
	twoCalls := `{"id":"resp_1","model":"gpt-x","status":"completed","output":[` + codexCall(1) + `,` + codexCall(2) +
		`],"usage":{"input_tokens":100,"output_tokens":20}}`
	foldAll(s, exchange(t, d, 0, codexRequest(1), twoCalls))
	next := `{"model":"gpt-x","store":false,"input":[` + codexUser + `,` + codexCall(1) + `,` + codexResult(1) + `,` + codexCall(2) + `,` + codexResult(2) + `]}`
	foldAll(s, exchange(t, d, 0, next, codexReply(2, false)))
	if a := attributed(s, action(0)); a.Method == record.MethodToolID {
		t.Fatalf("an action after every call was answered is tied to %+v", a)
	}
}
