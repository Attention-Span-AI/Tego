// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"reflect"
	"testing"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// The inputs only the fuzzers met first: bytes and numbers at the edge of what the JSON decoder accepts. Each is held
// here with the answer it must get.
func TestReadersOnByteAndNumberEdges(t *testing.T) {
	unread := []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	chat := func(index string) string {
		return `{"id":"c","model":"m","choices":[{"index":` + index + `,"message":{"tool_calls":[` + chatQuery.json() + `]}}],` + chatUsageJSON + `}`
	}
	for _, c := range []struct {
		name string
		body string
		want []derive.Decision
	}{
		{"a choice index of 1.0 is not a whole number", chat(`1.0`), unread},
		{"a choice index of 1e0 is not a whole number", chat(`1e0`), unread},
		{"a choice index of 256 is a call in another choice", chat(`256`), unread},
		{"a choice index of 2^64+1 is unread", chat(`18446744073709551617`), unread},
		{"a choice index of -0 is the first choice", chat(`-0`), wantChatCalls[:1]},
		{"a choice index of 0 is the first choice", chat(`0`), wantChatCalls[:1]},
		{"a call id that is not UTF-8", `{"id":"c","model":"m","choices":[{"message":{"tool_calls":[{"id":"call_` + "\xff" + `","function":{"name":"n","arguments":"{}"}}]}}],` + chatUsageJSON + `}`, unread},
	} {
		t.Run("chat/"+c.name, func(t *testing.T) {
			f := parseChatAnswer(t, answer(200, "application/json", c.body))
			if !reflect.DeepEqual(f.Decisions, c.want) {
				t.Fatalf("decisions = %+v, want %+v", f.Decisions, c.want)
			}
		})
	}
	t.Run("responses/a call id that is not UTF-8", func(t *testing.T) {
		f := parseResponses(t, answer(200, "application/json",
			wholeAnswer(`{"type":"function_call","call_id":"c`+"\xff"+`","name":"t","arguments":"{}"}`)))
		if !reflect.DeepEqual(f.Decisions, unread) {
			t.Fatalf("decisions = %+v", f.Decisions)
		}
	})
	// The usage reader refuses a body that starts so before the calls are looked at, so the call readers are asked directly.
	t.Run("chat/a byte order mark before a whole body", func(t *testing.T) {
		if calls, ok := chatCalls([]byte("\xef\xbb\xbf" + chat(`0`))); ok {
			t.Fatalf("read %v", calls)
		}
	})
	t.Run("responses/a byte order mark before a whole body", func(t *testing.T) {
		if calls, ok := responsesCalls([]byte("\xef\xbb\xbf" + wholeAnswer(fcShell))); ok {
			t.Fatalf("read %v", calls)
		}
	})
	t.Run("results/a call id that is not UTF-8", func(t *testing.T) {
		if ids, ok := ResponsesToolResults([]byte(`{"input":[{"type":"function_call_output","call_id":"c` + "\xff" + `"}]}`)); ok {
			t.Fatalf("read %q", ids)
		}
		if ids, ok := ChatToolResults([]byte(`{"messages":[{"role":"tool","tool_call_id":"c` + "\xff" + `"}]}`)); ok {
			t.Fatalf("read %q", ids)
		}
	})
	t.Run("results/a byte order mark before a whole body", func(t *testing.T) {
		if ids, ok := ResponsesToolResults([]byte("\xef\xbb\xbf" + responsesRequest(callA, resultA))); ok {
			t.Fatalf("read %q", ids)
		}
	})
}
