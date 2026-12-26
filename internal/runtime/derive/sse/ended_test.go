// SPDX-License-Identifier: AGPL-3.0-only

package sse

import "testing"

// TestEnded: a stream has ended only at the frame its API closes an answer with, handed over by its blank line. A
// marker inside a model's text, or one with more after it, ends nothing.
func TestEnded(t *testing.T) {
	const usage = "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":1}}\n\n"
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"chat completions", usage + "data: [DONE]\n\n", true},
		{"no space after the colon", usage + "data:[DONE]\n\n", true},
		{"CRLF", "data: {}\r\n\r\ndata: [DONE]\r\n\r\n", true},
		{"Responses API", "event: response.completed\ndata: {\"type\":\"response.completed\"}\n\n", true},
		{"Messages API", "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", true},
		{"a comment after the end", usage + "data: [DONE]\n\n: ping\n\n", true},
		{"empty", "", false},
		{"usage and no end", usage, false},
		{"the end without its blank line", usage + "data: [DONE]\n", false},
		{"more after the marker", "data: [DONE]\n\n" + usage, false},
		{"a model's text", "data: {\"content\":\"\\n\\ndata: [DONE]\\n\\n\"}\n\n", false},
		{"message_delta", "event: message_delta\ndata: {\"type\":\"message_delta\"}\n\n", false},
	} {
		if got := Ended([]byte(tc.body)); got != tc.want {
			t.Errorf("%s: Ended = %v, want %v", tc.name, got, tc.want)
		}
	}
}
