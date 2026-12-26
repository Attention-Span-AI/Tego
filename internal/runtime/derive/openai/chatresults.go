// SPDX-License-Identifier: AGPL-3.0-only

package openai

import "encoding/json/jsontext"

// ChatToolResults reads the tool call ids whose results a Chat Completions request body reports, in wire order: the
// tool_call_id of each role "tool" message after the last assistant message. The API requires a reply's tool_calls to be
// answered by tool messages directly after it, so a request continuing a conversation reports the results of its last
// reply there; the results of earlier replies, which every request repeats, are not read again.
//
// ok is false when the body cannot be read with certainty: not one JSON object, no messages array or one that is not
// an array, a message that is not an object, a key the reading uses (messages; a message's role and tool_call_id) written
// twice or in another case, a role that is not a string, a tool message without a string tool_call_id, more than
// MaxToolCalls results after the last assistant message or an id longer than MaxToolIDLen. A request whose last
// message is the user's reports none, which is read: ok with no ids. The whole body is walked once; only the ids after
// the last assistant message are kept.
func ChatToolResults(body []byte) ([]string, bool) {
	var (
		ids  []string
		seen bool
	)
	w := newWalker(body)
	ok := w.object([]string{"messages"}, func(int) bool {
		seen = true
		return w.array(func() bool { return w.chatMessage(&ids) })
	})
	if !ok || !seen || !w.end() {
		return nil, false
	}
	return ids, true
}

// chatMessage reads the next value, one message of a request: a tool message adds its call id, an assistant message
// forgets the ids before it.
func (w *walker) chatMessage(ids *[]string) bool {
	var v [2]jsontext.Value // role, tool_call_id
	ok := w.object([]string{"role", "tool_call_id"}, func(i int) bool {
		var ok bool
		v[i], ok = w.value()
		return ok
	})
	if !ok {
		return false
	}
	role, ok := text(v[0])
	switch {
	case !ok:
		return false
	case role == "assistant":
		*ids = (*ids)[:0]
	case role == "tool":
		return addResultID(ids, v[1])
	}
	return true
}
