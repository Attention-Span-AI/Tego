// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json/jsontext"
	"net/http"
	"slices"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// ToolResults reads the tool call ids a model request reports results for (derive.RequestReader). Only a POST to
// one of the two endpoints whose answers are read for calls, whose body capture kept whole and decoded when it was
// coded, is read; every other request is not read and says so.
func (p *Parser) ToolResults(req *derive.Message) ([]string, bool) {
	if req == nil || req.Method != http.MethodPost || req.Truncated || (req.ContentEncoding != "" && !req.Decoded) {
		return nil, false
	}
	switch p.classify(req.Method, req.Path) {
	case pathResponses:
		return ResponsesToolResults(req.Body)
	case pathChat:
		return ChatToolResults(req.Body)
	}
	return nil, false
}

// Item types of a Responses request's input that report a tool's result.
const (
	itemFunctionCallOutput   = "function_call_output"
	itemCustomToolCallOutput = "custom_tool_call_output"
)

// ResponsesToolResults reads the call ids whose results a Responses API request body reports, each at the place of its
// last result. The input is a list of items, and the API puts no rule on where a result stands. A client that keeps no
// state on the server (Codex) sends the whole conversation every time, so the results of earlier turns come with it; the
// results this request reports are those after the last message of the user, the system or the developer, and a client
// that continues a stored response (previous_response_id) sends the results alone. Each id is listed once, and at most the
// last MaxToolCalls ids are kept.
//
// ok is false when the body cannot be read with certainty: not one JSON object, no input or a null one, an item that is
// not an object, a key the reading uses (input; an item's type, call_id and role) written twice or in another case
// (servers keep the first, keep the last or fold the case differently), a type or role that is not a string, a result
// without a string call_id, or an id longer than MaxToolIDLen. An input that is a plain text reports no result, which
// is read: ok with no ids. The whole body is walked once; only the ids after the last turn are kept.
func ResponsesToolResults(body []byte) ([]string, bool) {
	var (
		ids  []string
		seen bool
	)
	w := newWalker(body)
	ok := w.object([]string{"input"}, func(int) bool {
		seen = true
		switch w.dec.PeekKind() {
		case '"':
			return w.dec.SkipValue() == nil
		case '[':
			return w.array(func() bool { return w.inputItem(&ids) })
		}
		return false
	})
	if !ok || !seen || !w.end() {
		return nil, false
	}
	return ids, true
}

// inputItem reads the next value, one item of a Responses request's input. A message of the user, the system or the
// developer starts a new turn and forgets the ids before it; every other item (an assistant message, a call,
// reasoning, any type this parser does not know) is neutral, and a result adds its call id.
//
// Forgetting less is the safe direction: a result in the request proves its call finished, so reporting it again
// closes nothing that is open, while forgetting one leaves its window open and ties later actions to the wrong call.
// That is why the results are not cut at a call item: a client may record each call with its result next to it.
func (w *walker) inputItem(ids *[]string) bool {
	var v [3]jsontext.Value // type, call_id, role
	ok := w.object([]string{"type", "call_id", "role"}, func(i int) bool {
		var ok bool
		v[i], ok = w.value()
		return ok
	})
	if !ok {
		return false
	}
	typ := "message" // an item with no type is a message
	if v[0] != nil {
		if typ, ok = text(v[0]); !ok {
			return false
		}
	}
	switch typ {
	case "message":
		if v[2] == nil {
			return true
		}
		role, ok := text(v[2])
		if !ok {
			return false
		}
		if role == "user" || role == "system" || role == "developer" {
			*ids = (*ids)[:0]
		}
	case itemFunctionCallOutput, itemCustomToolCallOutput:
		return addResponsesResultID(ids, v[1])
	}
	return true
}

// addResponsesResultID adds the id v holds, which must be a string within the bound, to ids, once: an id already there
// moves to the end. At most the last MaxToolCalls distinct ids are kept and the oldest is dropped when one more arrives,
// so a long turn is still read: the results of the last answer are the last results of the input, and an answer holds at
// most MaxToolCalls calls.
func addResponsesResultID(ids *[]string, v jsontext.Value) bool {
	id, ok := text(v)
	if !ok || id == "" || len(id) > MaxToolIDLen {
		return false
	}
	if at := slices.Index(*ids, id); at >= 0 {
		// Stated again: it is the newest now, so one more id drops an older one and never this one.
		*ids = append(slices.Delete(*ids, at, at+1), id)
		return true
	}
	if len(*ids) == MaxToolCalls {
		*ids = slices.Delete(*ids, 0, 1)
	}
	*ids = append(*ids, id)
	return true
}

// addResultID adds the id v holds, which must be a string within the bound, to ids, which holds at most MaxToolCalls (a chat
// request: the API puts the tool messages right after the assistant message, so a full list is a request not to trust).
func addResultID(ids *[]string, v jsontext.Value) bool {
	id, ok := text(v)
	if !ok || id == "" || len(id) > MaxToolIDLen || len(*ids) == MaxToolCalls {
		return false
	}
	*ids = append(*ids, id)
	return true
}
