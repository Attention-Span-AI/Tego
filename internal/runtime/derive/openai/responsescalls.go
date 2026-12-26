// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json/jsontext"
	"slices"
)

// Output item types read as tool calls. A function_call item holds its arguments as a string (arguments), a
// custom_tool_call its freeform input (input); both are read as the text the model wrote.
const (
	itemFunctionCall   = "function_call"
	itemCustomToolCall = "custom_tool_call"
)

// itemKind is what one output item of a Responses answer is to the call reader.
type itemKind int

const (
	itemOther itemKind = iota // a message, reasoning, a call the provider runs: no decision
	itemCall                  // a tool call the agent runs
	itemBad                   // not read: the answer's calls cannot be told
)

// responsesCalls reads the tool calls of a non-streamed Responses answer: the function_call and custom_tool_call
// items of its output array, in order. No output member, or a null one, is no calls.
func responsesCalls(body []byte) ([]toolCall, bool) {
	var calls []toolCall
	w := newWalker(body)
	ok := w.object([]string{"output"}, func(int) bool {
		var ok bool
		calls, ok = w.outputCalls()
		return ok
	})
	if !ok || !w.end() {
		return nil, false
	}
	return calls, true
}

// outputCalls reads the next value, an output array, for its calls.
func (w *walker) outputCalls() ([]toolCall, bool) {
	var calls []toolCall
	ok := w.optionalArray(func() bool {
		c, kind := w.outputItem()
		if kind == itemBad || (kind == itemCall && len(calls) == MaxToolCalls) {
			return false
		}
		if kind == itemCall {
			calls = append(calls, c)
		}
		return true
	})
	return calls, ok
}

// outputItem reads the next value, one output item.
func (w *walker) outputItem() (toolCall, itemKind) {
	var v [5]jsontext.Value // type, call_id, name, arguments, input
	ok := w.object([]string{"type", "call_id", "name", "arguments", "input"}, func(i int) bool {
		var ok bool
		v[i], ok = w.value()
		return ok
	})
	if !ok {
		return toolCall{}, itemBad
	}
	if v[0] == nil {
		return toolCall{}, itemOther
	}
	typ, ok := text(v[0])
	if !ok {
		return toolCall{}, itemBad
	}
	var args jsontext.Value
	switch typ {
	case itemFunctionCall:
		args = v[3]
	case itemCustomToolCall:
		args = v[4]
	default:
		if agentRunCall(typ) {
			return toolCall{}, itemBad
		}
		return toolCall{}, itemOther
	}
	id, ok1 := text(v[1])
	name, ok2 := text(v[2])
	arguments, ok3 := text(args)
	if !ok1 || !ok2 || !ok3 {
		return toolCall{}, itemBad
	}
	c, ok := newToolCall(id, name, arguments)
	if !ok {
		return toolCall{}, itemBad
	}
	return c, itemCall
}

// Responses stream events the call reader uses.
const (
	eventItemAdded = "response.output_item.added"
	eventItemDone  = "response.output_item.done"
)

// maxOutputIndex bounds an output_index; the index is only compared, never used to size anything.
const maxOutputIndex = 1 << 20

// event is what one frame of a Responses stream says that the call reader uses. Its members may come in any order, so
// each is read as it passes and judged once the object is whole.
type event struct {
	typ         string
	hasType     bool
	item        toolCall
	itemKind    itemKind
	hasItem     bool
	index       int
	hasIndex    bool
	completed   []toolCall // the calls of the response member's output
	hasResponse bool
}

// readEvent reads one frame's data. ok is false when a member it reads is not what the API writes, or the data is not
// one object; typ is then not to be trusted.
func readEvent(data []byte) (ev event, ok bool) {
	w := newWalker(data)
	ok = w.object([]string{"type", "item", "output_index", "response"}, func(i int) bool {
		switch i {
		case 0:
			v, ok := w.value()
			var typeOK bool
			ev.typ, typeOK = text(v)
			ev.hasType = true
			return ok && typeOK
		case 1:
			ev.hasItem = true
			ev.item, ev.itemKind = w.outputItem()
			return ev.itemKind != itemBad
		case 2:
			v, ok := w.value()
			var indexOK bool
			ev.hasIndex = true
			ev.index, indexOK = integer(v, maxOutputIndex)
			return ok && indexOK
		}
		ev.hasResponse = true
		return w.object([]string{"output"}, func(int) bool {
			var ok bool
			ev.completed, ok = w.outputCalls()
			return ok
		})
	})
	return ev, ok && w.end()
}

// responsesStreamCalls reads the tool calls of a streamed Responses answer. Each finished item arrives whole in a
// response.output_item.done event, and the completed response carries them again (some servers leave its output
// empty); the calls come from whichever states them, and two that both state them must agree. An item announced
// by an output_item.added event as a call that no later event finishes means the stream lost it, so it is not read.
func responsesStreamCalls(body []byte, wireSSE bool) ([]toolCall, bool) {
	var (
		done, completed []toolCall
		added           []string
		sawCompleted    bool
		indexes         = map[int]bool{}
	)
	err := scanSSE(body, wireSSE, func(f frame) error {
		data, skip, err := payload(f.data)
		if skip || err != nil {
			return err
		}
		ev, ok := readEvent(data)
		if !ok {
			return errUnreadEvent
		}
		typ := ev.typ
		if !ev.hasType {
			typ = f.name
		}
		switch typ {
		case eventItemAdded, eventItemDone:
			switch {
			case !ev.hasItem:
				return errUnreadEvent
			case ev.itemKind != itemCall:
				return nil
			case typ == eventItemAdded:
				if added = append(added, ev.item.id); len(added) > MaxToolCalls {
					return errUnreadEvent
				}
				return nil
			case len(done) == MaxToolCalls || (ev.hasIndex && indexes[ev.index]):
				return errUnreadEvent
			}
			if ev.hasIndex {
				indexes[ev.index] = true
			}
			done = append(done, ev.item)
		case EventResponseCompleted:
			if sawCompleted || !ev.hasResponse {
				return errUnreadEvent
			}
			sawCompleted, completed = true, ev.completed
		}
		return nil
	})
	if err != nil {
		return nil, false
	}
	var ok bool
	if done, ok = onePerID(done); !ok {
		return nil, false
	}
	if completed, ok = onePerID(completed); !ok {
		return nil, false
	}
	calls := done
	switch {
	case len(done) > 0 && len(completed) > 0 && !slices.Equal(done, completed):
		return nil, false
	case len(done) == 0:
		calls = completed
	}
	for _, id := range added {
		if !slices.ContainsFunc(calls, func(c toolCall) bool { return c.id == id }) {
			return nil, false
		}
	}
	return calls, true
}
