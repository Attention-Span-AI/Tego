// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json/jsontext"
	"hash"
	"sort"
)

// chatToolType is the only kind of tool call this parser reads from a chat completion; a server that leaves the type
// out is read as having written it. A custom tool call or any other kind is a call it does not read.
const chatToolType = "function"

// chatCalls reads the tool calls of a non-streamed chat completion: the tool_calls of the message of its first choice
// (index 0, or no index), in order. A client acts on the first choice, and a call in any other choice would be one we
// cannot say was run, nor that it was not, so an answer with one is not read.
func chatCalls(body []byte) ([]toolCall, bool) {
	var calls []toolCall
	firstSeen := false
	w := newWalker(body)
	ok := w.object([]string{"choices"}, func(int) bool {
		return w.optionalArray(func() bool {
			index, here, ok := w.chatChoice()
			switch {
			case !ok:
				return false
			case index != 0:
				return len(here) == 0
			case len(here) > 0 && firstSeen:
				return false // two first choices that both call
			}
			firstSeen = firstSeen || len(here) > 0
			calls = append(calls, here...)
			return true
		})
	})
	if !ok || !w.end() {
		return nil, false
	}
	return calls, true
}

// chatChoice reads the next value, one choice of a chat completion: its index (0 when it names none) and the calls of
// its message.
func (w *walker) chatChoice() (index int, calls []toolCall, ok bool) {
	ok = w.object([]string{"index", "message"}, func(i int) bool {
		if i == 0 {
			v, ok := w.value()
			if ok {
				index, ok = integer(v, MaxToolCalls)
			}
			return ok
		}
		return w.object([]string{"tool_calls", "function_call"}, func(j int) bool {
			if j == 1 {
				// The deprecated single function call has no id to tie a result to, so it is not read.
				return w.dec.PeekKind() == 'n' && w.dec.SkipValue() == nil
			}
			return w.optionalArray(func() bool {
				name, id, args, ok := w.chatToolCall()
				if !ok || len(calls) == MaxToolCalls {
					return false
				}
				c, ok := newToolCall(id, name, args)
				calls = append(calls, c)
				return ok
			})
		})
	})
	return index, calls, ok
}

// chatToolCall reads the next value, one tool call of a message: its id, the function's name and its arguments text.
func (w *walker) chatToolCall() (name, id, args string, ok bool) {
	var v [3]jsontext.Value // id, type, function
	var fn [2]jsontext.Value
	ok = w.object([]string{"id", "type", "function"}, func(i int) bool {
		if i != 2 {
			var ok bool
			v[i], ok = w.value()
			return ok
		}
		return w.object([]string{"name", "arguments"}, func(j int) bool {
			var ok bool
			fn[j], ok = w.value()
			return ok
		})
	})
	if !ok || !chatToolTypeOK(v[1]) {
		return "", "", "", false
	}
	id, ok1 := text(v[0])
	name, ok2 := text(fn[0])
	args, ok3 := text(fn[1])
	return name, id, args, ok1 && ok2 && ok3
}

func chatToolTypeOK(v jsontext.Value) bool {
	if v == nil || string(v) == "null" {
		return true
	}
	typ, ok := text(v)
	return ok && typ == chatToolType
}

// pendingCall is a streamed tool call as far as its chunks have gone: the arguments are hashed as they come, never kept.
type pendingCall struct {
	id, name string
	h        hash.Hash
}

// chatStreamCalls reads the tool calls of a streamed chat completion. The chunks carry each call by its index in
// the message: the first names the id and the function, and the arguments text arrives in pieces, which are hashed in
// order as they pass, so the call is the one a whole answer would give. A chunk that is no object this reader
// understands, a call whose id or name changes or never comes, an index past MaxToolCalls, or a piece in any choice but the first
// leaves the answer unread.
func chatStreamCalls(body []byte, wireSSE bool) ([]toolCall, bool) {
	pending := map[int]*pendingCall{}
	err := scanSSE(body, wireSSE, func(f frame) error {
		data, skip, err := payload(f.data)
		if skip || err != nil {
			return err
		}
		w := newWalker(data)
		ok := w.object([]string{"choices"}, func(int) bool {
			return w.optionalArray(func() bool { return w.chatDelta(pending) })
		})
		if !ok || !w.end() {
			return errUnreadEvent
		}
		return nil
	})
	if err != nil {
		return nil, false
	}
	indexes := make([]int, 0, len(pending))
	for i := range pending {
		indexes = append(indexes, i)
	}
	sort.Ints(indexes)
	calls := make([]toolCall, 0, len(indexes))
	for _, i := range indexes {
		c, ok := makeToolCall(pending[i].id, pending[i].name, pending[i].h)
		if !ok {
			return nil, false
		}
		calls = append(calls, c)
	}
	if len(calls) == 0 {
		return nil, true
	}
	return calls, true
}

// chatDelta reads the next value, one choice of a chunk, and adds the tool call pieces of its delta to pending. A choice
// that names no index is the first. Only the first choice is read for calls: a piece of any other choice leaves the
// answer unread (see chatCalls).
func (w *walker) chatDelta(pending map[int]*pendingCall) bool {
	var index, carried = 0, false
	ok := w.object([]string{"index", "delta"}, func(i int) bool {
		if i == 0 {
			v, ok := w.value()
			if ok {
				index, ok = integer(v, MaxToolCalls)
			}
			return ok
		}
		return w.object([]string{"tool_calls", "function_call"}, func(j int) bool {
			if j == 1 {
				return w.dec.PeekKind() == 'n' && w.dec.SkipValue() == nil
			}
			return w.optionalArray(func() bool {
				carried = true
				return w.chatPiece(pending)
			})
		})
	})
	return ok && (index == 0 || !carried)
}

// chatPiece reads the next value, one tool call piece of a delta, into pending.
func (w *walker) chatPiece(pending map[int]*pendingCall) bool {
	var (
		pos      = -1
		id, typ  jsontext.Value
		name     jsontext.Value
		fragment string
	)
	ok := w.object([]string{"index", "id", "type", "function"}, func(i int) bool {
		var ok bool
		switch i {
		case 0:
			var v jsontext.Value
			v, ok = w.value()
			if ok {
				pos, ok = integer(v, MaxToolCalls-1)
			}
		case 1:
			id, ok = w.value()
		case 2:
			typ, ok = w.value()
		default:
			ok = w.object([]string{"name", "arguments"}, func(j int) bool {
				var v jsontext.Value
				var ok bool
				v, ok = w.value()
				if !ok {
					return false
				}
				if j == 0 {
					name = v
					return true
				}
				if string(v) == "null" {
					return true
				}
				fragment, ok = text(v)
				return ok
			})
		}
		return ok
	})
	if !ok || pos < 0 || !chatToolTypeOK(typ) {
		return false
	}
	p := pending[pos]
	if p == nil {
		p = &pendingCall{h: newHash()}
		pending[pos] = p
	}
	return p.add(id, name, fragment)
}

// add records the pieces of one chunk: the id and the name may be repeated by a server on each chunk, but may not change.
func (p *pendingCall) add(id, name jsontext.Value, fragment string) bool {
	for _, part := range []struct {
		v   jsontext.Value
		dst *string
	}{{id, &p.id}, {name, &p.name}} {
		if part.v == nil || string(part.v) == "null" {
			continue
		}
		s, ok := text(part.v)
		if !ok || s == "" || (*part.dst != "" && *part.dst != s) {
			return false
		}
		*part.dst = s
	}
	p.h.Write([]byte(fragment))
	return true
}
