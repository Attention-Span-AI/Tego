// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"slices"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/sse"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// A stream that ended without stating its usage (the client left, the upstream or a cap cut it, or a Responses
// answer ended incomplete or failed with a null usage) is charged the most its request can have cost, and the
// record marks both counts as bounds (ADR 0037). The input bound is the request body's length in bytes: a text
// token is at least one byte, and the body holds every byte of text the model is given. The output bound is the
// maximum the request states, or the bytes the frames delivered where that is more: a server may apply another
// maximum than the one stated, or none. What such a server generated and no frame holds is counted nowhere. Where
// the request does not give the two there is no bound, and the answer stays unreadable:
//
//   - no stated maximum;
//   - content the server holds or computes: an earlier response or conversation by id, a prompt template, an item by
//     reference, an image, audio or a file, a tool the server runs;
//   - a member or an item kind not listed here, which may be any of those;
//   - a name written twice, or a body that is not one whole JSON object.

// Limits on the numbers a request states, past which they are not taken for a bound.
const (
	maxStatedOutput = 1 << 30
	maxChoices      = 128
)

// The request members that add nothing to the input past their own bytes. The maxima and n are read beside them.
var (
	chatMembers = []string{"model", "messages", "max_tokens", "max_completion_tokens", "n", "stream", "stream_options",
		"temperature", "top_p", "frequency_penalty", "presence_penalty", "stop", "seed", "logit_bias", "logprobs",
		"top_logprobs", "user", "safety_identifier", "prompt_cache_key", "prompt_cache_retention", "metadata", "store",
		"service_tier", "tools", "tool_choice", "parallel_tool_calls", "response_format", "reasoning_effort", "verbosity"}
	responsesMembers = []string{"model", "input", "instructions", "max_output_tokens", "stream", "stream_options",
		"temperature", "top_p", "top_logprobs", "user", "safety_identifier", "prompt_cache_key", "prompt_cache_retention",
		"metadata", "store", "service_tier", "tools", "tool_choice", "parallel_tool_calls", "max_tool_calls", "reasoning",
		"text", "truncation", "include", "background"}
	messageMembers = []string{"role", "content", "name", "tool_call_id", "tool_calls", "refusal", "reasoning_content",
		"function_call"}
)

// statedObject is a JSON object of a request, its members unread.
type statedObject = map[string]jsontext.Value

// decodeObject reads v as one JSON object. A name written twice anywhere inside it is an error: which of the two a
// server reads is not known.
func decodeObject(v []byte) (statedObject, bool) {
	var o statedObject
	return o, jsonv2.Unmarshal(v, &o) == nil && o != nil
}

// absent reports a member that is not there, or is null.
func absent(v jsontext.Value) bool { return len(v) == 0 || v.Kind() == 'n' }

// onlyMembers reports that o holds no member outside names, a null one aside. Names match as written, so a maximum
// spelled in another case is a member nobody knows.
func onlyMembers(o statedObject, names []string) bool {
	for name, v := range o {
		if !absent(v) && !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

// requestBound is the usage a request can at most have spent, and false when its bytes do not say.
func requestBound(kind pathKind, req *derive.Message) (record.Usage, bool) {
	var none record.Usage
	if req.Truncated || (req.ContentEncoding != "" && !req.Decoded) || len(req.Body) > MaxBody {
		return none, false
	}
	o, ok := decodeObject(req.Body)
	if !ok {
		return none, false
	}
	var output int
	if kind == pathChat {
		output, ok = chatOutputBound(o)
		ok = ok && onlyMembers(o, chatMembers) && chatMessagesAreText(o["messages"])
	} else {
		output, ok = statedCount(o["max_output_tokens"], maxStatedOutput)
		ok = ok && onlyMembers(o, responsesMembers) && inputIsText(o["input"])
	}
	if !ok || !toolsAreTheClients(o["tools"]) {
		return none, false
	}
	u := record.Usage{Input: len(req.Body), Output: output, InputBound: true, OutputBound: true}
	// A tier dearer than the plain one costs more per token than the table says (record.Usage.Modified).
	if tier := o["service_tier"]; !absent(tier) {
		s, ok := text(tier)
		u.Modified = !ok || (s != "default" && s != "auto" && s != "flex")
	}
	return u, true
}

// statedCount is a member that must state a whole number from 1 to most.
func statedCount(v jsontext.Value, most int) (int, bool) {
	n, ok := integer(v, most)
	return n, ok && n > 0
}

// chatOutputBound is n choices of the larger of the maxima a chat completion states: a server may read either.
func chatOutputBound(o statedObject) (int, bool) {
	most := 0
	for _, name := range []string{"max_tokens", "max_completion_tokens"} {
		if v := o[name]; !absent(v) {
			n, ok := statedCount(v, maxStatedOutput)
			if !ok {
				return 0, false
			}
			most = max(most, n)
		}
	}
	choices := 1
	if v := o["n"]; !absent(v) {
		var ok bool
		if choices, ok = statedCount(v, maxChoices); !ok {
			return 0, false
		}
	}
	if most == 0 || most > maxStatedOutput/choices {
		return 0, false
	}
	return most * choices, true
}

// every reports that v is absent, a string (where asString allows one), or an array whose elements are all objects ok
// accepts.
func every(v jsontext.Value, asString bool, ok func(statedObject) bool) bool {
	switch {
	case absent(v):
		return true
	case v.Kind() == '"':
		return asString
	}
	var elements []jsontext.Value
	if jsonv2.Unmarshal(v, &elements) != nil {
		return false
	}
	for _, element := range elements {
		if o, isObject := decodeObject(element); !isObject || !ok(o) {
			return false
		}
	}
	return true
}

// isText reports a message's content or a call's output that is text: a string, nothing, or parts of the text kinds.
func isText(v jsontext.Value) bool {
	return every(v, true, func(part statedObject) bool {
		typ, _ := text(part["type"])
		switch typ {
		case "text", "input_text", "output_text", "refusal":
			return onlyMembers(part, []string{"type", "text", "refusal", "annotations", "logprobs"})
		}
		return false
	})
}

func chatMessagesAreText(v jsontext.Value) bool {
	return every(v, false, func(m statedObject) bool {
		return onlyMembers(m, messageMembers) && isText(m["content"])
	})
}

// inputIsText reports a Responses input whose every item carries its own text: a message with its content, or a
// function or custom tool call and its output. A reasoning item is not one: what it stands for is not in its bytes.
func inputIsText(v jsontext.Value) bool {
	return every(v, true, func(item statedObject) bool {
		typ := "message"
		if t := item["type"]; !absent(t) {
			typ, _ = text(t)
		}
		switch typ {
		case "message":
			return !absent(item["content"]) && isText(item["content"])
		case itemFunctionCall, itemCustomToolCall:
			return true
		case itemFunctionCallOutput, itemCustomToolCallOutput:
			return isText(item["output"])
		}
		return false
	})
}

// toolsAreTheClients reports that every declared tool is one the client runs from its own definition.
func toolsAreTheClients(v jsontext.Value) bool {
	return every(v, false, func(tool statedObject) bool {
		typ, _ := text(tool["type"])
		return typ == "function" || typ == "custom"
	})
}

// wholeFrames is body up to the end of its last complete frame: what follows was never handed to a reader of the
// stream.
func wholeFrames(body []byte) []byte {
	end := 0
	for rest := sse.WithoutBOM(body); len(rest) > 0; {
		line, after, terminated := sse.CutLine(rest)
		if rest = after; len(line) == 0 && terminated {
			end = len(body) - len(rest)
		}
	}
	return body[:end]
}

// stated is what the frames of a stream that was not read to its end say about it: the answer's id and model, the
// largest counts any of them states, whether the first chat choice (the one calls are read from) finished, and the
// bytes generated that they carry. false when a frame cannot be read.
type stated struct {
	id, model string
	usage     record.Usage
	finished  bool
	// A chat stream's choices; a Responses stream's deltas, its items and the closing event's output, the last three
	// each saying the same text again.
	chunks, deltas, items, closing int
}

// generated is the bytes of generated text the frames carry.
func (s *stated) generated() int { return max(s.chunks, s.deltas, s.items, s.closing) }

// notGenerated are the members of an answer's parts whose strings the model did not generate, or that spell what it
// did a second time: the API's labels and ids, and the log probabilities.
var notGenerated = []string{"role", "type", "id", "call_id", "status", "logprobs"}

// countBytes adds to n the length of every string in v outside notGenerated: text, reasoning, refusals, tool names and
// arguments, under whatever member a server writes them.
func countBytes(n *int, v jsontext.Value) error {
	if absent(v) {
		return nil
	}
	var x any
	if err := jsonv2.Unmarshal(v, &x, asWritten); err != nil {
		return err
	}
	*n += stringBytes(x)
	return nil
}

func stringBytes(v any) int {
	n := 0
	switch x := v.(type) {
	case string:
		n = len(x)
	case []any:
		for _, element := range x {
			n += stringBytes(element)
		}
	case map[string]any:
		for name, member := range x {
			if !slices.Contains(notGenerated, name) {
				n += stringBytes(member)
			}
		}
	}
	return n
}

func readStated(kind pathKind, frames []byte, wireSSE bool) (stated, bool) {
	var s stated
	err := scanSSE(frames, wireSSE, func(f frame) error {
		data, skip, err := payload(f.data)
		if skip || err != nil {
			return err
		}
		if kind == pathResponses {
			return s.readEvent(data)
		}
		return s.readChunk(data)
	})
	return s, err == nil
}

func (s *stated) readChunk(data []byte) error {
	var chunk chatBody
	if err := unmarshal(data, &chunk, chatShape); err != nil {
		return err
	}
	var choices struct {
		Choices []struct {
			Index  int            `json:"index"`
			Finish *string        `json:"finish_reason"`
			Delta  jsontext.Value `json:"delta"`
			// Not the reference's: a server that sends the whole message in a chunk.
			Message jsontext.Value `json:"message"`
		} `json:"choices"`
	}
	if err := jsonv2.Unmarshal(data, &choices, asWritten); err != nil {
		return err
	}
	for _, c := range choices.Choices {
		s.finished = s.finished || (c.Index == 0 && c.Finish != nil)
		if err := errors.Join(countBytes(&s.chunks, c.Delta), countBytes(&s.chunks, c.Message)); err != nil {
			return err
		}
	}
	if chunk.Usage != nil {
		u, err := chunk.Usage.record()
		if err != nil {
			return err
		}
		s.count(u)
	}
	s.name(chunk.ID, chunk.Model)
	return nil
}

func (s *stated) readEvent(data []byte) error {
	var ev respEvent
	if err := unmarshal(data, &ev, eventShape); err != nil {
		return err
	}
	if err := s.countEventText(data); err != nil {
		return err
	}
	if len(ev.Response) == 0 {
		return nil
	}
	var b respBody
	if err := unmarshal(ev.Response, &b, respShape); err != nil {
		return err
	}
	if b.Usage != nil {
		u, err := b.Usage.record()
		if err != nil {
			return err
		}
		s.count(u)
	}
	s.name(b.ID, b.Model)
	return nil
}

// countEventText adds the generated text one Responses stream event carries.
func (s *stated) countEventText(data []byte) error {
	var parts struct {
		Delta    jsontext.Value `json:"delta"`
		Item     jsontext.Value `json:"item"`
		Response struct {
			Output jsontext.Value `json:"output"`
		} `json:"response"`
	}
	if err := jsonv2.Unmarshal(data, &parts, asWritten); err != nil {
		return err
	}
	return errors.Join(countBytes(&s.deltas, parts.Delta), countBytes(&s.items, parts.Item),
		countBytes(&s.closing, parts.Response.Output))
}

func (s *stated) name(id, model string) {
	if s.id == "" {
		s.id = id
	}
	if s.model == "" {
		s.model = model
	}
}

func (s *stated) count(u record.Usage) {
	s.usage.Input = max(s.usage.Input, u.Input)
	s.usage.Output = max(s.usage.Output, u.Output)
	s.usage.CacheRead = max(s.usage.CacheRead, u.CacheRead)
	s.usage.CacheWrite = max(s.usage.CacheWrite, u.CacheWrite)
}

// bounded is the facts of a streamed model turn that stated no usage of its own, charged its request's bound, and
// false when there is none. A cut stream's tool calls are the ones its complete frames carry whole: limits.repeats
// counts them, so cancelling once a call has arrived passes nothing. Where a call may not be whole, or cannot be
// read, there is no bound either.
func (p *Parser) bounded(kind pathKind, req, resp *derive.Message) (derive.Facts, bool) {
	none := derive.Facts{}
	if !derive.Success(resp.Status) || len(resp.Body) > MaxBody ||
		!isStream(resp.SSE, resp.Header.Get("Content-Type"), resp.Body) {
		return none, false
	}
	usage, ok := requestBound(kind, req)
	if !ok {
		return none, false
	}
	frames := resp.Body
	if resp.Truncated {
		frames = wholeFrames(frames)
	}
	said, ok := readStated(kind, frames, resp.WireSSE)
	if !ok {
		return none, false
	}
	usage.Input = max(usage.Input, said.usage.Input+said.usage.CacheRead+said.usage.CacheWrite)
	usage.Output = max(usage.Output, said.usage.Output, said.generated())
	calls, ok := toolCalls(kind, true, frames, resp.WireSSE)
	if resp.Truncated && (!ok || (kind == pathChat && len(calls) > 0 && !said.finished)) {
		return none, false
	}
	if !ok || resp.Truncated {
		calls = append(calls, derive.Decision{Unparsed: true, Why: derive.WhySchema})
	}
	model := said.model
	if model == "" {
		model, _ = requestModel(req.Body)
	}
	return derive.Facts{ParserVersion: p.version, Stream: true, Model: model, ResponseID: said.id, Usage: &usage,
		Decisions: calls}, true
}
