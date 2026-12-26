// SPDX-License-Identifier: AGPL-3.0-only

// Package cohere reads Cohere's chat API, version 2: POST /v2/chat, whole or streamed. From an answer it reads
// usage.billed_units (input_tokens and output_tokens, the units Cohere's reference calls billed) and usage.tokens (what
// the model used), and counts the larger of the two for input and for output apart, since billed units run far below the
// tokens used, so a limits.tokens or limits.cost_usd budget can count it (ADR 0037, amendment of 2026-12-21). An answer
// that states billed units only is counted at those units: it states nothing else. The answer states no model, so the
// model is the request's. The chat API's version 1 and Cohere's OpenAI compatible endpoints are not read here: the second
// is read by the openai parser, under provider openai.
//
// An answer billed for search units or classifications is marked Modified, which no price table prices. cached_tokens is
// not subtracted: Cohere's reference does not say whether the input count holds them, so they stay counted at the input
// rate, the larger charge. A stream is read by its message-end event; a stream without one is an answer cut short. A whole
// answer's tool calls are read from message.tool_calls (id, function name, arguments text), a stream's from its
// tool-call-start, -delta and -end events; an answer whose calls cannot be told keeps its usage and records one unparsed
// decision.
//
// It is dispatched to by the declared provider, models[] provider "cohere" (or the declared host), never by sniffing a
// body (R25).
//
// Imports: standard library, internal/runtime/derive (the Message, Facts and Parser contract), derive/sse, derive/wirejson,
// pkg/spec/record. Must not import: other providers
package cohere

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/sse"
	"github.com/attention-span-ai/tego/internal/runtime/derive/wirejson"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ParserVersion is stamped on every ssl_response this parser produces (R32, I6).
const ParserVersion = "cohere-2026-12-2"

// Provider is the models[] provider name this parser claims (R25).
const Provider = "cohere"

// ChatPath is the endpoint whose answers state usage.
const ChatPath = "/v2/chat"

// MaxBody is the largest response body this parser reads.
const MaxBody = 32 << 20

const (
	maxCount     = 1 << 40
	maxToolCalls = 256
	maxToolField = 256
)

// Parser reads Cohere exchanges. It is stateless and safe for concurrent use.
type Parser struct {
	hosts []string
}

// New returns the parser, claiming the declared hosts of models[] entries whose provider is cohere. It claims no host of
// its own.
func New(hosts ...string) *Parser {
	var all []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !slices.Contains(all, h) {
			all = append(all, h)
		}
	}
	return &Parser{hosts: all}
}

// Provider is the models[] provider name this parser claims.
func (p *Parser) Provider() string { return Provider }

// Hosts are the upstream hosts this parser claims.
func (p *Parser) Hosts() []string { return slices.Clone(p.hosts) }

// Version is the parser_version stamped on every ssl_response this parser produces.
func (p *Parser) Version() string { return ParserVersion }

type pathKind int

const (
	pathOther pathKind = iota
	pathChat
	pathSilent
)

func classify(method, target string) pathKind {
	_, target, ok := derive.SplitTarget(target)
	if !ok {
		return pathOther
	}
	p := derive.NormalizePath(target)
	switch {
	case derive.AmbiguousPath(p):
		return pathOther
	case (p == "" || p == "/") && (strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)):
		return pathSilent
	case p == ChatPath && strings.EqualFold(method, http.MethodPost):
		return pathChat
	}
	return pathOther
}

// Silent reports that the request spends nothing whatever its answer.
func (p *Parser) Silent(method, target string) bool { return classify(method, target) == pathSilent }

// number is a count Cohere writes as a JSON number, which its reference types as a float: it must be a whole,
// non-negative number.
type number = *float64

// usageBody is the usage object of an answer.
type usageBody struct {
	Billed *struct {
		Input   number `json:"input_tokens"`
		Output  number `json:"output_tokens"`
		Search  number `json:"search_units"`
		Classes number `json:"classifications"`
	} `json:"billed_units"`
	Tokens *struct {
		Input  number `json:"input_tokens"`
		Output number `json:"output_tokens"`
	} `json:"tokens"`
}

var shape = &wirejson.Shape{
	Names: []string{"id", "finish_reason", "message", "usage", "type", "delta"},
	Nested: map[string]*wirejson.Shape{
		"usage": {Names: []string{"billed_units", "tokens"}, Nested: map[string]*wirejson.Shape{
			"billed_units": {Names: []string{"input_tokens", "output_tokens", "search_units", "classifications"}},
			"tokens":       {Names: []string{"input_tokens", "output_tokens"}},
		}},
		"delta": {Names: []string{"finish_reason", "usage"}, Nested: map[string]*wirejson.Shape{
			"usage": {Names: []string{"billed_units", "tokens"}, Nested: map[string]*wirejson.Shape{
				"billed_units": {Names: []string{"input_tokens", "output_tokens", "search_units", "classifications"}},
				"tokens":       {Names: []string{"input_tokens", "output_tokens"}},
			}},
		}},
	},
}

// frame is the answer's object, or one event of its stream.
type frame struct {
	ID           string     `json:"id"`
	FinishReason string     `json:"finish_reason"`
	Type         string     `json:"type"`
	Usage        *usageBody `json:"usage"`
	Message      *struct {
		ToolCalls []struct {
			ID       string `json:"id"`
			Function *struct {
				Name      string         `json:"name"`
				Arguments jsontext.Value `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	} `json:"message"`
	Index *int `json:"index"`
	Delta *struct {
		FinishReason string         `json:"finish_reason"`
		Usage        *usageBody     `json:"usage"`
		Message      jsontext.Value `json:"message"`
	} `json:"delta"`
}

// Parse reads one request/response pair. POST /v2/chat carries a model turn; any other path is an error wrapping
// ErrSchema, which the Dispatcher turns into one unparsed decision and, answered 2xx, an unmetered exchange (R25). A 2xx
// answer that states no usage is the same; a non-2xx answer spent nothing and its body is not read.
func (p *Parser) Parse(req, resp *derive.Message) (derive.Facts, error) {
	facts := derive.Facts{ParserVersion: ParserVersion}
	if req == nil || resp == nil {
		return facts, derive.Preflight(Provider, req, resp, MaxBody)
	}
	switch classify(req.Method, req.Path) {
	case pathSilent:
		return facts, nil
	case pathOther:
		return facts, fmt.Errorf("%w: cohere: %s is not an endpoint this parser reads usage from", derive.ErrSchema,
			derive.Route(req.Method, req.Path))
	}
	if !derive.Success(resp.Status) {
		return facts, nil
	}
	if err := derive.Preflight(Provider, req, resp, MaxBody); err != nil {
		return facts, err
	}
	frames, stream, err := readFrames(resp.Body, resp.SSE || sniffSSE(resp.Body), resp.WireSSE)
	if err != nil {
		return facts, err
	}
	var (
		id, stop string
		usage    *usageBody
		calls    []toolCall
		callsOK  = true
		streamed streamedCalls
		ended    bool
	)
	for _, f := range frames {
		if id == "" {
			id = f.ID
		}
		switch {
		case stream && f.Type == "message-end":
			if f.Delta == nil || f.Delta.Usage == nil || ended {
				return facts, fmt.Errorf("%w: cohere: message-end without usage, or repeated", derive.ErrSchema)
			}
			usage, stop, ended = f.Delta.Usage, f.Delta.FinishReason, true
		case stream && strings.HasPrefix(f.Type, "tool-call"):
			streamed.event(f)
		case !stream:
			usage, stop = f.Usage, f.FinishReason
			calls, callsOK = wholeCalls(f)
		}
	}
	if stream && !ended {
		return facts, derive.CutOffError{Provider: Provider, Route: derive.Route(req.Method, req.Path)}
	}
	if stream {
		calls, callsOK = streamed.calls()
	}
	if usage == nil {
		return facts, fmt.Errorf("%w: cohere: %s answer without usage", derive.ErrSchema, derive.Route(req.Method, req.Path))
	}
	u, err := usage.record()
	if err != nil {
		return facts, err
	}
	facts.Stream, facts.ResponseID, facts.StopReason, facts.Usage = stream, id, stop, &u
	facts.Model, _ = requestModel(req.Body)
	if callsOK && onePerID(calls) {
		facts.Decisions = decisions(calls)
	} else {
		facts.Decisions = []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	}
	return facts, nil
}

// whole reads a count: present, whole and in range. A count the answer leaves out is absent, not zero.
func whole(what string, n number) (int, bool, error) {
	if n == nil {
		return 0, false, nil
	}
	v := *n
	if v < 0 || v > maxCount || v != math.Trunc(v) {
		return 0, false, fmt.Errorf("%w: cohere: %s is not a whole count the API states", derive.ErrSchema, what)
	}
	return int(v), true, nil
}

// largest is the greatest of the counts the answer states for one direction, each of them checked.
func largest(what string, counts []number) (int, error) {
	var most int
	for _, c := range counts {
		n, _, err := whole(what, c)
		if err != nil {
			return 0, err
		}
		most = max(most, n)
	}
	return most, nil
}

// record maps the usage onto the ledger's counters. The billed units run far below what the model used (Cohere's
// reference shows billed input 5 against 71 tokens), so each direction counts the larger of the billed units and the
// model's own counts; where the answer states billed units only, those are the count. One of the two must state both
// directions; a count either states wrongly makes the answer unreadable whichever is larger.
func (u *usageBody) record() (record.Usage, error) {
	billed := u.Billed != nil && u.Billed.Input != nil && u.Billed.Output != nil
	tokens := u.Tokens != nil && u.Tokens.Input != nil && u.Tokens.Output != nil
	if !billed && !tokens {
		return record.Usage{}, fmt.Errorf("%w: cohere: usage states neither billed_units nor tokens with input_tokens and output_tokens", derive.ErrSchema)
	}
	var ins, outs, extra []number
	if u.Billed != nil {
		ins, outs, extra = append(ins, u.Billed.Input), append(outs, u.Billed.Output), []number{u.Billed.Search, u.Billed.Classes}
	}
	if u.Tokens != nil {
		ins, outs = append(ins, u.Tokens.Input), append(outs, u.Tokens.Output)
	}
	i, err := largest("input_tokens", ins)
	if err != nil {
		return record.Usage{}, err
	}
	o, err := largest("output_tokens", outs)
	if err != nil {
		return record.Usage{}, err
	}
	res := record.Usage{Input: i, Output: o}
	for _, e := range extra {
		n, _, err := whole("a billed unit", e)
		if err != nil {
			return record.Usage{}, err
		}
		res.Modified = res.Modified || n > 0 // search units and classifications are billed per unit
	}
	return res, nil
}

// toolCall is one call the model asked for: its id, the tool and the sha256 of the arguments text.
type toolCall struct{ id, name, hash string }

func decisions(calls []toolCall) []derive.Decision {
	out := make([]derive.Decision, len(calls))
	for i, c := range calls {
		out[i] = derive.Decision{ToolUseID: c.id, Tool: c.name, InputHash: c.hash}
	}
	return out
}

func onePerID(calls []toolCall) bool {
	seen := make(map[string]bool, len(calls))
	for _, c := range calls {
		if seen[c.id] {
			return false
		}
		seen[c.id] = true
	}
	return len(calls) <= maxToolCalls
}

// wholeCalls reads message.tool_calls of a whole answer: every call needs an id, a function name and arguments text.
func wholeCalls(f frame) ([]toolCall, bool) {
	if f.Message == nil {
		return nil, true
	}
	var out []toolCall
	for _, c := range f.Message.ToolCalls {
		if c.Function == nil || c.ID == "" || len(c.ID) > maxToolField || c.Function.Name == "" || len(c.Function.Name) > maxToolField {
			return nil, false
		}
		args, ok := text(c.Function.Arguments)
		if !ok {
			return nil, false
		}
		sum := sha256.Sum256([]byte(args))
		out = append(out, toolCall{id: c.ID, name: c.Function.Name, hash: hex.EncodeToString(sum[:])})
	}
	return out, true
}

// streamedCalls puts a stream's tool calls together from their events, in the order they started. bad says an event
// did not fit: no call of the answer is then told.
type streamedCalls struct {
	all []*streamedCall
	bad bool
}

type streamedCall struct {
	index    int
	id, name string
	args     strings.Builder
	ended    bool
}

// event takes one tool-call-start, -delta or -end event. Its call is in delta.message.tool_calls, one object, which
// the reference also types as a list.
func (s *streamedCalls) event(f frame) {
	if s.bad || f.Index == nil {
		s.bad = true
		return
	}
	var open *streamedCall
	for _, c := range s.all {
		if c.index == *f.Index {
			open = c
		}
	}
	switch f.Type {
	case "tool-call-start":
		id, name, args, ok := callPart(f)
		if open != nil || !ok || id == "" || len(id) > maxToolField || name == "" || len(name) > maxToolField || len(s.all) == maxToolCalls {
			s.bad = true
			return
		}
		open = &streamedCall{index: *f.Index, id: id, name: name}
		open.args.WriteString(args)
		s.all = append(s.all, open)
	case "tool-call-delta":
		_, _, args, ok := callPart(f)
		if open == nil || open.ended || !ok {
			s.bad = true
			return
		}
		open.args.WriteString(args)
	case "tool-call-end":
		if open == nil || open.ended {
			s.bad = true
			return
		}
		open.ended = true
	default:
		s.bad = true
	}
}

// calls are the calls of a finished stream; ok is false when an event did not fit or a call did not end.
func (s *streamedCalls) calls() ([]toolCall, bool) {
	out := make([]toolCall, 0, len(s.all))
	for _, c := range s.all {
		if !c.ended {
			return nil, false
		}
		sum := sha256.Sum256([]byte(c.args.String()))
		out = append(out, toolCall{id: c.id, name: c.name, hash: hex.EncodeToString(sum[:])})
	}
	return out, !s.bad
}

// callPart reads the call, or the piece of one, an event carries: its arguments must be text where it states them.
func callPart(f frame) (id, name, args string, ok bool) {
	if f.Delta == nil {
		return "", "", "", false
	}
	var message struct {
		ToolCalls jsontext.Value `json:"tool_calls"`
	}
	if wirejson.Unmarshal(f.Delta.Message, &message, &wirejson.Shape{Names: []string{"tool_calls"}}) != nil {
		return "", "", "", false
	}
	one := message.ToolCalls
	if len(one) > 0 && one.Kind() == '[' {
		var list []jsontext.Value
		if jsonv2.Unmarshal(one, &list, wirejson.AsWritten) != nil || len(list) != 1 {
			return "", "", "", false
		}
		one = list[0]
	}
	var call struct {
		ID       string `json:"id"`
		Function *struct {
			Name      string         `json:"name"`
			Arguments jsontext.Value `json:"arguments"`
		} `json:"function"`
	}
	if wirejson.Unmarshal(one, &call, pieceShape) != nil || call.Function == nil {
		return "", "", "", false
	}
	if len(call.Function.Arguments) > 0 {
		if args, ok = text(call.Function.Arguments); !ok {
			return "", "", "", false
		}
	}
	return call.ID, call.Function.Name, args, true
}

var pieceShape = &wirejson.Shape{Names: []string{"id", "function"}, Nested: map[string]*wirejson.Shape{
	"function": {Names: []string{"name", "arguments"}}}}

// text decodes v, which must be a JSON string.
func text(v jsontext.Value) (string, bool) {
	var s string
	if len(v) == 0 || v.Kind() != '"' || jsonv2.Unmarshal(v, &s) != nil {
		return "", false
	}
	return s, true
}

func sniffSSE(body []byte) bool {
	body = bytes.TrimLeft(body, " \r\n\t")
	return bytes.HasPrefix(body, []byte("event:")) || bytes.HasPrefix(body, []byte("data:"))
}

// readFrames reads a whole answer's one object or a stream's events.
func readFrames(body []byte, streamed, wireSSE bool) (frames []frame, stream bool, err error) {
	if !streamed {
		var f frame
		if err := wirejson.Unmarshal(body, &f, shape); err != nil {
			return nil, false, fmt.Errorf("%w: cohere: chat body: %w", derive.ErrSchema, err)
		}
		return []frame{f}, false, nil
	}
	err = sse.Scan(body, wireSSE, func(e sse.Frame) error {
		data := bytes.TrimSpace(e.Data)
		if len(data) == 0 {
			return nil
		}
		var f frame
		if err := wirejson.Unmarshal(data, &f, shape); err != nil {
			return fmt.Errorf("%w: cohere: stream event: %w", derive.ErrSchema, err)
		}
		if f.Type == "" {
			f.Type = e.Name
		}
		frames = append(frames, f)
		return nil
	})
	return frames, true, err
}

// requestModel is the request's model as written: the top-level key spelled exactly model, a non-empty string, written
// once.
func requestModel(body []byte) (string, bool) {
	if len(body) == 0 || wirejson.Unique(body, &wirejson.Shape{Names: []string{"model"}}) != nil {
		return "", false
	}
	var req struct {
		Model string `json:"model"`
	}
	if jsonv2.Unmarshal(body, &req) != nil || req.Model == "" {
		return "", false
	}
	return req.Model, true
}

var (
	_ derive.Parser      = (*Parser)(nil)
	_ derive.SilentPaths = (*Parser)(nil)
)
