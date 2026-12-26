// SPDX-License-Identifier: AGPL-3.0-only

// Package ollama reads Ollama's own API: POST /api/chat and POST /api/generate, whole or streamed (newline-delimited
// JSON). From an answer it reads the counts of the final object, prompt_eval_count as the input and eval_count as the
// output, so a limits.tokens or limits.cost_usd budget can count it (ADR 0037, amendment of 2026-12-21). Ollama's OpenAI
// compatible endpoints are read by the openai parser, under provider openai.
//
// Both counts must be on the object that says done: true, and exactly one object may say it. A stream with none ended
// before its end (an answer cut short), and a line that is an error object is an answer whose spend cannot be read.
// A tool call has no id in Ollama's reference, so each call is read by its name and arguments alone, for
// limits.repeats. An answer with a call that cannot be told is counted and records one unparsed decision.
//
// It is dispatched to by the declared provider, models[] provider "ollama" (or the declared host), never by sniffing a
// body (R25).
//
// Imports: standard library, internal/runtime/derive (the Message, Facts and Parser contract), derive/wirejson,
// pkg/spec/record. Must not import: other providers
package ollama

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/wirejson"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ParserVersion is stamped on every ssl_response this parser produces (R32, I6).
const ParserVersion = "ollama-2026-12-2"

// Provider is the models[] provider name this parser claims (R25).
const Provider = "ollama"

// MaxBody is the largest response body this parser reads.
const MaxBody = 32 << 20

// maxCount is the largest token count read; past it the body is not one the API produces.
const maxCount = 1 << 40

// Parser reads Ollama exchanges. It is stateless and safe for concurrent use.
type Parser struct {
	hosts []string
}

// New returns the parser, claiming the declared hosts of models[] entries whose provider is ollama. It claims no host of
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
	pathModelTurn
	pathSilent
)

// classify names what a request reaches. The silent list is an allow-list: the health check, the model listing, the
// version and the running-model list, and the description of one model.
func classify(method, target string) pathKind {
	_, target, ok := derive.SplitTarget(target)
	if !ok {
		return pathOther
	}
	p := derive.NormalizePath(target)
	if derive.AmbiguousPath(p) {
		return pathOther
	}
	get := strings.EqualFold(method, http.MethodGet) || strings.EqualFold(method, http.MethodHead)
	post := strings.EqualFold(method, http.MethodPost)
	switch {
	case (p == "" || p == "/") && get:
		return pathSilent
	case get && (p == "/api/tags" || p == "/api/version" || p == "/api/ps"):
		return pathSilent
	case post && p == "/api/show":
		return pathSilent
	case post && (p == "/api/chat" || p == "/api/generate"):
		return pathModelTurn
	}
	return pathOther
}

// Silent reports that the request spends nothing whatever its answer.
func (p *Parser) Silent(method, target string) bool { return classify(method, target) == pathSilent }

// object is as much of one answer object as the budgets need.
type object struct {
	Model           string         `json:"model"`
	Done            *bool          `json:"done"`
	PromptEvalCount *int           `json:"prompt_eval_count"`
	EvalCount       *int           `json:"eval_count"`
	DoneReason      string         `json:"done_reason"`
	Error           jsontext.Value `json:"error"`
	Message         *struct {
		ToolCalls jsontext.Value `json:"tool_calls"`
	} `json:"message"`
}

var shape = &wirejson.Shape{Names: []string{"model", "done", "prompt_eval_count", "eval_count", "done_reason", "error", "message"}}

// Parse reads one request/response pair. /api/chat and /api/generate carry a model turn; a path that spends nothing
// parses to the version stamp alone; any other path is an error wrapping ErrSchema, which the Dispatcher turns into one
// unparsed decision and, answered 2xx, an unmetered exchange (R25). A non-2xx answer spent nothing and its body is not
// read.
func (p *Parser) Parse(req, resp *derive.Message) (derive.Facts, error) {
	facts := derive.Facts{ParserVersion: ParserVersion}
	if req == nil || resp == nil {
		return facts, derive.Preflight(Provider, req, resp, MaxBody)
	}
	switch classify(req.Method, req.Path) {
	case pathSilent:
		return facts, nil
	case pathOther:
		return facts, fmt.Errorf("%w: ollama: %s is not an endpoint this parser reads usage from", derive.ErrSchema,
			derive.Route(req.Method, req.Path))
	}
	if !derive.Success(resp.Status) {
		return facts, nil
	}
	if err := derive.Preflight(Provider, req, resp, MaxBody); err != nil {
		return facts, err
	}
	objs, err := readObjects(resp.Body)
	if err != nil {
		return facts, err
	}
	var (
		final  *object
		model  string
		calls  []derive.Decision
		unread bool
	)
	for i := range objs {
		o := &objs[i]
		if len(o.Error) > 0 && o.Error.Kind() != 'n' {
			return facts, fmt.Errorf("%w: ollama: the answer holds an error object", derive.ErrSchema)
		}
		if o.Model != "" {
			if model != "" && model != o.Model {
				return facts, fmt.Errorf("%w: ollama: stream changed model", derive.ErrSchema)
			}
			model = o.Model
		}
		if o.Message != nil {
			var ok bool
			calls, ok = readCalls(calls, o.Message.ToolCalls)
			unread = unread || !ok
		}
		if o.Done != nil && *o.Done {
			if final != nil {
				return facts, fmt.Errorf("%w: ollama: more than one object says done", derive.ErrSchema)
			}
			final = o
		}
	}
	if final == nil {
		return facts, derive.CutOffError{Provider: Provider, Route: derive.Route(req.Method, req.Path)}
	}
	if final.PromptEvalCount == nil || final.EvalCount == nil {
		return facts, fmt.Errorf("%w: ollama: the final object requires prompt_eval_count and eval_count", derive.ErrSchema)
	}
	if in, out := *final.PromptEvalCount, *final.EvalCount; in < 0 || out < 0 || in > maxCount || out > maxCount {
		return facts, fmt.Errorf("%w: ollama: a count is negative or past any the API states", derive.ErrSchema)
	}
	facts.Stream = len(objs) > 1
	facts.Model, facts.StopReason = model, final.DoneReason
	facts.Usage = &record.Usage{Input: *final.PromptEvalCount, Output: *final.EvalCount}
	facts.Decisions = calls
	if unread {
		facts.Decisions = []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	}
	return facts, nil
}

// readObjects reads the body as the JSON values it holds, one for a whole answer and one per line for a stream; each
// must be an object.
func readObjects(body []byte) ([]object, error) {
	dec := jsontext.NewDecoder(bytes.NewReader(body), wirejson.AsWritten)
	var out []object
	for {
		v, err := dec.ReadValue()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: ollama: answer body: %w", derive.ErrSchema, err)
		}
		var o object
		if err := wirejson.Unmarshal(v, &o, shape); err != nil || v.Kind() != '{' {
			return nil, fmt.Errorf("%w: ollama: answer object: %v", derive.ErrSchema, err)
		}
		if len(out) == 1<<20 {
			return nil, fmt.Errorf("%w: ollama: answer holds too many objects", derive.ErrSchema)
		}
		out = append(out, o)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: ollama: empty answer body", derive.ErrSchema)
	}
	return out, nil
}

// readCalls appends the calls of one message's tool_calls to all, in wire order; ok is false for one that cannot be
// told: tool_calls that is no list, a call with no function name, or with arguments that are no object.
func readCalls(all []derive.Decision, raw jsontext.Value) (_ []derive.Decision, ok bool) {
	if len(raw) == 0 || raw.Kind() == 'n' {
		return all, true
	}
	var list []jsontext.Value
	if raw.Kind() != '[' || jsonv2.Unmarshal(raw, &list, wirejson.AsWritten) != nil {
		return all, false
	}
	for _, one := range list {
		var call struct {
			Function *struct {
				Name      string         `json:"name"`
				Arguments jsontext.Value `json:"arguments"`
			} `json:"function"`
		}
		if wirejson.Unmarshal(one, &call, callShape) != nil || call.Function == nil {
			return all, false
		}
		args := call.Function.Arguments
		d, named := derive.NamedCall(call.Function.Name, args)
		if !named || (len(args) > 0 && args.Kind() != '{') || len(all) == derive.MaxNamedCalls {
			return all, false
		}
		all = append(all, d)
	}
	return all, true
}

var callShape = &wirejson.Shape{Names: []string{"function"}, Nested: map[string]*wirejson.Shape{
	"function": {Names: []string{"name", "arguments"}}}}

var (
	_ derive.Parser      = (*Parser)(nil)
	_ derive.SilentPaths = (*Parser)(nil)
)
