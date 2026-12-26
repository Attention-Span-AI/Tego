// SPDX-License-Identifier: AGPL-3.0-only

package gemini

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/sse"
	"github.com/attention-span-ai/tego/internal/runtime/derive/wirejson"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ParserVersion is stamped on every ssl_response this parser produces (R32, I6). It is bumped whenever the wire shape the
// parser depends on changes.
const ParserVersion = "gemini-2026-12-2"

// Provider is the models[] provider name this parser claims (R25).
const Provider = "gemini"

// MaxBody is the largest response body this parser reads; a body past it is an answer whose spend cannot be read.
const MaxBody = 32 << 20

// maxCount is the largest token count read. The API's counts are far below it; a count past it is a body the API does
// not produce, and is refused so a sum of counts cannot wrap.
const maxCount = 1 << 40

// Parser reads Gemini exchanges. It is stateless and safe for concurrent use.
type Parser struct {
	hosts []string
}

// New returns the parser, claiming the declared hosts of models[] entries whose provider is gemini. It claims no host of
// its own: a contract says which endpoints are Gemini's, and Tego does not guess it from a host name.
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

// Silent reports that the request spends nothing whatever its answer (a model listing, a token count).
func (p *Parser) Silent(method, target string) bool {
	kind, _ := classify(method, target)
	return kind == pathSilent
}

// Parse reads one request/response pair. generateContent and streamGenerateContent carry a model turn; a path that
// spends nothing parses to the version stamp alone; any other path is an error wrapping ErrSchema, which the Dispatcher
// turns into one unparsed decision and, answered 2xx, an unmetered exchange (R25). A 2xx answer that states no usage is
// the same; a non-2xx answer that states none spent nothing.
func (p *Parser) Parse(req, resp *derive.Message) (derive.Facts, error) {
	facts := derive.Facts{ParserVersion: ParserVersion}
	if req == nil || resp == nil {
		return facts, derive.Preflight(Provider, req, resp, MaxBody)
	}
	kind, pathModel := classify(req.Method, req.Path)
	switch kind {
	case pathSilent:
		return facts, nil
	case pathOther:
		return facts, fmt.Errorf("%w: gemini: %s is not an endpoint this parser reads usage from", derive.ErrSchema,
			derive.Route(req.Method, req.Path))
	}
	if err := derive.Preflight(Provider, req, resp, MaxBody); err != nil {
		return facts, err
	}
	chunks, err := readChunks(resp.Body, kind == pathStream, resp.WireSSE)
	if err != nil {
		return facts, err
	}
	var (
		id, model string
		usage     *record.Usage
		last      counters
		calls     []derive.Decision
		unread    bool
	)
	for i, c := range chunks {
		if c.ResponseID != "" {
			if id != "" && id != c.ResponseID {
				return facts, fmt.Errorf("%w: gemini: stream changed response id", derive.ErrSchema)
			}
			id = c.ResponseID
		}
		if c.ModelVersion != "" {
			if model != "" && model != c.ModelVersion {
				return facts, fmt.Errorf("%w: gemini: stream changed model", derive.ErrSchema)
			}
			model = c.ModelVersion
		}
		var ok bool
		calls, ok = c.calls(calls)
		unread = unread || !ok
		if c.Usage == nil {
			continue
		}
		now, err := c.Usage.counters()
		if err != nil {
			return facts, err
		}
		if i > 0 && usage != nil && now.fellFrom(last) {
			return facts, fmt.Errorf("%w: gemini: stream usage is not cumulative", derive.ErrSchema)
		}
		u := now.usage()
		usage, last = &u, now
	}
	if usage == nil {
		if !derive.Success(resp.Status) {
			facts.Stream = kind == pathStream
			return facts, nil // an error answer: the status is the fact, and nothing was spent
		}
		return facts, fmt.Errorf("%w: gemini: %s answer without usageMetadata", derive.ErrSchema, derive.Route(req.Method, req.Path))
	}
	if model == "" {
		model = pathModel
	}
	facts.Stream, facts.Model, facts.ResponseID, facts.Usage = kind == pathStream, model, id, usage
	facts.Decisions = calls
	if unread {
		// The usage is kept, and the answer says in one unparsed decision that it was not read for calls.
		facts.Decisions = []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	}
	return facts, nil
}

// chunk is as much of a GenerateContentResponse, or of one of a stream's chunks, as the budgets need.
type chunk struct {
	ResponseID   string         `json:"responseId"`
	ModelVersion string         `json:"modelVersion"`
	Usage        *usageMetadata `json:"usageMetadata"`
	Candidates   []struct {
		Index   jsontext.Value `json:"index"`
		Content *struct {
			Parts []struct {
				FunctionCall jsontext.Value `json:"functionCall"`
			} `json:"parts"`
		} `json:"content"`
	} `json:"candidates"`
}

// usageMetadata is the UsageMetadata object.
type usageMetadata struct {
	Prompt     *int   `json:"promptTokenCount"`
	Cached     *int   `json:"cachedContentTokenCount"`
	Candidates *int   `json:"candidatesTokenCount"`
	ToolUse    *int   `json:"toolUsePromptTokenCount"`
	Thoughts   *int   `json:"thoughtsTokenCount"`
	Total      *int   `json:"totalTokenCount"`
	Tier       string `json:"serviceTier"`
}

var shape = &wirejson.Shape{
	Names: []string{"responseId", "modelVersion", "usageMetadata"},
	Nested: map[string]*wirejson.Shape{"usageMetadata": {Names: []string{
		"promptTokenCount", "cachedContentTokenCount", "candidatesTokenCount", "toolUsePromptTokenCount",
		"thoughtsTokenCount", "totalTokenCount", "serviceTier"}}},
}

// calls appends the chunk's function calls to all, in wire order; ok is false for one that cannot be told: in a
// candidate past the first (only the first is the reply a client runs), streamed in pieces (partialArgs, willContinue),
// with no name, or with args that are no object. A function call's id is not kept: no request is read for its results.
func (c *chunk) calls(all []derive.Decision) (_ []derive.Decision, ok bool) {
	for i, cand := range c.Candidates {
		if cand.Content == nil {
			continue
		}
		for _, part := range cand.Content.Parts {
			if len(part.FunctionCall) == 0 || part.FunctionCall.Kind() == 'n' {
				continue
			}
			var call struct {
				Name         string         `json:"name"`
				Args         jsontext.Value `json:"args"`
				PartialArgs  jsontext.Value `json:"partialArgs"`
				WillContinue bool           `json:"willContinue"`
			}
			first := i == 0 && (len(cand.Index) == 0 || string(cand.Index) == "0")
			if !first || wirejson.Unmarshal(part.FunctionCall, &call, callShape) != nil || len(call.PartialArgs) > 0 ||
				call.WillContinue || (len(call.Args) > 0 && call.Args.Kind() != '{') {
				return all, false
			}
			d, named := derive.NamedCall(call.Name, call.Args)
			if !named || len(all) == derive.MaxNamedCalls {
				return all, false
			}
			all = append(all, d)
		}
	}
	return all, true
}

var callShape = &wirejson.Shape{Names: []string{"name", "args", "partialArgs", "willContinue"}}

// counters are the five token counts of one usageMetadata, a count the object leaves out being 0, as the API leaves
// out a zero.
type counters struct {
	prompt, cached, candidates, toolUse, thoughts int
	modified                                      bool
}

// counters reads and checks the object. The four billed counters must add up to totalTokenCount (the API's own
// definition): a total above them is spend no counter shows.
func (u *usageMetadata) counters() (counters, error) {
	if u.Prompt == nil && u.Total == nil {
		return counters{}, fmt.Errorf("%w: gemini: usageMetadata states neither promptTokenCount nor totalTokenCount", derive.ErrSchema)
	}
	all := map[string]*int{"promptTokenCount": u.Prompt, "cachedContentTokenCount": u.Cached, "candidatesTokenCount": u.Candidates,
		"toolUsePromptTokenCount": u.ToolUse, "thoughtsTokenCount": u.Thoughts, "totalTokenCount": u.Total}
	if err := wirejson.NonNegative("gemini usageMetadata", all); err != nil {
		return counters{}, fmt.Errorf("%w: %w", derive.ErrSchema, err)
	}
	for name, n := range all {
		if wirejson.Val(n) > maxCount {
			return counters{}, fmt.Errorf("%w: gemini: usageMetadata %s is past any count the API states", derive.ErrSchema, name)
		}
	}
	c := counters{prompt: wirejson.Val(u.Prompt), cached: wirejson.Val(u.Cached), candidates: wirejson.Val(u.Candidates),
		toolUse: wirejson.Val(u.ToolUse), thoughts: wirejson.Val(u.Thoughts)}
	if c.cached > c.prompt {
		return counters{}, fmt.Errorf("%w: gemini: usageMetadata says %d cached tokens of a %d token prompt", derive.ErrSchema, c.cached, c.prompt)
	}
	if sum := c.prompt + c.toolUse + c.thoughts + c.candidates; wirejson.Val(u.Total) > sum {
		return counters{}, fmt.Errorf("%w: gemini: totalTokenCount %d is more than its counters add up to (%d)", derive.ErrSchema, wirejson.Val(u.Total), sum)
	}
	switch strings.ToLower(u.Tier) {
	case "", "unspecified", "standard":
	default:
		c.modified = true // flex and priority are billed at rates a table has no row for
	}
	return c, nil
}

// fellFrom reports that a counter is below the one before it: not a cumulative report.
func (c counters) fellFrom(prev counters) bool {
	return c.prompt < prev.prompt || c.cached < prev.cached || c.candidates < prev.candidates ||
		c.toolUse < prev.toolUse || c.thoughts < prev.thoughts
}

// usage maps the counts onto the ledger's counters: the prompt holds the cached tokens, and thoughts are billed as
// output.
func (c counters) usage() record.Usage {
	return record.Usage{
		Input: c.prompt - c.cached + c.toolUse, Output: c.candidates + c.thoughts, CacheRead: c.cached, Modified: c.modified,
	}
}

// readChunks reads the body as the GenerateContentResponse objects it holds: one object, a JSON array of them, or (for
// a stream) the data of each event of an event stream.
func readChunks(body []byte, stream, wireSSE bool) ([]chunk, error) {
	trim := bytes.TrimSpace(sse.WithoutBOM(body))
	switch {
	case len(trim) == 0:
		return nil, fmt.Errorf("%w: gemini: empty answer body", derive.ErrSchema)
	case trim[0] == '{':
		c, err := decode(trim)
		return []chunk{c}, err
	case trim[0] == '[' && stream:
		var raw []jsontext.Value
		if err := jsonv2.Unmarshal(trim, &raw, wirejson.AsWritten); err != nil {
			return nil, fmt.Errorf("%w: gemini: stream array: %w", derive.ErrSchema, err)
		}
		out := make([]chunk, 0, len(raw))
		for _, r := range raw {
			c, err := decode(r)
			if err != nil {
				return nil, err
			}
			out = append(out, c)
		}
		return out, nil
	case !stream:
		return nil, fmt.Errorf("%w: gemini: answer body is not a JSON object", derive.ErrSchema)
	}
	var out []chunk
	err := sse.Scan(body, wireSSE, func(f sse.Frame) error {
		data := bytes.TrimSpace(f.Data)
		if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
			return nil
		}
		c, err := decode(data)
		out = append(out, c)
		return err
	})
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("%w: gemini: stream holds no chunk", derive.ErrSchema)
	}
	return out, err
}

func decode(data []byte) (chunk, error) {
	var c chunk
	if err := wirejson.Unmarshal(data, &c, shape); err != nil {
		return c, fmt.Errorf("%w: gemini: response chunk: %w", derive.ErrSchema, err)
	}
	return c, nil
}

var _ derive.Parser = (*Parser)(nil)
var _ derive.SilentPaths = (*Parser)(nil)
