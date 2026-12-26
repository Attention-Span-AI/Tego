// SPDX-License-Identifier: AGPL-3.0-only

package bedrock

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"hash"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/internal/runtime/derive/wirejson"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// ParserVersion is stamped on every ssl_response this parser produces (R32, I6). It is bumped whenever the wire shape the
// parser depends on changes.
const ParserVersion = "bedrock-2026-12-1"

// Provider is the models[] provider name this parser claims (R25).
const Provider = "bedrock"

// MaxBody is the largest response body this parser reads.
const MaxBody = 32 << 20

// The bounds on what one answer's tool calls may hold, as the OpenAI-style reader's: past them the answer is not read
// for calls (its usage is still counted).
const (
	maxToolCalls = 256
	maxToolField = 256
	maxCount     = 1 << 40
)

// Parser reads Bedrock Converse exchanges. It is stateless and safe for concurrent use.
type Parser struct {
	hosts []string
}

// New returns the parser, claiming the declared hosts of models[] entries whose provider is bedrock. It claims no host of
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

// Parse reads one request/response pair. Converse and ConverseStream carry a model turn; any other path is an error
// wrapping ErrSchema, which the Dispatcher turns into one unparsed decision and, answered 2xx, an unmetered exchange
// (R25). A 2xx answer that states no usage is the same; a non-2xx answer spent nothing and its body is not read.
func (p *Parser) Parse(req, resp *derive.Message) (derive.Facts, error) {
	facts := derive.Facts{ParserVersion: ParserVersion}
	if req == nil || resp == nil {
		return facts, derive.Preflight(Provider, req, resp, MaxBody)
	}
	kind, model := classify(req.Method, req.Path)
	if kind == pathOther {
		return facts, fmt.Errorf("%w: bedrock: %s is not an endpoint this parser reads usage from", derive.ErrSchema,
			derive.Route(req.Method, req.Path))
	}
	stream := kind == pathStream
	if !derive.Success(resp.Status) {
		facts.Stream = stream
		return facts, nil
	}
	if err := derive.Preflight(Provider, req, resp, MaxBody); err != nil {
		return facts, err
	}
	var (
		r   answer
		err error
	)
	if stream {
		r, err = readStream(resp.Body)
	} else {
		r, err = readWhole(resp.Body)
	}
	if err != nil {
		return facts, err
	}
	if r.usage == nil {
		return facts, fmt.Errorf("%w: bedrock: %s answer without usage", derive.ErrSchema, derive.Route(req.Method, req.Path))
	}
	u, err := r.usage.record(r.tier)
	if err != nil {
		return facts, err
	}
	facts.Stream, facts.Model, facts.StopReason, facts.Usage = stream, model, r.stop, &u
	if r.callsOK {
		facts.Decisions = decisions(r.calls)
	} else {
		facts.Decisions = []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	}
	return facts, nil
}

// answer is what a whole or streamed answer holds that a budget needs.
type answer struct {
	usage   *usageBody
	tier    string
	stop    string
	calls   []toolCall
	callsOK bool
}

// usageBody is the TokenUsage object.
type usageBody struct {
	Input      *int `json:"inputTokens"`
	Output     *int `json:"outputTokens"`
	Total      *int `json:"totalTokens"`
	CacheRead  *int `json:"cacheReadInputTokens"`
	CacheWrite *int `json:"cacheWriteInputTokens"`
	Details    []struct {
		Tokens *int   `json:"inputTokens"`
		TTL    string `json:"ttl"`
	} `json:"cacheDetails"`
}

type tierBody struct {
	Type string `json:"type"`
}

var usageShape = &wirejson.Shape{Names: []string{"inputTokens", "outputTokens", "totalTokens", "cacheReadInputTokens",
	"cacheWriteInputTokens", "cacheDetails"}}

var bodyShape = &wirejson.Shape{Names: []string{"usage", "stopReason", "serviceTier"},
	Nested: map[string]*wirejson.Shape{"usage": usageShape}}

// record maps TokenUsage onto the ledger's counters. Input and output must be stated (the reference makes them
// required); the cache counters are optional, and inputTokens holds only what the cache did not carry.
func (u *usageBody) record(tier string) (record.Usage, error) {
	if u.Input == nil || u.Output == nil {
		return record.Usage{}, fmt.Errorf("%w: bedrock: usage requires inputTokens and outputTokens", derive.ErrSchema)
	}
	counts := map[string]*int{"inputTokens": u.Input, "outputTokens": u.Output, "totalTokens": u.Total,
		"cacheReadInputTokens": u.CacheRead, "cacheWriteInputTokens": u.CacheWrite}
	if err := wirejson.NonNegative("bedrock usage", counts); err != nil {
		return record.Usage{}, fmt.Errorf("%w: %w", derive.ErrSchema, err)
	}
	for name, n := range counts {
		if wirejson.Val(n) > maxCount {
			return record.Usage{}, fmt.Errorf("%w: bedrock: usage %s is past any count the API states", derive.ErrSchema, name)
		}
	}
	out := record.Usage{Input: *u.Input, Output: *u.Output, CacheRead: wirejson.Val(u.CacheRead), CacheWrite: wirejson.Val(u.CacheWrite)}
	// The reference defines totalTokens only as the input and the generated tokens, so a total below the counters' sum is
	// read (the counters are the higher figure); a total above it is spend no counter shows.
	if sum := out.Input + out.Output + out.CacheRead + out.CacheWrite; wirejson.Val(u.Total) > sum {
		return record.Usage{}, fmt.Errorf("%w: bedrock: totalTokens %d is more than its counters add up to (%d)", derive.ErrSchema, wirejson.Val(u.Total), sum)
	}
	var detailed int
	for _, d := range u.Details {
		if d.Tokens == nil || *d.Tokens < 0 || *d.Tokens > maxCount {
			return record.Usage{}, fmt.Errorf("%w: bedrock: a cacheDetails entry has no usable inputTokens", derive.ErrSchema)
		}
		detailed += *d.Tokens
		switch d.TTL {
		case "1h":
			out.CacheWrite1h += *d.Tokens
		case "5m":
		default:
			out.Modified = true // a lifetime a table has no rate for
		}
	}
	if detailed > out.CacheWrite {
		return record.Usage{}, fmt.Errorf("%w: bedrock: cacheDetails holds %d tokens of %d written", derive.ErrSchema, detailed, out.CacheWrite)
	}
	switch strings.ToLower(tier) {
	case "", "standard", "default":
	default:
		out.Modified = true // priority, flex and reserved are billed at rates a table has no row for
	}
	return out, nil
}

// toolCall is one call a model asked for: the id its result is reported under, the tool, and the sha256 of the input
// text as the model wrote it.
type toolCall struct{ id, name, hash string }

func decisions(calls []toolCall) []derive.Decision {
	out := make([]derive.Decision, len(calls))
	for i, c := range calls {
		out[i] = derive.Decision{ToolUseID: c.id, Tool: c.name, InputHash: c.hash}
	}
	return out
}

func newCall(id, name string, h hash.Hash) (toolCall, bool) {
	if id == "" || len(id) > maxToolField || name == "" || len(name) > maxToolField {
		return toolCall{}, false
	}
	return toolCall{id: id, name: name, hash: hex.EncodeToString(h.Sum(nil))}, true
}

// onePerID refuses an answer in which one id names two calls: a result is tied by the id.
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

// readWhole reads a Converse answer: its usage, stop reason and the toolUse blocks of its message.
func readWhole(body []byte) (answer, error) {
	var b struct {
		Usage       *usageBody `json:"usage"`
		StopReason  string     `json:"stopReason"`
		ServiceTier *tierBody  `json:"serviceTier"`
		Output      *struct {
			Message *struct {
				Content []struct {
					ToolUse jsontext.Value `json:"toolUse"`
				} `json:"content"`
			} `json:"message"`
		} `json:"output"`
	}
	if err := wirejson.Unmarshal(body, &b, bodyShape); err != nil {
		return answer{}, fmt.Errorf("%w: bedrock: converse body: %w", derive.ErrSchema, err)
	}
	r := answer{usage: b.Usage, stop: b.StopReason, callsOK: true}
	if b.ServiceTier != nil {
		r.tier = b.ServiceTier.Type
	}
	if b.Output == nil || b.Output.Message == nil {
		return r, nil
	}
	for _, c := range b.Output.Message.Content {
		if len(c.ToolUse) == 0 || c.ToolUse.Kind() == 'n' {
			continue
		}
		var tu struct {
			ID    string         `json:"toolUseId"`
			Name  string         `json:"name"`
			Input jsontext.Value `json:"input"`
		}
		if err := jsonv2.Unmarshal(c.ToolUse, &tu, wirejson.AsWritten); err != nil {
			r.callsOK = false
			continue
		}
		h := sha256.New()
		h.Write(tu.Input)
		call, ok := newCall(tu.ID, tu.Name, h)
		if !ok || len(tu.Input) == 0 {
			r.callsOK = false
			continue
		}
		r.calls = append(r.calls, call)
	}
	r.callsOK = r.callsOK && onePerID(r.calls)
	return r, nil
}

// pending is a tool call a stream has opened: its id and name from contentBlockStart and the input text it has had so far.
type pending struct {
	id, name string
	input    hash.Hash
}

// readStream reads a ConverseStream answer: the usage is the metadata event's, the calls are the toolUse content blocks
// assembled from their start and delta events. An exception, a repeated metadata event or a delta for a block that was not
// opened is an answer that cannot be read with certainty.
func readStream(body []byte) (answer, error) {
	msgs, err := decodeMessages(body)
	if err != nil {
		return answer{}, fmt.Errorf("%w: bedrock: %w", derive.ErrSchema, err)
	}
	r := answer{callsOK: true}
	open := map[int]*pending{}
	var order []int
	for _, m := range msgs {
		if m.messageType != "event" {
			return answer{}, fmt.Errorf("%w: bedrock: the stream carried a %q message (%s)", derive.ErrSchema, m.messageType, m.exceptionType)
		}
		payload := unwrap(m.payload, m.eventType)
		switch m.eventType {
		case "metadata":
			var e struct {
				Usage       *usageBody `json:"usage"`
				ServiceTier *tierBody  `json:"serviceTier"`
			}
			if err := wirejson.Unmarshal(payload, &e, bodyShape); err != nil {
				return answer{}, fmt.Errorf("%w: bedrock: metadata event: %w", derive.ErrSchema, err)
			}
			if r.usage != nil {
				return answer{}, fmt.Errorf("%w: bedrock: stream repeated its metadata event", derive.ErrSchema)
			}
			r.usage = e.Usage
			if e.ServiceTier != nil {
				r.tier = e.ServiceTier.Type
			}
		case "messageStop":
			var e struct {
				StopReason string `json:"stopReason"`
			}
			if jsonv2.Unmarshal(payload, &e, wirejson.AsWritten) == nil {
				r.stop = e.StopReason
			}
		case "contentBlockStart":
			var e struct {
				Index *int `json:"contentBlockIndex"`
				Start *struct {
					ToolUse *struct {
						ID   string `json:"toolUseId"`
						Name string `json:"name"`
					} `json:"toolUse"`
				} `json:"start"`
			}
			if err := jsonv2.Unmarshal(payload, &e, wirejson.AsWritten); err != nil {
				r.callsOK = false
				continue
			}
			if e.Start == nil || e.Start.ToolUse == nil {
				continue
			}
			if e.Index == nil || open[*e.Index] != nil || len(open) >= maxToolCalls {
				r.callsOK = false
				continue
			}
			open[*e.Index] = &pending{id: e.Start.ToolUse.ID, name: e.Start.ToolUse.Name, input: sha256.New()}
			order = append(order, *e.Index)
		case "contentBlockDelta":
			var e struct {
				Index *int `json:"contentBlockIndex"`
				Delta *struct {
					ToolUse *struct {
						Input *string `json:"input"`
					} `json:"toolUse"`
				} `json:"delta"`
			}
			if err := jsonv2.Unmarshal(payload, &e, wirejson.AsWritten); err != nil {
				r.callsOK = false
				continue
			}
			if e.Delta == nil || e.Delta.ToolUse == nil {
				continue
			}
			if e.Index == nil || open[*e.Index] == nil || e.Delta.ToolUse.Input == nil {
				r.callsOK = false
				continue
			}
			open[*e.Index].input.Write([]byte(*e.Delta.ToolUse.Input))
		}
	}
	for _, i := range order {
		call, ok := newCall(open[i].id, open[i].name, open[i].input)
		if !ok {
			r.callsOK = false
			continue
		}
		r.calls = append(r.calls, call)
	}
	r.callsOK = r.callsOK && onePerID(r.calls)
	return r, nil
}

// unwrap returns the body of an event whose payload is written as the union of the reference's response syntax
// ({"metadata":{...}}) and the payload itself otherwise.
func unwrap(payload []byte, eventType string) []byte {
	var one map[string]jsontext.Value
	if eventType != "" && jsonv2.Unmarshal(payload, &one, wirejson.AsWritten) == nil && len(one) == 1 {
		if inner, ok := one[eventType]; ok {
			return inner
		}
	}
	return payload
}

var _ derive.Parser = (*Parser)(nil)
