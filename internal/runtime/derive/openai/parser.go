// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Parser reads OpenAI-style exchanges. It is stateless and safe for concurrent use.
type Parser struct {
	hosts    []string
	provider string
	version  string
	classify func(method, target string) pathKind
}

// New returns the parser, claiming the declared hosts of models[] entries whose provider is openai, so an exchange
// still dispatches by host when no provider reached the Dispatcher (R25). It claims no host of its own: a contract
// says which endpoints are OpenAI-style, and Tego does not guess it from a host name.
func New(hosts ...string) *Parser {
	return &Parser{hosts: cleanHosts(hosts), provider: Provider, version: ParserVersion, classify: classifyPath}
}

// NewAzure is the parser of Azure OpenAI, models[] provider azure: the same answers under the paths of a resource
// (/openai/deployments/{deployment}/chat/completions and the v1 API's /openai/v1/...), read as New reads them.
func NewAzure(hosts ...string) *Parser {
	return &Parser{hosts: cleanHosts(hosts), provider: AzureProvider, version: AzureParserVersion, classify: classifyAzurePath}
}

// NewMistral is the parser of Mistral's chat completions, models[] provider mistral: the path and the answer are the
// Chat Completions API's, read as New reads them. A tool call whose id is optional, or whose arguments are an object, is
// a call this parser does not read: the answer keeps its usage and records one unparsed decision.
func NewMistral(hosts ...string) *Parser {
	return &Parser{hosts: cleanHosts(hosts), provider: MistralProvider, version: MistralParserVersion, classify: classifyPath}
}

func cleanHosts(hosts []string) []string {
	var all []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !slices.Contains(all, h) {
			all = append(all, h)
		}
	}
	return all
}

// Provider is the models[] provider name this parser claims.
func (p *Parser) Provider() string { return p.provider }

// Hosts are the upstream hosts this parser claims.
func (p *Parser) Hosts() []string { return slices.Clone(p.hosts) }

// Version is the parser_version stamped on every ssl_response this parser produces (R32).
func (p *Parser) Version() string { return p.version }

// Silent reports that the request spends nothing whatever its answer (a health check, a model listing), by the
// classification Parse applies to an answered one (ADR 0037). A path it cannot place is not silent.
func (p *Parser) Silent(method, target string) bool {
	return p.classify(method, target) == pathSilent
}

// Parse reads one request/response pair.
//
// POST /v1/chat/completions and POST /v1/responses carry a model turn, whole or streamed; a path that spends nothing
// parses to the version stamp alone; any other path is an error wrapping ErrSchema, which the Dispatcher turns into one
// unparsed decision and, answered 2xx, an unmetered exchange (R25). A 2xx answer that states no usage is the same
// (a body without a usage object spent what nothing here can read: counted as zero it would let a budget pass it
// unseen); a non-2xx answer that states none spent nothing. The request contributes only the model an answer names
// none of.
func (p *Parser) Parse(req, resp *derive.Message) (derive.Facts, error) {
	facts := derive.Facts{ParserVersion: p.version}
	if req == nil || resp == nil {
		return facts, fmt.Errorf("%w: parse needs both halves of the exchange", ErrSchema)
	}
	kind := p.classify(req.Method, req.Path)
	switch kind {
	case pathSilent:
		return facts, nil
	case pathOther:
		return facts, fmt.Errorf("%w: %s is not an endpoint this parser reads usage from", ErrSchema,
			derive.Route(req.Method, req.Path))
	}
	if resp.ContentEncoding != "" && !resp.Decoded {
		return facts, fmt.Errorf("%w: response body is %s and was not decoded", ErrEncoding, resp.ContentEncoding)
	}
	if resp.Truncated {
		// A body a capture cap or an early close cut short is a prefix of the answer, never the answer: a usage found
		// in it may be an earlier count of a server that states usage in every chunk, so it is never taken for the
		// answer's. A stream whose request bounds what it can have cost is charged that bound.
		if f, ok := p.bounded(kind, req, resp); ok {
			return f, nil
		}
		return facts, errCutOff{route: derive.Route(req.Method, req.Path)}
	}
	if len(resp.Body) > MaxBody {
		return facts, fmt.Errorf("%w: response body is %d bytes, past the %d this parser reads", ErrSchema, len(resp.Body), MaxBody)
	}
	stream := isStream(resp.SSE, resp.Header.Get("Content-Type"), resp.Body)
	var (
		id, model string
		usage     *record.Usage
		err       error
	)
	switch {
	case kind == pathChat && stream:
		id, model, usage, err = chatStream(resp.Body, resp.WireSSE)
	case kind == pathChat:
		id, model, usage, err = chatWhole(resp.Body)
	case stream:
		id, model, usage, err = responsesStream(resp.Body, resp.WireSSE)
		if errors.Is(err, errClosedBare) {
			err = nil
			if f, ok := p.bounded(kind, req, resp); ok {
				return f, nil
			}
		}
	default:
		id, model, usage, err = responsesWhole(resp.Body)
	}
	if err != nil {
		return facts, err
	}
	if usage == nil {
		if resp.Status < 200 || resp.Status > 299 {
			facts.Stream = stream
			return facts, nil // an error answer: the status is the fact, and nothing was spent
		}
		if stream && kind == pathChat {
			return facts, errStreamNoUsage{}
		}
		return facts, fmt.Errorf("%w: %s answer without usage", ErrSchema, derive.Route(req.Method, req.Path))
	}
	if model == "" {
		model, _ = requestModel(req.Body) // as written: encoding/json folds key case (R29)
	}
	facts.Stream, facts.Model, facts.ResponseID, facts.Usage = stream, model, id, usage
	// An answer whose usage was read but whose tool calls were not keeps its usage, and says in one unparsed decision
	// that it was not read for them: the calls are the other half of the exchange, as the Anthropic parser treats an
	// unreadable request.
	if calls, ok := toolCalls(kind, stream, resp.Body, resp.WireSSE); ok {
		facts.Decisions = calls
	} else {
		facts.Decisions = []derive.Decision{{Unparsed: true, Why: derive.WhySchema}}
	}
	return facts, nil
}

// payload is a frame's data as an object to decode: empty data and the [DONE] terminator are skipped,
// and anything that is not an object is a malformed accounting frame.
func payload(data []byte) (obj []byte, skip bool, err error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("[DONE]")) {
		return nil, true, nil
	}
	if data[0] != '{' {
		return nil, false, fmt.Errorf("%w: stream payload is not an object", ErrSchema)
	}
	return data, false, nil
}

var _ derive.Parser = (*Parser)(nil)
var _ derive.SilentPaths = (*Parser)(nil)
