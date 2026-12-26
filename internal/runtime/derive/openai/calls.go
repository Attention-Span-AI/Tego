// SPDX-License-Identifier: AGPL-3.0-only

package openai

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"hash"
	"strings"

	"github.com/attention-span-ai/tego/internal/runtime/derive"
)

// Bounds on what one answer's tool calls may hold. An answer past them is not read for tool calls (the usage it
// states is still counted): the API's own ids are about 30 bytes and a model asks for a handful of calls at a time.
const (
	// MaxToolCalls is how many tool calls one answer is read for, and how many results one request is read for.
	MaxToolCalls = 256
	// MaxToolIDLen is the longest tool call id read, in bytes.
	MaxToolIDLen = 256
	// MaxToolNameLen is the longest tool name read, in bytes.
	MaxToolNameLen = 256
)

// errUnreadEvent ends the reading of a stream whose calls cannot be told; the reason is not kept, since the record
// says only that the answer was not read for its tool calls.
var errUnreadEvent = errors.New("openai: stream event not read for tool calls")

// toolCall is one call a model asked for: the id its result is reported under, the tool, and the sha256 of the
// arguments text, as the model wrote it.
type toolCall struct {
	id, name, hash string
}

// newToolCall checks the three parts of a call and hashes its arguments. A call with no id or no name, or with
// either past its bound, is not read: its result could not be matched, or it would count as no tool.
func newToolCall(id, name, arguments string) (toolCall, bool) {
	h := newHash()
	h.Write([]byte(arguments))
	return makeToolCall(id, name, h)
}

func newHash() hash.Hash { return sha256.New() }

// makeToolCall is newToolCall for arguments already written into h.
func makeToolCall(id, name string, h hash.Hash) (toolCall, bool) {
	if id == "" || len(id) > MaxToolIDLen || name == "" || len(name) > MaxToolNameLen {
		return toolCall{}, false
	}
	return toolCall{id: id, name: name, hash: hex.EncodeToString(h.Sum(nil))}, true
}

// decisions turns the calls of an answer into the decisions derive records, in wire order. The input hash is of the
// arguments text exactly as the model wrote it, never of a re-encoding (R31), so limits.repeats matches true repeats
// and nothing else; it is the same for a whole answer and the stream of it.
func decisions(calls []toolCall) []derive.Decision {
	out := make([]derive.Decision, len(calls))
	for i, c := range calls {
		out[i] = derive.Decision{ToolUseID: c.id, Tool: c.name, InputHash: c.hash}
	}
	return out
}

// toolCalls reads the tool calls of one answer whose usage was read: the decisions in wire order, and false when the
// answer could not be read for them (a call without an id or a name, an answer with more than MaxToolCalls calls, a
// stream whose calls disagree, a kind of call this parser does not read). Parse then records one unparsed decision
// beside the usage.
func toolCalls(kind pathKind, stream bool, body []byte, wireSSE bool) ([]derive.Decision, bool) {
	var (
		calls []toolCall
		ok    bool
	)
	switch {
	case kind == pathResponses && stream:
		calls, ok = responsesStreamCalls(body, wireSSE)
	case kind == pathResponses:
		calls, ok = responsesCalls(body)
	case stream:
		calls, ok = chatStreamCalls(body, wireSSE)
	default:
		calls, ok = chatCalls(body)
	}
	if !ok {
		return nil, false
	}
	if calls, ok = onePerID(calls); !ok {
		return nil, false
	}
	return decisions(calls), true
}

// onePerID makes one entry of a call the answer states twice, and refuses an answer in which one id names two
// different calls. A stream can repeat an item it already finished (a done event sent again, with no index to tell it
// from a second call), and the client runs such a call once; a call id is the key a result is tied by, so two calls
// that share one cannot be told apart.
func onePerID(calls []toolCall) ([]toolCall, bool) {
	seen := make(map[string]toolCall, len(calls))
	out := calls[:0:0]
	for _, c := range calls {
		if prev, dup := seen[c.id]; dup {
			if prev != c {
				return nil, false
			}
			continue
		}
		seen[c.id] = c
		out = append(out, c)
	}
	return out, true
}

// agentRunCall reports an output item type that names a call the agent runs itself and this parser does not read
// (local_shell_call, computer_call, ...). The calls the provider runs for the model (a web search, an MCP server it
// reaches) change nothing on the agent's machine and are no decision.
func agentRunCall(typ string) bool {
	if !strings.HasSuffix(typ, "_call") {
		return false
	}
	switch typ {
	case "function_call", "custom_tool_call", "web_search_call", "file_search_call", "code_interpreter_call",
		"image_generation_call", "mcp_call":
		return false
	}
	return true
}
