// SPDX-License-Identifier: AGPL-3.0-only

package mcprelay

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
)

// A server's line past MaxLine is never read whole, so the call it answers is named from the two ends the shim keeps
// (LineEnds). Most servers write the id near the start; the MCP TypeScript SDK writes it last
// ({"result":...,"jsonrpc":"2.0","id":3}). Only an id that is certain to be the message's own is taken, and only a
// request the client is waiting on is answered: nothing is invented.

// tailID is an id that is the last member of the line's object: what closes the line closes that object, so a member
// right before it is one of its own, and an unescaped quote cannot stand inside a string.
var tailID = regexp.MustCompile(`,\s*"id"\s*:\s*(-?[0-9]+|"[^"\\]*")\s*\}\s*$`)

// answeredID is the id of the request a dropped server line answers, or nil when its ends do not show one for certain.
// The start must show an object with a result or an error and no method: a server's own request carries an id too,
// which is the server's.
func answeredID(head, tail []byte) json.RawMessage {
	dec := json.NewDecoder(bytes.NewReader(head))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	var id json.RawMessage
	response := false
	for dec.More() {
		t, err := dec.Token()
		key, ok := t.(string)
		if err != nil || !ok {
			break
		}
		switch key {
		case "method":
			return nil
		case "result", "error":
			response = true
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			break
		}
		// A number the head was cut inside reads as a shorter one: a value counts when what follows it is there.
		rest := bytes.TrimLeft(head[dec.InputOffset():], " \t\r\n")
		if len(rest) == 0 || (rest[0] != ',' && rest[0] != '}') {
			break
		}
		if key == "id" {
			if id != nil {
				return nil
			}
			id = v
		}
	}
	if !response {
		return nil
	}
	if m := tailID.FindSubmatch(tail); m != nil {
		if id != nil && idKey(id) != idKey(m[1]) {
			return nil
		}
		id = m[1]
	}
	if len(id) == 0 || (id[0] != '"' && id[0] != '-' && (id[0] < '0' || id[0] > '9')) {
		return nil
	}
	return id
}

// droppedAnswer is the JSON-RPC error a client gets for a call whose answer was too large to read.
func droppedAnswer(id json.RawMessage, size int64) []byte {
	b, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": map[string]any{"code": -32603,
		"message": fmt.Sprintf("Tego's MCP relay dropped the server's answer: it was too large (%d bytes; the relay reads at most %d bytes of one message)", size, MaxLine)}})
	if err != nil {
		return nil
	}
	return b
}

// droppedReply is the answer to the client's waiting call for a server line that was dropped, its id freed; nil when
// the line's ends name no waiting call.
func (c *stdioConn) droppedReply(f Frame) []byte {
	id := answeredID(f.Head, f.Tail)
	if id == nil || !c.take(id) {
		return nil
	}
	return droppedAnswer(id, f.Size)
}

// take frees the id of a waiting request and reports whether one was waiting under it.
func (c *stdioConn) take(id json.RawMessage) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	k := idKey(id)
	_, waiting := c.inflight[k]
	delete(c.inflight, k)
	return waiting
}
