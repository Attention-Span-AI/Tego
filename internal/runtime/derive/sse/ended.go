// SPDX-License-Identifier: AGPL-3.0-only

package sse

import "bytes"

// Ended reports that body, an event stream's bytes from its start, ends with the frame that closes a model's answer: the
// data line [DONE] (OpenAI's chat completions, and the servers that speak them), the Responses API's closing event or
// the Messages API's message_stop. A client may leave as soon as it has read that frame, before the server ends the
// body, and the bytes are then the whole answer. The markers are the framing's: text a model writes is inside a JSON
// string, where a line break is escaped, so it makes no line of its own.
func Ended(body []byte) bool {
	// Without its blank line the frame was never handed to a reader.
	if !bytes.HasSuffix(body, []byte("\n\n")) && !bytes.HasSuffix(body, []byte("\r\n\r\n")) && !bytes.HasSuffix(body, []byte("\r\r")) {
		return false
	}
	var last Frame
	_ = Scan(body, true, func(f Frame) error { last = f; return nil })
	switch last.Name {
	case "response.completed", "response.incomplete", "response.failed", "message_stop":
		return true
	}
	return string(bytes.TrimSpace(last.Data)) == "[DONE]"
}
