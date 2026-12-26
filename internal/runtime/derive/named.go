// SPDX-License-Identifier: AGPL-3.0-only

package derive

import (
	"crypto/sha256"
	"encoding/hex"
)

// Bounds on the calls of one answer of a wire that states no call id: an answer past them is not read for calls.
const (
	MaxNamedCalls = 256
	MaxNamedTool  = 256
)

// NamedCall is the decision of a tool call known by its name and input alone, the input hashed as the answer writes it
// (R31); ok is false for a name that is empty or past MaxNamedTool. With no tool_use id it opens no tool window:
// limits.repeats and the tool views count it, and attribution is by time.
func NamedCall(tool string, input []byte) (d Decision, ok bool) {
	if tool == "" || len(tool) > MaxNamedTool {
		return Decision{}, false
	}
	sum := sha256.Sum256(input)
	return Decision{Tool: tool, InputHash: hex.EncodeToString(sum[:])}, true
}
