// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"maps"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/mcpact"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
)

// TestAChangeWhileARunStartsIsNeverSaidLocked: the dashboard's lift, restore, MCP switch and model route say a refusal
// for a run whose run_start cannot be read yet (runact.ErrStarting) in their own words, never the Locked words, as
// tego lift, tego mcp and tego route set do. The Block now panel's flash reads the same
// sentinel (actions.go).
func TestAChangeWhileARunStartsIsNeverSaidLocked(t *testing.T) {
	said := maps.Clone(startingWordsLayers)
	said["lift"], said["mcp"] = liftErr, mcpErrWords
	err := liveblock.CheckLoosening(liveblock.Target{Run: "r-x", Running: true, Starting: true})
	for name, words := range said {
		got := words(err)
		if got != startingWords || got == lockedWords {
			t.Errorf("%s: %q, want %q", name, got, startingWords)
		}
	}
	if mcpact.ErrStarting != runact.ErrStarting {
		t.Error("the services' ErrStarting is not runact's")
	}

	// A first line that is there and cannot be read: its own words, which never say to try again.
	err = liveblock.CheckLoosening(liveblock.Target{Run: "r-x", Running: true, Starting: true, StartUnreadable: true})
	for name, words := range said {
		got := words(err)
		if got != unreadableStartWords || strings.Contains(got, "try again") {
			t.Errorf("%s: %q, want %q", name, got, unreadableStartWords)
		}
	}
	if mcpact.ErrStartUnreadable != runact.ErrStartUnreadable {
		t.Error("the services' ErrStartUnreadable is not runact's")
	}
}
