// SPDX-License-Identifier: AGPL-3.0-only

package liveblock

import (
	"errors"
	"strings"
	"testing"
	"time"
)

// TestOutsideFenceNamesTheHeldEntries: a lift of an entry the fence does not list is refused with the entries it does
// hold, so a program written as a name (held as the store file it led to) can be lifted by the value the run holds.
func TestOutsideFenceNamesTheHeldEntries(t *testing.T) {
	target := Target{Run: "r1", Running: true, Adjustable: true, Fenced: false,
		FenceHeld: []string{"exec:/nix/store/c6jl-jq-1.8.2-bin/bin/jq", "net:api.example.com:443"}}
	err := CheckFence(target, KindExec, "jq", time.Time{})
	if !errors.Is(err, ErrOutsideFence) || !strings.Contains(err.Error(), "the fence holds exec:/nix/store/c6jl-jq-1.8.2-bin/bin/jq, net:api.example.com:443") {
		t.Fatalf("err %v, want an outside-fence refusal listing the fence's held values", err)
	}
	target.FenceHeld = nil
	if err := CheckFence(target, KindExec, "jq", time.Time{}); strings.Contains(err.Error(), "the fence holds") {
		t.Errorf("an empty fence still lists entries: %v", err)
	}
	many := make([]string, 10)
	for i := range many {
		many[i] = "net:h" + string(rune('a'+i)) + ".example:1"
	}
	target.FenceHeld = many
	if err := CheckFence(target, KindExec, "jq", time.Time{}); !strings.Contains(err.Error(), "and 2 more") {
		t.Errorf("a long fence is not cut: %v", err)
	}
}
