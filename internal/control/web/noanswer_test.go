// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
)

// TestSavedPanelOfALostAnswer: "Also apply now" whose answer never came is said by what the run holds: not there now
// while the run holds no such block, being put in force once it does, with no box to lift it (the change cannot show
// the block is its own), and not known when the run's live blocks cannot be read. Never "Not placed" for a block that is there.
func TestSavedPanelOfALostAnswer(t *testing.T) {
	t.Parallel()
	s, c, contract, _ := askServer(t)
	dir := filepath.Join(s.cfg.Ledger, actRun)
	holdLock(t, dir)
	plan := &rules.ActPlan{Saved: true, Kind: "exec", What: "/usr/bin/git", Contract: contract, Action: "block",
		ID: "x", NewBase: strings.Repeat("a", 64), UndoWord: "widens",
		Live: []rules.LiveResult{{Run: actRun, Block: "exec:git", Pending: true, Err: "a busy disk"}}}
	at := "/runs/" + actRun + "/lines/4?saved=" + s.keep(savedAct{run: actRun, seq: 4, plan: plan})
	show := func() string { return do(s, "GET", at, "127.0.0.1:8484", c).Body.String() }

	mustContain(t, "before the write", show(), "Not placed on run", "no answer came in time, and the run does not hold it now")

	if _, err := runact.Block(t.Context(), s.cfg.Ledger, actRun, "exec", "git", true); err != nil {
		t.Fatal(err)
	}
	page := show()
	mustContain(t, "after the write", page, "Putting it in force on this run…", `data-state="waiting"`, "Undo this change")
	if strings.Contains(page, "Not placed") || strings.Contains(page, `name="lift"`) {
		t.Error("the panel says Not placed of a block the run holds, or offers to lift it")
	}

	if err := os.WriteFile(filepath.Join(dir, liveblock.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustContain(t, "with live blocks that cannot be read", show(), "Not known whether it was placed on run")
}
