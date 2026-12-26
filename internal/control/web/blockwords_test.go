// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"net/url"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/liveblock"
)

// TestBlockNowTakesACommandsWords (ADR 0171): Block now with an exec value that has words places a block on that command
// on a run whose launcher made the words mark, says it as it says a program, and is refused in the launcher's words
// (nothing written, never the whole program's block) on a run without it; Remove takes it away by another spelling.
func TestBlockNowTakesACommandsWords(t *testing.T) {
	t.Parallel()
	s, c, dir := liveFenceServer(t)
	post1 := func(path, value string) string {
		return follow(t, s, c, post(s, "/runs/"+adjRun+"/"+path, url.Values{"csrf": {s.csrf}, "kind": {"exec"}, "value": {value}}, own, "", c))
	}
	b := post1("block", "git push")
	mustContain(t, "a run with no words mark", b, "Not done:", "does not say it reads a block on a command")
	if ch := overlayChanges(t, dir); len(ch) != 0 {
		t.Fatalf("an overlay change was written for a run that reads no commands: %+v", ch)
	}
	if err := liveblock.MarkWords(dir); err != nil {
		t.Fatal(err)
	}
	b = post1("block", "git  push")
	mustContain(t, "a run with the mark", b, "Blocked git push on run", "It is refused from the next try on.")
	o, err := liveblock.Read(dir, adjRun)
	if err != nil || o.V != liveblock.VersionWords || len(o.Blocks) != 1 || o.Blocks[0].Value != "git push" || !o.Blocks[0].IsWords() {
		t.Fatalf("overlay %+v, %v: want one command block at version %d", o, err, liveblock.VersionWords)
	}
	if b := post1("block", "git push"); !strings.Contains(b, "was already blocked") {
		t.Errorf("a second block: %s", b)
	}
	if b := post1("block", "git push && ls"); !strings.Contains(b, "Not done:") {
		t.Errorf("a value that is no command: %s", b)
	}
	b = post1("unblock", "git   push")
	mustContain(t, "remove", b, "Removed the block on git push")
	if o, err := liveblock.Read(dir, adjRun); err != nil || len(o.Blocks) != 0 {
		t.Fatalf("overlay after remove %+v, %v", o, err)
	}
}

// TestUnblockForAWhileOfAFileBlockNeedsThePlaneClock: the dashboard's Remove with a time limit on a path, read or write
// block is refused in the terminal's own words ("Not done: ...") on a run whose plane holds file blocks and whose
// launcher has not made the plane clock mark, and nothing is written; with the mark it is taken.
func TestUnblockForAWhileOfAFileBlockNeedsThePlaneClock(t *testing.T) {
	t.Parallel()
	s, c, dir := liveFenceServer(t)
	post1 := func(path string, v url.Values) string {
		v.Set("csrf", s.csrf)
		return follow(t, s, c, post(s, "/runs/"+adjRun+"/"+path, v, own, "", c))
	}
	b := post1("block", url.Values{"kind": {"write"}, "value": {"/srv/exports/a"}})
	mustContain(t, "a block", b, "Blocked")
	if err := liveblock.MarkPlaneHeld(dir); err != nil {
		t.Fatal(err)
	}
	before := len(overlayChanges(t, dir))
	b = post1("unblock", url.Values{"kind": {"write"}, "value": {"/srv/exports/a"}, "for": {"1h"}})
	mustContain(t, "no clock mark", b, "Not done:", "the kernel keeps time on a clock this run&#39;s launcher cannot read",
		"unblock it without a time limit")
	if got := len(overlayChanges(t, dir)); got != before {
		t.Fatalf("a refused unblock wrote %d changes", got-before)
	}
	if err := liveblock.MarkPlaneClock(dir); err != nil {
		t.Fatal(err)
	}
	b = post1("unblock", url.Values{"kind": {"write"}, "value": {"/srv/exports/a"}, "for": {"1h"}})
	if strings.Contains(b, "Not done:") {
		t.Errorf("with the clock mark: %s", b)
	}
}
