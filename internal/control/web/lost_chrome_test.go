// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestLostRuleOpensItsPageInChrome: a rule confirmed on a line's page is posted by the script. When its answer was lost
// the script opens the page that says what became of it, with the line that no answer came: a toast that fades on the
// form would leave the person before a Confirm that asks to be pressed again.
func TestLostRuleOpensItsPageInChrome(t *testing.T) {
	c := placeChrome(t)
	root, _, _ := askFixture(t)
	holdLock(t, filepath.Join(root, actRun))
	home := t.TempDir()
	machine := config.Builtin()
	machine.Home = home
	s, addr, _ := liveServerConfig(t, Config{Ledger: root, Machine: machine}, 10*time.Second, 30*time.Second)
	svc := &rules.Service{Ledger: root, Home: home, Machine: machine, Now: s.cfg.Now}
	s.cfg.Rules = svc
	made := loseAnswers(t, svc, "ActOn")
	*made = true

	base := "http://" + addr
	tb := c.open(t, "line", base+"/?t=tok123")
	tb.until(t, "logged in", `document.readyState === "complete" && !!document.body.dataset.sig`)
	tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": base + "/runs/" + actRun + "/lines/4?a=block&level=0"})
	tb.until(t, "the preview", `document.readyState === "complete" && !!document.body.dataset.sig && !!document.querySelector("#act-confirm")`)
	tb.eval(t, `document.querySelector('#act-confirm button[type="submit"]').click();''`)
	tb.until(t, "the page of the lost write", `location.pathname === "/rules/change/saved" && document.readyState === "complete"`)
	tb.until(t, "its words", `document.querySelector("h1").textContent.includes("Change saved") && document.body.textContent.includes("Undo this change")`)
	tb.until(t, "the line that the answer was lost", `document.querySelector("#toasts").textContent.includes("No answer came in time")`)
}

// TestAPostWithNoReplyInChrome: a post whose reply the browser never got may have been taken, so the line on the page
// does not say that nothing was done, and the button can be pressed again.
func TestAPostWithNoReplyInChrome(t *testing.T) {
	c := placeChrome(t)
	root, _, _ := askFixture(t)
	holdLock(t, filepath.Join(root, actRun))
	home := t.TempDir()
	machine := config.Builtin()
	machine.Home = home
	s, addr, _ := liveServerConfig(t, Config{Ledger: root, Machine: machine}, 10*time.Second, 30*time.Second)
	s.cfg.Rules = &rules.Service{Ledger: root, Home: home, Machine: machine, Now: s.cfg.Now}

	base := "http://" + addr
	tb := c.open(t, "line", base+"/?t=tok123")
	tb.until(t, "logged in", `document.readyState === "complete" && !!document.body.dataset.sig`)
	tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": base + "/runs/" + actRun + "/lines/4?a=block&level=0"})
	tb.until(t, "the preview", `document.readyState === "complete" && !!document.body.dataset.sig && !!document.querySelector("#act-confirm")`)
	tb.eval(t, `(function () {
		var real = window.fetch;
		window.fetch = function (u, o) {
			return o && o.method === "POST" ? real(u, o).then(function () { return Promise.reject(new TypeError("Failed to fetch")); }) : real(u, o);
		};
		document.querySelector('#act-confirm button[type="submit"]').click();
	})();''`)
	tb.until(t, "a line about the lost reply", `!!document.querySelector("#toasts .toast-err")`)
	tb.until(t, "its words", `document.querySelector("#toasts").textContent.includes("it is not known whether this was done") && !document.querySelector("#toasts").textContent.includes("Not done")`)
	tb.until(t, "the button again", `!document.querySelector('#act-confirm button[type="submit"]').disabled`)
}
