// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// axLive is what the accessibility tree says of one element: its role, its live-region setting, whether it is left out
// of the tree, and the text of the static text beneath it.
type axLive struct {
	Found, Ignored bool
	Role, Live     string
	Text           string
}

// liveRegionAX reads the accessibility tree for the element sel names: the same tree a screen reader is given.
func liveRegionAX(t *testing.T, c *cdp, tb *tab, sel string) axLive {
	t.Helper()
	id, ok := domBackendID(t, c, tb, sel)
	if !ok {
		return axLive{}
	}
	var out axLive
	var texts []string
	readAX(t, tb).Walk(id, func(n axNode, depth int) bool {
		if depth == 0 {
			out.Found, out.Ignored, out.Role, out.Live = true, n.Ignored, n.Role, n.Live
			return true
		}
		if depth > 7 {
			return false
		}
		if n.Role == "StaticText" && !n.Ignored {
			texts = append(texts, n.Name)
		}
		return true
	})
	out.Text = strings.Join(texts, "")
	return out
}

// TestViewChangeIsSaidInChrome (night-ux, "The new count said to a screen reader"): a Runs chip that changes the view in
// place is said in a polite status region. What a screen reader is given is the accessibility tree, so this reads it:
// #nav-say is a status region that is not left out of the tree, is live and polite, and holds as its text the chosen
// item and the count of the new view. The speech itself, and how a given screen reader treats the region, is not
// settled by this and is a person's to hear.
func TestViewChangeIsSaidInChrome(t *testing.T) {
	c := placeChrome(t)
	_, addr, _ := liveServer(t, manyRunsFixture(t), 10*time.Second, 30*time.Second)
	for _, w := range []int{1280, 390} {
		t.Run(strconv.Itoa(w), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), w, 900, "light")
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/runs?t=tok123"})
			tb.until(t, "loaded", `document.readyState === "complete" && !!window.tegoLive && document.querySelectorAll('tbody tr[data-k], .phone-row').length > 0`)
			tb.until(t, "place.js", `!!document.querySelector('script[src="/static/place.js"]') && !!history.state && history.state.tego === 1`)
			tb.eval(t, `window.__tegoMark = "kept"`)
			tb.eval(t, `Array.prototype.find.call(document.querySelectorAll('nav.chips a.chip'), function (a) { return a.textContent.indexOf("Ended") === 0; }).click()`)
			tb.until(t, "the view said", `(document.getElementById("nav-say") || {}).textContent === "Ended 61. 61 runs · All time"`)
			if tb.eval(t, `window.__tegoMark`) != `"kept"` {
				t.Fatal("the chip loaded the page anew, so there was no in-place view change to say")
			}
			ax := liveRegionAX(t, c, tb, "#nav-say")
			switch {
			case !ax.Found || ax.Ignored:
				t.Errorf("the status region is not in the accessibility tree: %+v", ax)
			case ax.Role != "status":
				t.Errorf("the region's role is %q, want status", ax.Role)
			case ax.Live != "polite":
				t.Errorf("the region's live setting is %q, want polite", ax.Live)
			case ax.Text != "Ended 61. 61 runs · All time":
				t.Errorf("the region's text in the tree is %q", ax.Text)
			}
			tb.clean(t, "after the view change")
		})
	}
}

// busyProbe slows the page's view fetches (the ones place.js makes, which carry no header) by __delay ms, so the busy bar
// that shows after 150 ms is there to look at.
const busyProbe = `(function () {
	var F = window.fetch; window.__delay = 900;
	window.fetch = function (u, o) {
		if (o && o.headers) return F(u, o);
		return new Promise(function (ok) { setTimeout(ok, window.__delay); }).then(function () { return F(u, o); });
	};
})()`

// TestBusyBarIsSeenInDarkAndOnAPhoneInChrome (night-ux, "Not tried in a browser tonight": the busy bar in dark mode and at
// phone width): while a view change in place is fetched, body.nav-busy draws a bar across the top of the window. In
// both schemes and at both widths it is shown (a height of at least 2 px, the width of the window, at its top) and
// is told from the page behind it by a contrast of at least 3 to 1 (WCAG 1.4.11).
func TestBusyBarIsSeenInDarkAndOnAPhoneInChrome(t *testing.T) {
	c := placeChrome(t)
	_, addr, _ := liveServer(t, manyRunsFixture(t), 10*time.Second, 30*time.Second)
	for _, tc := range []struct {
		w      int
		scheme string
	}{{1280, "light"}, {1280, "dark"}, {390, "light"}, {390, "dark"}} {
		t.Run(fmt.Sprintf("%d/%s", tc.w, tc.scheme), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), tc.w, 900, tc.scheme)
			c.call(t, tb.session, "Page.enable", map[string]any{})
			c.call(t, tb.session, "Page.addScriptToEvaluateOnNewDocument", map[string]any{"source": busyProbe})
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/runs?t=tok123"})
			tb.until(t, "loaded", `document.readyState === "complete" && !!window.tegoLive && !!document.querySelector('script[src="/static/place.js"]') && !!history.state && history.state.tego === 1`)
			tb.eval(t, `Array.prototype.find.call(document.querySelectorAll('nav.chips a.chip'), function (a) { return a.textContent.indexOf("Ended") === 0; }).click()`)
			tb.until(t, "the busy bar", `document.body.classList.contains("nav-busy")`)
			got := tb.eval(t, `(function () {
				function lum(c) { var m = c.match(/[0-9.]+/g).map(Number), v = m.slice(0, 3).map(function (x) { x /= 255; return x <= 0.03928 ? x / 12.92 : Math.pow((x + 0.055) / 1.055, 2.4); }); return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]; }
				var b = getComputedStyle(document.body, "::before"), bg = getComputedStyle(document.body).backgroundColor;
				if (bg === "rgba(0, 0, 0, 0)") bg = getComputedStyle(document.documentElement).backgroundColor;
				var a = lum(b.backgroundColor), p = lum(bg), hi = Math.max(a, p), lo = Math.min(a, p);
				return JSON.stringify({content: b.content, position: b.position, height: parseFloat(b.height), width: parseFloat(b.width), top: b.top, left: b.left, client: document.documentElement.clientWidth,
					opacity: parseFloat(b.opacity), contrast: (hi + 0.05) / (lo + 0.05)});
			})()`)
			var raw string
			_ = json.Unmarshal([]byte(got), &raw)
			var bar struct {
				Content, Position, Top, Left string
				Height, Width, Client        float64
				Opacity, Contrast            float64
			}
			if err := json.Unmarshal([]byte(raw), &bar); err != nil {
				t.Fatalf("%v: %s", err, got)
			}
			switch {
			case bar.Content == "none" || bar.Position != "fixed":
				t.Errorf("no bar is drawn: %+v", bar)
			case bar.Height < 2 || bar.Width < bar.Client-2 || bar.Top != "0px" || bar.Left != "0px":
				t.Errorf("the bar is not a stripe across the top of the window: %+v", bar)
			case bar.Opacity <= 0:
				t.Errorf("the bar is transparent: %+v", bar)
			case bar.Contrast < 3:
				t.Errorf("the bar is told from the page by a contrast of %.2f, want at least 3: %+v", bar.Contrast, bar)
			}
			tb.until(t, "the view", `location.search === "?state=ended" && !document.body.classList.contains("nav-busy")`)
		})
	}
}

// TestChangeRulesPickerAndEditorMergeInChrome (night-ux, "Not tried in a browser tonight"): on Change rules, choosing
// another rules file in the picker changes the view in place (the page is not loaded anew) and shows that file; and the
// raw YAML editor, with text typed into it, is reset to the other file's YAML by that pick, not merged with what was
// typed ("the form resets to the page's YAML, as a load did").
func TestChangeRulesPickerAndEditorMergeInChrome(t *testing.T) {
	f := newChangeFix(t)
	s, addr, _ := liveServer(t, f.root, 10*time.Second, 30*time.Second)
	s.cfg.Rules, s.cfg.Setup, s.cfg.Machine = f.svc, f.svc, f.svc.Machine
	src, oth := f.ref(t, f.source), f.ref(t, f.other)
	c := placeChrome(t)
	for _, w := range []int{1280, 390} {
		t.Run(strconv.Itoa(w), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), w, 900, "light")
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/rules/change?c=" + src.Ref + "&raw=1&view=full&t=tok123"})
			tb.until(t, "the editor", `document.readyState==='complete'&&!!window.tegoLive&&!!document.getElementById('yaml-text')&&!!document.querySelector('script[src="/static/place.js"]')&&!!history.state&&history.state.tego===1`)
			tb.eval(t, `window.__tegoMark = "kept"`)
			before := tb.eval(t, `document.getElementById('yaml-text').value`)
			tb.eval(t, `(function(){var ta=document.getElementById('yaml-text');ta.value='# typed before the pick\n'+ta.value;ta.dispatchEvent(new Event('input',{bubbles:true}));return ''})()`)
			// The picker is in two closed disclosures; picking a file and pressing Open is what a person does.
			tb.eval(t, `(function(){var s=document.querySelector('form.rules-pick select[name=c]');s.closest('form').closest('details').open=true;s.closest('details.builder-context').open=true;s.value=`+strconv.Quote(oth.Ref)+`;s.form.requestSubmit();return ''})()`)
			tb.until(t, "the other file's page", `document.querySelector('input[type=hidden][name=c]') && document.querySelector('input[type=hidden][name=c]').value === `+strconv.Quote(oth.Ref))
			if tb.eval(t, `window.__tegoMark`) != `"kept"` {
				t.Errorf("picking a file loaded the page anew; want a view change in place")
			}
			after := tb.eval(t, `document.getElementById('yaml-text') ? document.getElementById('yaml-text').value : ""`)
			if strings.Contains(after, "typed before the pick") {
				t.Errorf("the editor kept what was typed before the pick:\n%s", after)
			}
			if after == before {
				t.Errorf("the editor still holds the first file's YAML after the pick")
			}
			tb.clean(t, "after the pick")
		})
	}
}

// TestPendingMutationApprovalsInChrome (ASK-FS dashboard proof): the Approvals page with a held delete, folder, rename,
// symbolic link and hard link waiting shows one card for each, whose question is the plain-words one (askwords_test.go
// holds the words; this holds that a browser paints them), each with an Allow and a Deny control a person can reach by
// its name, and the page fits the window, in both colour schemes and at phone width.
func TestPendingMutationApprovalsInChrome(t *testing.T) {
	s, addr, _ := liveServer(t, mutationAskFixture(t), 10*time.Second, 30*time.Second)
	s.cfg.Now = func() time.Time { return mutNow }
	c := placeChrome(t)
	for _, tc := range []struct {
		w      int
		scheme string
	}{{1280, "light"}, {1280, "dark"}, {390, "light"}, {390, "dark"}} {
		t.Run(fmt.Sprintf("%d/%s", tc.w, tc.scheme), func(t *testing.T) {
			tb := sweepTab(t, c, t.Name(), tc.w, 900, tc.scheme)
			c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/approvals?t=tok123"})
			tb.until(t, "the queue", `document.readyState === "complete" && !!document.querySelector(".approval-queue")`)
			pageChecks(t, tb, "the approvals queue with held mutations", tc.w, "", "")
			for _, a := range mutAsks {
				c.call(t, tb.session, "Page.navigate", map[string]any{"url": "http://" + addr + "/approvals?run=" + mutRun + "&ask=" + a.id + "&t=tok123"})
				tb.until(t, "the "+a.op+" card", `document.readyState === "complete" && !!document.getElementById("q-`+a.id+`")`)
				if got := tb.eval(t, `document.getElementById("q-`+a.id+`").textContent.replace(/\s+/g, " ").trim()`); got != strconv.Quote(a.question) {
					t.Errorf("the %s card asks %s, want %q", a.op, got, a.question)
				}
				// An Allow and a Deny a person can reach by name (the accessible name is the label or the text).
				names := tb.eval(t, `JSON.stringify(Array.prototype.map.call(document.querySelectorAll("button, a.btn, input[type=submit]"), function (e) { return (e.getAttribute("aria-label") || e.textContent || e.value || "").trim().replace(/\s+/g, " "); }))`)
				var raw string
				_ = json.Unmarshal([]byte(names), &raw)
				var all []string
				if err := json.Unmarshal([]byte(raw), &all); err != nil {
					t.Fatalf("%v: %s", err, names)
				}
				allow, deny := false, false
				for _, n := range all {
					allow = allow || strings.HasPrefix(n, "Allow")
					deny = deny || strings.HasPrefix(n, "Deny")
				}
				if !allow || !deny {
					t.Errorf("the %s card has Allow %v and Deny %v among %q", a.op, allow, deny, all)
				}
				pageChecks(t, tb, "the "+a.op+" card", tc.w, "", "")
			}
		})
	}
}

// TestBackThroughAnOlderEntryInChrome (night-ux, scroll restoration): Back to the entry the reader left from is held by
// TestKeepPlaceEdgesInChrome. This is the entry before it: All at one scroll, the Ended chip (a view change in place, at
// another), a run's page (a page load), then Back twice. The first Back loads Ended anew and the second goes to All, an
// entry this document pushed and that the spec keeps in manual restoration while the reader was on Ended: each comes back
// at the scroll it was left at, with the view it showed.
func TestBackThroughAnOlderEntryInChrome(t *testing.T) {
	c := placeChrome(t)
	_, addr, _ := liveServer(t, manyRunsFixture(t), 10*time.Second, 30*time.Second)
	tb := edgeTab(t, c, "back-older", "http://"+addr+"/runs?t=tok123", 1440, 900)
	tb.until(t, "62 runs", `document.querySelectorAll('tbody tr[data-k]').length === 62`)
	chip := `Array.prototype.find.call(document.querySelectorAll('nav.chips a.chip'), function (a) { return a.textContent.indexOf("Ended") === 0; })`
	tb.eval(t, `window.scrollTo(0, 900)`)
	tb.until(t, "scrolled", `Math.round(window.scrollY) === 900`)
	tb.until(t, "the scroll's place in the history entry", `!!history.state && Math.abs(history.state.y - 900) <= 4`)
	tb.eval(t, chip+`.click()`)
	tb.until(t, "Ended", `location.search === "?state=ended" && document.querySelectorAll('tbody tr[data-k]').length === 61`)
	tb.eval(t, `window.scrollTo(0, 120)`)
	tb.until(t, "scrolled on Ended", `Math.round(window.scrollY) === 120 && !!history.state && Math.abs(history.state.y - 120) <= 4`)
	tb.eval(t, `document.querySelector('main a[href^="/runs/r-"]').click()`)
	tb.until(t, "a run page", `/^\/runs\/r-/.test(location.pathname) && document.readyState === "complete" && !!history.state && history.state.tego === 1`)
	tb.eval(t, `history.back()`)
	tb.until(t, "Back on Ended", `location.pathname === "/runs" && location.search === "?state=ended" && document.readyState === "complete" && document.querySelectorAll('tbody tr[data-k]').length === 61`)
	tb.until(t, "Ended's scroll", `Math.abs(window.scrollY - 120) <= 4 && !!history.state && history.state.tego === 1`)
	tb.eval(t, `history.back()`)
	tb.until(t, "Back on All", `location.pathname === "/runs" && location.search === "" && document.querySelectorAll('tbody tr[data-k]').length === 62`)
	tb.until(t, "All's scroll", `Math.abs(window.scrollY - 900) <= 4`)
}
