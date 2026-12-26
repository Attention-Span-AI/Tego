// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// A facet list is rebuilt and reordered by the filter it just changed (static/place.js on live.js's merge): the
// keyboard's focus stays with the facet it was on, and a control the view takes away does not hand it to the control
// that now stands in its place. Run it by hand, through the box's memory slice:
//
//	go test -tags chrome -run TestFacetFocusFollowsItsValueInChrome ./internal/control/web

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFacetFocusFollowsItsValueInChrome(t *testing.T) {
	c := placeChrome(t)
	root, _ := progFixture(t)
	_, addr, _ := liveServer(t, root, 10*time.Second, 30*time.Second)
	lg := c.open(t, "logs", "http://"+addr+"/logs?t=tok123&where=kind%3Anet")
	lg.c.call(t, lg.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": false})
	lg.until(t, "loaded", `document.readyState === "complete" && document.documentElement.classList.contains("lq-js")`)
	lg.eval(t, `window.__tegoMark = "kept"`)
	lg.eval(t, `document.querySelector("details.lq-adv").open = true`)
	kinds := `Array.prototype.find.call(document.querySelectorAll(".lq-facets section"), function (s) { return s.querySelector(".lq-fh").textContent === "Kind"; })`
	labels := `Array.prototype.map.call(` + kinds + `.querySelectorAll(".lq-l"), function (l) { return l.textContent; }).join("|")`

	// The one active kind, removed: every kind comes back, ordered by count, and it is no longer the first.
	net := lg.eval(t, labels)
	lg.eval(t, `(function () { var a = `+kinds+`.querySelector("a.lq-add"); a.focus(); a.click(); })()`)
	lg.until(t, "every line again", `location.search === "" && `+kinds+`.querySelectorAll("li").length > 1`)
	if lg.eval(t, `window.__tegoMark`) != `"kept"` {
		t.Fatal("the page loaded anew: the view did not change in place")
	}
	if first := lg.eval(t, kinds+`.querySelector(".lq-l").textContent`); first == net {
		t.Fatalf("the list did not reorder (%s): the test shows nothing", lg.eval(t, labels))
	}
	lg.until(t, "the new view said", `!!(document.getElementById("nav-say") || {}).textContent`)
	if on := lg.eval(t, `(document.activeElement.querySelector(".lq-l") || {}).textContent || ""`); on != net {
		t.Errorf("after the facet the focus is on %s of %s, want %s", on, lg.eval(t, labels), net)
	}

	// Leave out takes its own facet away: the focus does not move to the next facet's Leave out, where a second press
	// would leave that one out too.
	lg.eval(t, `(function () { var a = `+kinds+`.querySelector("a.lq-not"); a.focus(); a.click(); })()`)
	lg.until(t, "a kind left out", `location.search.indexOf("-kind") >= 0 && !document.querySelector("main").getAttribute("aria-busy")`)
	lg.until(t, "the focus placed", `document.activeElement !== document.body`)
	if lg.eval(t, `document.activeElement.classList.contains("lq-not")`) != "false" {
		t.Errorf("after Leave out the focus is on another facet's Leave out: %s", lg.eval(t, `document.activeElement.getAttribute("aria-label")`))
	}

	// New lines of the run reorder the list under the focus, with no view change (live.js's merge alone).
	all := c.open(t, "live", "http://"+addr+"/logs?t=tok123")
	all.c.call(t, all.session, "Emulation.setDeviceMetricsOverride", map[string]any{"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": false})
	all.until(t, "loaded", `document.readyState === "complete" && document.documentElement.classList.contains("lq-js")`)
	all.eval(t, `document.querySelector("details.lq-adv").open = true`)
	all.eval(t, `Array.prototype.find.call(`+kinds+`.querySelectorAll("a.lq-add"), function (a) { return a.querySelector(".lq-l").textContent === "Network"; }).focus()`)
	before := all.eval(t, labels)
	f, err := os.OpenFile(filepath.Join(root, progRun, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	for i := 153; i < 156; i++ {
		_, err = f.WriteString(line(progRun, "codex", i, progT0.Add(time.Duration(i)*time.Second), "net",
			`"verdict":"refused","rule":"net.deny[evil.example]","reason":"net-not-allowed","proto":"tcp","dst":"203.0.113.9:443","host":"evil.example"`))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	all.until(t, "the list reordered", labels+` !== `+before)
	if on := all.eval(t, `(document.activeElement.querySelector(".lq-l") || {}).textContent || ""`); on != `"Network"` {
		t.Errorf("after new lines the focus is on %s of %s, want Network", on, all.eval(t, labels))
	}
}
