// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// What a screen reader is given on the pages a person reaches by a link (DASH-G4). The keyboard journey walks ten of
// them; this walks the rest, and the page a person without a session gets, in the same headless Chrome at 390, 768 and
// 1440 px, light and dark, against the same canned ledger. On each page it holds what the journey holds (pageChecks:
// no sideways scroll, no page error, no Content Security Policy break, nothing under 24 px at 390) and reads the
// accessibility tree (Accessibility.getFullAXTree, read by readAX): one main landmark; a navigation landmark, each one
// named when there is more than one; one level-1 heading with a name; no button, link or form control without a name;
// no image without a name that is not marked as decoration; a document title and a language. The tree is what a
// screen reader is given, not what it says: how a page sounds is a person's to hear (docs/DASHBOARD.md), and nothing
// here judges wording. A rule a page breaks that is not fixed is listed in known with the debt entry that says why; the
// test fails when that exception no longer holds, so it cannot go stale. Run by hand:
//
//	go test -tags chrome -count=1 -run TestPagesAccessibilityInChrome ./internal/control/web

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// axPage is one page the test opens.
type axPage struct {
	name string
	path string
	// signedOut marks a page a person without a session gets: it is one self-contained card, with no navigation.
	signedOut bool
	// known maps a rule of axProblems the page breaks, and is listed as breaking, to the debt entry that says why.
	known map[string]string
}

// axInteractive are the roles of what a person operates; each needs a name.
var axInteractive = []string{"button", "link", "textbox", "searchbox", "combobox", "listbox", "checkbox", "radio", "switch", "tab", "menuitem", "slider", "spinbutton"}

// axProblems checks the tree of the page tb is on and returns the rules it breaks, by rule name, with what was seen.
// A signed-out page has no navigation to name, and the rest of the rules are the same for it.
func axProblems(t *testing.T, tb *tab, signedOut bool) map[string]string {
	t.Helper()
	got := map[string]string{}
	count := map[string]int{}
	var unnamedNav, unnamedControl, unnamedImage []string
	for _, n := range readAX(t, tb).Reachable() {
		switch n.Role {
		case "main", "navigation":
			count[n.Role]++
			if n.Role == "navigation" && n.Name == "" {
				unnamedNav = append(unnamedNav, "navigation")
			}
		case "heading":
			if n.Level == 1 {
				count["h1"]++
				if strings.TrimSpace(n.Name) == "" {
					got["h1-named"] = "a level-1 heading has no name"
				}
			}
		case "image", "img":
			if strings.TrimSpace(n.Name) == "" {
				unnamedImage = append(unnamedImage, n.Role)
			}
		}
		if slices.Contains(axInteractive, n.Role) && strings.TrimSpace(n.Name) == "" {
			unnamedControl = append(unnamedControl, n.Role)
		}
	}
	if count["main"] != 1 {
		got["one-main"] = fmt.Sprintf("%d main landmarks", count["main"])
	}
	if !signedOut && count["navigation"] < 1 {
		got["navigation"] = "no navigation landmark"
	}
	if count["navigation"] > 1 && len(unnamedNav) > 0 {
		got["navigation-named"] = fmt.Sprintf("%d of %d navigation landmarks have no name", len(unnamedNav), count["navigation"])
	}
	if count["h1"] != 1 {
		got["one-h1"] = fmt.Sprintf("%d level-1 headings", count["h1"])
	}
	if len(unnamedControl) > 0 {
		got["control-named"] = "no name: " + strings.Join(unnamedControl, ", ")
	}
	if len(unnamedImage) > 0 {
		got["image-named"] = fmt.Sprintf("%d images with no name and not marked as decoration", len(unnamedImage))
	}
	if v := tb.eval(t, `document.title.trim() !== "" && document.documentElement.lang.trim() !== ""`); v != "true" {
		got["title-lang"] = tb.eval(t, `"title " + JSON.stringify(document.title) + ", lang " + JSON.stringify(document.documentElement.lang)`)
	}
	return got
}

// axRules are every rule axProblems can name, so that a known exception for one that does not exist fails.
var axRules = []string{"one-main", "navigation", "navigation-named", "one-h1", "h1-named", "control-named", "image-named", "title-lang"}

func TestPagesAccessibilityInChrome(t *testing.T) {
	c := placeChrome(t)
	root := fixture(t)
	_, addr, _ := liveServerConfig(t, Config{Ledger: root, Machine: config.Builtin()}, 10*time.Second, 30*time.Second)
	base := "http://" + addr
	run := "/runs/" + harmRun

	// The pages a person without a session gets come first: the browser keeps the session cookie the token sets.
	signedOut := []axPage{
		{name: "the signed-out page", path: "/", signedOut: true},
		{name: "the page a wrong token gets", path: "/?t=wrong", signedOut: true},
	}
	pages := []axPage{
		{name: "the Overview", path: "/"},
		{name: "the Overview (/overview)", path: "/overview"},
		{name: "Agents", path: "/agents"},
		{name: "Detections", path: "/detections"},
		{name: "Refusals", path: "/refusals"},
		{name: "Runs", path: "/runs"},
		{name: "The machine", path: "/machine"},
		{name: "Rules", path: "/rules"},
		{name: "New rules", path: "/rules/new"},
		{name: "Compare, choosing", path: "/compare"},
		{name: "Compare, two runs", path: "/compare?a=" + cleanRun + "&b=" + harmRun},
		{name: "Investigate", path: run + "/investigate/1"},
		{name: "Glossary", path: "/glossary"},
		{name: "Severity", path: "/severity"},
		{name: "More", path: "/more"},
		{name: "MCP tools", path: "/mcp"},
		{name: "Model routes", path: "/routes"},
		{name: "Approvals", path: "/approvals"},
		{name: "Logs", path: "/logs"},
		{name: "A run", path: run},
		{name: "A run's Receipt tab", path: run + "/receipt"},
		{name: "A line", path: run + "/lines/1"},
	}
	pages = slices.DeleteFunc(pages, func(p axPage) bool { return absentPage(p.path) })
	for _, p := range pages {
		for rule := range p.known {
			if !slices.Contains(axRules, rule) {
				t.Fatalf("%s: known exception for %q, which is no rule of axProblems", p.name, rule)
			}
		}
	}

	// The checks are no help unless they can fail: a page broken in each way they look for must be reported for each.
	cy := sweepTab(t, c, "canary", 1440, 900, "light")
	cy.c.call(t, cy.session, "Page.navigate", map[string]any{"url": base + "/?t=tok123"})
	arrive(t, cy, "the Overview", `location.pathname === "/" && !location.search`)
	cy.c.call(t, cy.session, "Page.navigate", map[string]any{"url": base + "/glossary"})
	arrive(t, cy, "Glossary", `location.pathname === "/glossary"`)
	if got := axProblems(t, cy, false); len(got) != 0 {
		t.Errorf("the canary's page is not clean before it is broken: %v", got)
	}
	cy.eval(t, `(function () {
		var b = document.body, add = function (html) { b.insertAdjacentHTML("beforeend", html); };
		document.title = ""; document.documentElement.removeAttribute("lang");
		add("<main>a second main</main><h1>a second h1</h1><h1></h1><button></button><input type=text><img src=/static/favicon.svg>");
		document.querySelectorAll("nav, [role=navigation]").forEach(function (n) { n.remove(); });
		add("<nav>one</nav><nav>two</nav>");
		return "";
	})()`)
	broken := axProblems(t, cy, false)
	for _, rule := range axRules {
		if _, ok := broken[rule]; !ok && rule != "navigation" {
			t.Errorf("the page was broken for %q and the check did not report it; it reported %v", rule, broken)
		}
	}
	cy.eval(t, `document.querySelectorAll("nav").forEach(function (n) { n.remove(); }), ""`)
	if _, ok := axProblems(t, cy, false)["navigation"]; !ok {
		t.Error("the page lost every navigation landmark and the check did not report it")
	}
	cy.c.closeTarget(t, cy.target)

	check := func(tb *tab, p axPage, w int, cfg string) {
		t.Helper()
		if p.signedOut {
			tb.until(t, p.name, `document.readyState === "complete" && !!document.querySelector("h1")`)
		} else {
			arrive(t, tb, p.name, `location.pathname === `+strconv.Quote(strings.SplitN(p.path, "?", 2)[0]))
		}
		if p.signedOut {
			// A page that says no is a 401 and the browser logs it; any other page error is still one.
			tb.eval(t, `0`)
			for _, pr := range tb.problems() {
				if !strings.Contains(pr, "status of 401 (Unauthorized)") {
					t.Errorf("%s: %s: %s", tb.name, p.name, pr)
				}
			}
		}
		pageChecks(t, tb, p.name, w, "ax-"+strings.NewReplacer("/", "-", "?", "-", "&", "-", "=", "-").Replace(p.path)+"-"+cfg, "")
		got := axProblems(t, tb, p.signedOut)
		for _, rule := range axRules {
			why, broken := got[rule]
			debt, listed := p.known[rule]
			switch {
			case broken && !listed:
				t.Errorf("%s: %s: breaks %q: %s", tb.name, p.name, rule, why)
			case !broken && listed:
				t.Errorf("%s: %s: is listed as breaking %q (%s) but keeps it: take the exception out", tb.name, p.name, rule, debt)
			case broken:
				t.Logf("%s: %s: known (%s): %s: %s", tb.name, p.name, debt, rule, why)
			}
		}
	}

	for _, phase := range []struct {
		pages   []axPage
		session bool
	}{{signedOut, false}, {pages, true}} {
		for _, sz := range sweepSizes {
			for _, scheme := range []string{"light", "dark"} {
				cfg := fmt.Sprintf("%d-%s", sz[0], scheme)
				tb := sweepTab(t, c, "pages at "+cfg, sz[0], sz[1], scheme)
				if phase.session {
					tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": base + "/?t=tok123"})
					arrive(t, tb, "the Overview", `location.pathname === "/" && !location.search`)
				}
				for _, p := range phase.pages {
					tb.c.call(t, tb.session, "Page.navigate", map[string]any{"url": base + p.path})
					check(tb, p, sz[0], cfg)
				}
				tb.c.closeTarget(t, tb.target)
			}
		}
	}
	fmt.Printf("pages by accessibility tree in chrome: %d pages and %d signed-out pages at 390, 768 and 1440, light and dark\n", len(pages), len(signedOut))
}
