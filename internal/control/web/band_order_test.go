// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"slices"
	"strconv"
	"testing"

	"golang.org/x/net/html"
)

// rowAnswersFollowTheirLink checks the actual document and tab positions on Approvals' queue: each row's Allow once
// and Deny are the two stops right after the row's own link, so a person who reaches a request answers that request
// and no other, and the page has no band of its own for the oldest one.
func rowAnswersFollowTheirLink(doc *html.Node) bool {
	type control struct {
		node     *html.Node
		dom, tab int
	}
	var controls []control
	var rows []*html.Node
	dom, banner := 0, false
	walk(doc, func(n *html.Node) {
		dom++
		if id, _ := attr(n, "id"); id == "ask-banner" {
			banner = true
		}
		if cl, _ := attr(n, "class"); cl == "ap-row" {
			rows = append(rows, n)
		}
		if !focusable(n) {
			return
		}
		tab := 0
		if raw, ok := attr(n, "tabindex"); ok {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 0 {
				return
			}
			tab = parsed
		}
		controls = append(controls, control{n, dom, tab})
	})
	if banner || len(rows) == 0 {
		return false
	}
	slices.SortStableFunc(controls, func(a, b control) int {
		if a.tab > 0 && b.tab == 0 {
			return -1
		}
		if a.tab == 0 && b.tab > 0 {
			return 1
		}
		if a.tab != b.tab {
			return a.tab - b.tab
		}
		return a.dom - b.dom
	})
	at := map[*html.Node]int{}
	for i, c := range controls {
		at[c.node] = i
	}
	in := func(n, root *html.Node) bool {
		for p := n; p != nil; p = p.Parent {
			if p == root {
				return true
			}
		}
		return false
	}
	for _, row := range rows {
		var link, allow, deny *html.Node
		walk(row, func(n *html.Node) {
			switch v, _ := attr(n, "value"); {
			case n.Data == "a" && link == nil && in(n, row):
				link = n
			case n.Data == "button" && v == "approve":
				allow = n
			case n.Data == "button" && v == "deny":
				deny = n
			}
		})
		if link == nil || allow == nil || deny == nil || at[allow] != at[link]+1 || at[deny] != at[link]+2 {
			return false
		}
	}
	return true
}

func TestRowAnswersFollowTheirLink(t *testing.T) {
	s := newServer(t, twoRequestFixture(t))
	c := login(t, s)
	doc := parseHTML(t, "Approvals", getRaw(t, s, c, "/approvals"))
	if !rowAnswersFollowTheirLink(doc) {
		t.Fatal("a row's answers do not directly follow its link")
	}
}

func TestRowAnswersRejectAnAnswerBeforeItsLink(t *testing.T) {
	s := newServer(t, twoRequestFixture(t))
	c := login(t, s)
	doc := parseHTML(t, "Approvals", getRaw(t, s, c, "/approvals"))
	var row *html.Node
	walk(doc, func(n *html.Node) {
		if cl, _ := attr(n, "class"); row == nil && cl == "ap-row" {
			row = n
		}
	})
	form := row.LastChild
	row.RemoveChild(form)
	row.InsertBefore(form, row.FirstChild)
	if rowAnswersFollowTheirLink(doc) {
		t.Fatal("check accepts answers before their request's link")
	}
}

func TestRowAnswersRejectEarlierTabIndex(t *testing.T) {
	s := newServer(t, twoRequestFixture(t))
	c := login(t, s)
	doc := parseHTML(t, "Approvals", getRaw(t, s, c, "/approvals"))
	found := false
	walk(doc, func(n *html.Node) {
		if cl, _ := attr(n, "class"); !found && n.Data == "a" && cl == "phone-row" {
			n.Attr = append(n.Attr, html.Attribute{Key: "tabindex", Val: "1"})
			found = true
		}
	})
	if !found {
		t.Fatal("no queue link")
	}
	if rowAnswersFollowTheirLink(doc) {
		t.Fatal("check accepts a link pulled ahead of its answers in the actual tab order")
	}
}

func TestRowAnswersRejectABanner(t *testing.T) {
	s := newServer(t, twoRequestFixture(t))
	c := login(t, s)
	doc := parseHTML(t, "Approvals", getRaw(t, s, c, "/approvals"))
	walk(doc, func(n *html.Node) {
		if n.Data == "main" {
			n.AppendChild(&html.Node{Type: html.ElementNode, Data: "section", Attr: []html.Attribute{{Key: "id", Val: "ask-banner"}}})
		}
	})
	if rowAnswersFollowTheirLink(doc) {
		t.Fatal("check accepts a banner for a request the list already shows")
	}
}
