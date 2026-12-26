// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

import (
	"encoding/json"
	"testing"
)

// axNode is one node of the accessibility tree Chrome gives a screen reader (Accessibility.getFullAXTree): the fields
// the Chrome tests read.
type axNode struct {
	ID       string
	Backend  int // the DOM node it stands for, 0 for a node that is none (the root, an anonymous box)
	Ignored  bool
	Role     string
	Name     string
	Level    float64 // a heading's level, 0 for any other node
	Live     string  // the live-region setting, "" when it has none
	Children []string
}

// axTree is the whole tree of the page tb is on.
type axTree struct {
	Nodes []axNode
	byID  map[string]int
}

// readAX reads the accessibility tree of the page tb is on.
func readAX(t *testing.T, tb *tab) *axTree {
	t.Helper()
	var raw struct {
		Nodes []struct {
			NodeID           string
			BackendDOMNodeID int
			Ignored          bool
			Role             struct{ Value string }
			Name             struct{ Value string }
			Properties       []struct {
				Name  string
				Value struct{ Value any }
			}
			ChildIDs []string
		}
	}
	if err := json.Unmarshal(tb.c.call(t, tb.session, "Accessibility.getFullAXTree", map[string]any{}), &raw); err != nil {
		t.Fatal(err)
	}
	tree := &axTree{byID: map[string]int{}}
	for i, n := range raw.Nodes {
		node := axNode{ID: n.NodeID, Backend: n.BackendDOMNodeID, Ignored: n.Ignored, Role: n.Role.Value, Name: n.Name.Value, Children: n.ChildIDs}
		for _, p := range n.Properties {
			switch p.Name {
			case "level":
				node.Level, _ = p.Value.Value.(float64)
			case "live":
				node.Live, _ = p.Value.Value.(string)
			}
		}
		tree.Nodes = append(tree.Nodes, node)
		tree.byID[n.NodeID] = i
	}
	return tree
}

// Reachable are the nodes a screen reader can reach: those not left out of the tree.
func (a *axTree) Reachable() []axNode {
	var out []axNode
	for _, n := range a.Nodes {
		if !n.Ignored {
			out = append(out, n)
		}
	}
	return out
}

// Has reports whether a reachable node has the role and, when name is not "", exactly that name.
func (a *axTree) Has(role, name string) bool {
	for _, n := range a.Reachable() {
		if n.Role == role && (name == "" || n.Name == name) {
			return true
		}
	}
	return false
}

// Walk calls fn on the node with the DOM node id backend and on everything beneath it, with its depth (0 for the
// node itself), each node once; fn returns false to leave a node's children out. It reports whether the node is
// in the tree at all.
func (a *axTree) Walk(backend int, fn func(n axNode, depth int) bool) bool {
	found := false
	seen := map[string]bool{}
	var walk func(id string, depth int)
	walk = func(id string, depth int) {
		i, ok := a.byID[id]
		if !ok || seen[id] {
			return
		}
		seen[id] = true
		if !fn(a.Nodes[i], depth) {
			return
		}
		for _, ch := range a.Nodes[i].Children {
			walk(ch, depth+1)
		}
	}
	for _, n := range a.Nodes {
		if n.Backend == backend {
			found = true
			walk(n.ID, 0)
		}
	}
	return found
}

// domBackendID is the DOM node id the first element sel names has, for Walk; ok is false when there is none.
func domBackendID(t *testing.T, c *cdp, tb *tab, sel string) (id int, ok bool) {
	t.Helper()
	c.call(t, tb.session, "DOM.enable", map[string]any{})
	c.call(t, tb.session, "Accessibility.enable", map[string]any{})
	var doc struct{ Root struct{ NodeID int } }
	if err := json.Unmarshal(c.call(t, tb.session, "DOM.getDocument", map[string]any{"depth": 0}), &doc); err != nil {
		t.Fatal(err)
	}
	var found struct{ NodeID int }
	if err := json.Unmarshal(c.call(t, tb.session, "DOM.querySelector", map[string]any{"nodeId": doc.Root.NodeID, "selector": sel}), &found); err != nil || found.NodeID == 0 {
		return 0, false
	}
	var described struct{ Node struct{ BackendNodeID int } }
	if err := json.Unmarshal(c.call(t, tb.session, "DOM.describeNode", map[string]any{"nodeId": found.NodeID}), &described); err != nil {
		t.Fatal(err)
	}
	return described.Node.BackendNodeID, true
}
