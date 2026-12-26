// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// Each Glossary entry ends in a "See it" link that goes to a different page. A list of the page's links (a screen
// reader's, or a voice command's) must tell them apart, so the name says which term it belongs to (WCAG 2.4.4), and
// still starts with the words shown (2.5.3).

import (
	"fmt"
	"strings"
	"testing"
)

func TestA11yGlossaryLinksNameTheirTermInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	for _, w := range []int{390, 1280} {
		t.Run(fmt.Sprint(w), func(t *testing.T) {
			tb := p.open(t, "/glossary", w, "light")
			defer p.close(t, tb)
			seen := map[string]int{}
			n := 0
			for _, node := range readAX(t, tb).Reachable() {
				if node.Role == "link" && strings.HasPrefix(node.Name, "See it") {
					n++
					seen[node.Name]++
					if node.Name == "See it" {
						t.Errorf("a Glossary link is named only %q: it does not say which term it belongs to", node.Name)
					}
				}
			}
			if n == 0 {
				t.Fatal("no See it link on the Glossary: the test measured nothing")
			}
			for name, c := range seen {
				if c > 1 {
					t.Errorf("%d Glossary links are all named %q", c, name)
				}
			}
		})
	}
}
