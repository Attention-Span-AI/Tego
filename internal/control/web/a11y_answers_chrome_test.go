// SPDX-License-Identifier: AGPL-3.0-only

//go:build chrome

package web

// Two waiting requests each offer Allow once and Deny. A person who hears a list of controls (a screen reader's list
// of buttons, voice control) must be able to tell the two apart, so the name of each answer says whose request it
// answers (WCAG 2.4.6, 2.5.3: the name still starts with the words on the button).

import (
	"fmt"
	"strings"
	"testing"
)

func TestA11yRequestAnswersAreNamedInChrome(t *testing.T) {
	p := newPhoneLess(t, richAgentsView())
	answered := 0
	for _, pg := range []struct{ name, path string }{
		{"overview", "/"}, {"approvals", "/approvals"}, {"approval", "/approvals?run=" + harmRun + "&ask=ask-9"},
		{"runs", "/runs"}, {"logs", "/logs"}, {"run", "/runs/" + harmRun},
	} {
		for _, w := range []int{390, 1280} {
			for _, theme := range []string{"light", "dark"} {
				t.Run(fmt.Sprintf("%s/%d/%s", pg.name, w, theme), func(t *testing.T) {
					tb := p.open(t, pg.path, w, theme)
					defer p.close(t, tb)
					seen := map[string]bool{}
					pairs, bare := 0, false
					for _, n := range readAX(t, tb).Reachable() {
						if n.Role != "button" || !(strings.HasPrefix(n.Name, "Allow once") || strings.HasPrefix(n.Name, "Deny")) {
							continue
						}
						pairs++
						if seen[n.Name] {
							t.Errorf("two answers are both named %q: a list of this page's controls cannot tell them apart", n.Name)
						}
						seen[n.Name] = true
						bare = bare || n.Name == "Allow once" || n.Name == "Deny"
					}
					if bare && pairs > 2 {
						t.Errorf("several requests are answerable here and an answer is still named only %q", "Allow once")
					}
					answered += pairs
				})
			}
		}
	}
	if answered == 0 {
		t.Error("no page offered an answer: the test measured nothing")
	}
}
