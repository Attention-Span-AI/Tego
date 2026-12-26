// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestSignalCSSSetsEachPropertyOfASelectorOnce: two rules of one selector that set the same property make the look
// depend on which comes last; the Overview's refusal rows ran together because `.iv-linked > li` was a flex row in one
// rule and a block in a later one.
func TestSignalCSSSetsEachPropertyOfASelectorOnce(t *testing.T) {
	b, err := assets.ReadFile("static/signal.css")
	if err != nil {
		t.Fatal(err)
	}
	rule := regexp.MustCompile(`^([^@\s{][^{]*?)\s*\{(.*)\}\s*$`) // a rule on one line, not inside an @media block
	seen := map[string]string{}
	for n, line := range strings.Split(string(b), "\n") {
		m := rule.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		for _, decl := range strings.Split(m[2], ";") {
			prop, _, ok := strings.Cut(decl, ":")
			if prop = strings.TrimSpace(prop); !ok || prop == "" {
				continue
			}
			key := m[1] + " { " + prop
			if first, again := seen[key]; again {
				t.Errorf("signal.css line %d sets %s of %q again (first on line %s)", n+1, prop, m[1], first)
			}
			seen[key] = strconv.Itoa(n + 1)
		}
	}
}
