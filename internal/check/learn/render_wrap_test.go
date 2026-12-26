// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"strings"
	"testing"
)

// An entry's comment is broken at spaces into lines of at most commentWidth columns, each after the first a comment of
// its own; a comment that fits stays on the entry's line.
func TestEntryCommentsAreWrapped(t *testing.T) {
	long := "seen once; a name that reaches the file the run started on the PATH it recorded; it binds to the name wherever the " +
		"program is found, so a copy of the program under that name elsewhere on the PATH is admitted too; check it with tego rules check"
	var b strings.Builder
	writeEntry(&b, `    - "bash"  # `, "      # ", long)
	lines := strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
	if len(lines) < 2 {
		t.Fatalf("a 250-character comment is one line:\n%s", b.String())
	}
	for i, l := range lines {
		if len(l) > commentWidth {
			t.Errorf("line %d is %d columns: %q", i, len(l), l)
		}
		if i > 0 && !strings.HasPrefix(l, "      # ") {
			t.Errorf("line %d is not a comment: %q", i, l)
		}
	}
	if got := unwrapComments(strings.TrimSuffix(b.String(), "\n")); got != `    - "bash"  # `+long {
		t.Errorf("the words changed:\n%s", got)
	}
	b.Reset()
	writeEntry(&b, `    - "git"  # `, "      # ", "seen once")
	if b.String() != "    - \"git\"  # seen once\n" {
		t.Errorf("a short comment changed: %q", b.String())
	}
}
