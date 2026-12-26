// SPDX-License-Identifier: AGPL-3.0-only

package backend

import (
	"strings"
	"testing"
)

// TestNotBuiltWordsFollowTheTree: a tree that can make the binary says how; the edition that cannot names no build, no
// make target and no tag, and says what the person can do instead.
func TestNotBuiltWordsFollowTheTree(t *testing.T) {
	was := RebuildAdvice
	t.Cleanup(func() { RebuildAdvice = was })
	RebuildAdvice = "make it"
	if NotBuiltFix() != "make it" || !strings.Contains(NotBuiltWhy(), "-tags tegobpf") {
		t.Errorf("a tree that can build the tiers says %q and %q", NotBuiltWhy(), NotBuiltFix())
	}
	RebuildAdvice = ""
	for _, text := range []string{NotBuiltFix(), NotBuiltWhy()} {
		for _, word := range []string{"make ", "tegobpf", "BPF", "build", "secure"} {
			if strings.Contains(text, word) {
				t.Errorf("the edition without the tiers says %q in %q", word, text)
			}
		}
	}
	if fix := NotBuiltFix(); !strings.Contains(fix, "tier: landlock") || !strings.Contains(fix, ForTeams) {
		t.Errorf("the edition's remedy is %q", fix)
	}
}
