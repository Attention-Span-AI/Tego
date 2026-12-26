// SPDX-License-Identifier: AGPL-3.0-only

package subpath

import (
	"math/rand/v2"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// The bodies the callers of Within had before they asked it, kept here so that a change to Within that changes one
// of their answers fails. Each is compared on the inputs its callers can give it (its domain).

// relForm was internal/rulefile's under, internal/control/draftcompile's directoryWithin and internal/selftest's
// within: filepath.Rel, cleaning both. Its callers never pass an empty path or folder (Rel reads "" as ".").
func relForm(p, dir string) bool {
	rel, err := filepath.Rel(dir, p)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}

// ruleForm was internal/check/rule's within: both clean and absolute, or empty.
func ruleForm(p, root string) bool {
	return root != "" && p != "" && (p == root || root == "/" || strings.HasPrefix(p, root+"/"))
}

// learnForm was internal/check/learn's within: both clean and absolute.
func learnForm(p, root string) bool {
	if root == "/" {
		return true
	}
	return p == root || strings.HasPrefix(p, root+"/")
}

// TestWithinKeepsTheMovedAnswers runs Within against each old body on generated paths: spellings with "", ".",
// "..", a doubled or trailing slash, siblings sharing a prefix (b, bc, ..c), relative and absolute, and a path that
// often extends the folder.
func TestWithinKeepsTheMovedAnswers(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	parts := []string{"a", "b", "bc", "..c", "..", ".", ""}
	gen := func() string {
		var b strings.Builder
		if r.IntN(3) > 0 {
			b.WriteByte('/')
		}
		for i := range r.IntN(5) {
			if i > 0 {
				b.WriteByte('/')
			}
			b.WriteString(parts[r.IntN(len(parts))])
		}
		if r.IntN(6) == 0 {
			b.WriteByte('/')
		}
		return b.String()
	}
	cleanAbs := func(s string) bool { return s != "" && path.IsAbs(s) && path.Clean(s) == s }
	counts := map[string]int{}
	for range 200000 {
		dir := gen()
		p := gen()
		if r.IntN(2) == 0 {
			p = dir + "/" + p
		}
		got := Within(p, dir)
		if p != "" && dir != "" {
			counts["rel"]++
			if want := relForm(p, dir); got != want {
				t.Fatalf("Within(%q, %q) = %v, the filepath.Rel form said %v", p, dir, got, want)
			}
		}
		if (p == "" || cleanAbs(p)) && (dir == "" || cleanAbs(dir)) {
			counts["rule"]++
			if want := ruleForm(p, dir); got != want {
				t.Fatalf("Within(%q, %q) = %v, rule's within said %v", p, dir, got, want)
			}
		}
		if cleanAbs(p) && cleanAbs(dir) {
			counts["learn"]++
			if want := learnForm(p, dir); got != want {
				t.Fatalf("Within(%q, %q) = %v, learn's within said %v", p, dir, got, want)
			}
		}
	}
	for _, form := range []string{"rel", "rule", "learn"} {
		if counts[form] < 1000 {
			t.Fatalf("only %d inputs in the domain of the %s form: the generator is too narrow", counts[form], form)
		}
	}
}
