// SPDX-License-Identifier: AGPL-3.0-only

package gaps

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestEveryGapReasonHasWords: every string constant named Gap<Something> anywhere in the product's code is a gap's what
// or its why. A why has a phrase in KindWords, so the run's closing line, the receipt and tego status can say which kind
// of gap they count; a new reason without one fails here.
func TestEveryGapReasonHasWords(t *testing.T) {
	whats := map[string]bool{record.GapCapture: true, record.GapRecord: true, record.GapEnforce: true, record.GapLimits: true}
	root := filepath.Join("..", "..", "..")
	seen := 0
	for _, dir := range []string{"internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			file, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			ast.Inspect(file, func(n ast.Node) bool {
				spec, ok := n.(*ast.ValueSpec)
				if !ok {
					return true
				}
				for i, name := range spec.Names {
					if !strings.HasPrefix(name.Name, "Gap") || i >= len(spec.Values) {
						continue
					}
					lit, ok := spec.Values[i].(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					why, err := strconv.Unquote(lit.Value)
					if err != nil || whats[why] {
						continue
					}
					seen++
					if words, ok := KindWords(why); !ok || words == "" {
						t.Errorf("%s: %s = %q has no phrase in KindWords", path, name.Name, why)
					}
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if seen < 80 {
		t.Fatalf("found only %d gap reasons: the scan is not looking where they are", seen)
	}
}

// TestKindsWords: each kind in a person's words with its reason beside it, the most frequent first, a count where it is
// more than one, and a reason this tego has no phrase for named as it is.
func TestKindsWords(t *testing.T) {
	got := KindsWords([]KindCount{{"channel-full", 1}, {"h2", 3}, {"made-up-reason", 1}})
	h2, _ := KindWords("h2")
	full, _ := KindWords("channel-full")
	want := h2 + " (h2, 3 times); " + full + " (channel-full); a gap of a kind this tego does not know (made-up-reason)"
	if got != want {
		t.Errorf("KindsWords =\n%q\nwant\n%q", got, want)
	}
	if KindsWords(nil) != "" {
		t.Error("no kinds said something")
	}
}
