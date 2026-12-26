// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRefusedSentenceRunsIsRefusedSentenceForSeveralRuns: a page that adds up runs says what a run's own page says,
// with "One run" or "Some runs" for "This run", and never "Nothing was refused." past a run that leaves a refused read
// no line (GAPS C60 (b)).
func TestRefusedSentenceRunsIsRefusedSentenceForSeveralRuns(t *testing.T) {
	for _, tc := range []struct {
		total, unrecorded int
		want              string
	}{
		{0, 0, "Nothing was refused."},
		{3, 0, ""},
		{0, 1, "No recorded action was refused; one run does not record refused reads (see Sensitive files read)."},
		{0, 2, "No recorded action was refused; some runs do not record refused reads (see Sensitive files read)."},
		{3, 1, "One run does not record refused reads, so a read it refused is not counted (see Sensitive files read)."},
		{3, 4, "Some runs do not record refused reads, so a read they refused is not counted (see Sensitive files read)."},
	} {
		if got := RefusedSentenceRuns(tc.total, tc.unrecorded); got != tc.want {
			t.Errorf("RefusedSentenceRuns(%d, %d) = %q, want %q", tc.total, tc.unrecorded, got, tc.want)
		}
	}
	one := strings.NewReplacer("One run", "This run", "one run", "this run")
	for _, total := range []int{0, 5} {
		if got, want := RefusedSentence(total, true), one.Replace(RefusedSentenceRuns(total, 1)); got != want {
			t.Errorf("RefusedSentence(%d, true) = %q is not the one-run words %q", total, got, want)
		}
	}
}

// TestCIReceiptRendererSaysTheSameWords: action/render.jq (the CI step summary and comment) writes the sentences of
// RefusedSentence, so the receipt of a run whose refused reads leave no line cannot drift from tego session show.
func TestCIReceiptRendererSaysTheSameWords(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "action", "render.jq"))
	if err != nil {
		t.Skipf("no action directory in this tree: %v", err)
	}
	for _, total := range []int{0, 1} {
		if w := RefusedSentence(total, true); !strings.Contains(string(b), w) {
			t.Errorf("action/render.jq does not carry %q", w)
		}
	}
}
