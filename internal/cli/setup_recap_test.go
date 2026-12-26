// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestStartKeptRulesScreen: a person who picks other rules and then keeps the ones that are there reads those on the
// screen before anything starts.
func TestStartKeptRulesScreen(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	t.Setenv("CLAUDE_CODE_OAUTH_TOKEN", "x")
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	if code, out, errs := runGuide(t, "1\n\n"); code != identity.ExitOK {
		t.Fatalf("initial: %d %s %s", code, out, errs)
	}
	before := savedRules(t, guideSample)
	code, out, errs := runGuide(t, "1\nc\n2\n2\n\n1\n\n") // Read-only review, then No to "Overwrite it?"
	if code != identity.ExitOK {
		t.Fatalf("keep: %d %s %s", code, out, errs)
	}
	review, kept, _ := strings.Cut(out, "✓ Kept agent "+guideSample)
	wantAll(t, "the review's screen", review, "Changes files in      ~/tego-sample/.tego/claude\n")
	wantAll(t, "the kept rules' screen", kept, "Claude Code in ~/tego-sample, under the rules tego-sample:", "Changes files in      ~/tego-sample\n")
	if got := savedRules(t, guideSample); got != before {
		t.Fatal("kept file changed")
	}
}
