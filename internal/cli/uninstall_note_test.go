// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestUninstallSaysFeatureNotesBeforeItAsks: what a feature says of its own things stands above the first question.
func TestUninstallSaysFeatureNotesBeforeItAsks(t *testing.T) {
	r := newRig(t)
	r.env.featureNotes = func(context.Context) []string { return []string{"A feature keeps its things here."} }
	if code := r.run("n\n"); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	note, question := strings.Index(out, "A feature keeps its things here."), strings.Index(out, "Remove what is listed")
	if note < 0 || question < note {
		t.Errorf("the note is not above the question:\n%s", out)
	}
}

// TestFeatureUninstallNotes: each registered feature is given the machine config, and a build without one says nothing.
func TestFeatureUninstallNotes(t *testing.T) {
	was := uninstallNotes
	t.Cleanup(func() { uninstallNotes = was })
	uninstallNotes = nil
	if got := featureUninstallNotes(t.Context()); got != nil {
		t.Errorf("no feature, and the notes are %q", got)
	}
	t.Setenv("TEGO_CONFIG", "")
	for _, word := range []string{"one", "two"} {
		RegisterUninstallNote(func(_ context.Context, m *config.Machine) []string {
			if m == nil {
				t.Error("no machine config")
			}
			return []string{word}
		})
	}
	if got := strings.Join(featureUninstallNotes(t.Context()), ","); got != "one,two" {
		t.Errorf("notes %q", got)
	}
}
