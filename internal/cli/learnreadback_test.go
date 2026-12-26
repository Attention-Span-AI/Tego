// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/learn"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestLearnHandsOutNothingThatDoesNotReadBack: a proposal whose file is not its rules (here an entry no contract takes)
// leaves by no way, and the command says that Tego is at fault, with the code of an internal error.
func TestLearnHandsOutNothingThatDoesNotReadBack(t *testing.T) {
	w := newRegistryWorld(t)
	out := filepath.Join(resolvedTemp(t), "p.yaml")
	for name, o := range map[string]learnOptions{"printed": {}, "--out": {out: out}, "--save": {save: "bot"}} {
		p := &learn.Proposal{Name: "bot", Command: []string{"sh"}, Exec: []learn.Item{{Value: ""}}}
		var stdout, stderr bytes.Buffer
		hint, _, file, code := deliverProposal(context.Background(), o, p, t.TempDir(), &machineOnce{stderr: &stderr}, &stdout, &stderr)
		if code != identity.ExitError || stdout.Len() != 0 || hint != "" || file != "" {
			t.Errorf("%s: exit %d, hint %q, file %q, stdout:\n%s", name, code, hint, file, stdout.String())
		}
		if e := stderr.String(); !strings.Contains(e, "this is a fault in Tego, not in the run; nothing was written") {
			t.Errorf("%s: stderr:\n%s", name, e)
		}
	}
	if _, err := os.Lstat(out); err == nil {
		t.Error("--out wrote the file")
	}
	if got := saved(t, w, "bot"); got != "" {
		t.Errorf("--save wrote:\n%s", got)
	}
}
