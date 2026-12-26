// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A change that names more entries than one preview asks the compiled rules about (a deny that takes seventy ask entries
// beneath it with it) asks nothing: the plan is still the comparison's, and every sentence is the file's words and says
// why, as it does for a side the rows cannot say.
func TestAChangeOverTheCapSaysItsSentencesAreTheFilesOwnWords(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	var asks []string
	for i := range maxAsked + 6 {
		d := filepath.Join(f.proj, "docs", fmt.Sprintf("d%02d", i))
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
		asks = append(asks, fmt.Sprintf("./docs/d%02d/", i))
	}
	writeFile(t, f.contract, directionHead+"fs:\n  ask_read: ["+strings.Join(asks, ", ")+"]\n")
	c := f.ref(t, f.contract)
	p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base, Edits: []Edit{{"add", "fs.deny_read", "./docs/"}}})
	if err != nil || p.Err != "" || !p.compared {
		t.Fatalf("plan: %v %q compared %v", err, p.Err, p.compared)
	}
	if len(p.ask.entries) != 0 || len(p.facts) != 0 || len(p.Sentences) <= maxAsked {
		t.Fatalf("%d entries asked, %d facts, %d sentences: the case is not over the cap", len(p.ask.entries), len(p.facts), len(p.Sentences))
	}
	for i, s := range p.Sentences {
		if s.Note != unreadNote+overCapWhy {
			t.Fatalf("sentence %d (%q) has the note %q", i, s.After, s.Note)
		}
	}
	if p.Direction != "narrows" && !p.NeedsAck {
		t.Errorf("a %s change needs no acknowledgement", p.Direction)
	}
}
