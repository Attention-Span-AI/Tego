// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// TestNotes: a feature's lines end the report, in text and in JSON, and change no verdict. A build without a feature has
// none of it.
func TestNotes(t *testing.T) {
	was := notes
	t.Cleanup(func() { notes = was })
	notes = nil
	write := func() (r *Report, text, asJSON string) {
		t.Helper()
		m := config.Builtin()
		r = probeState{}.report(m, "")
		r.addNotes(t.Context(), m)
		var b bytes.Buffer
		if err := r.WriteText(&b); err != nil {
			t.Fatal(err)
		}
		j, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return r, b.String(), string(j)
	}
	plain, text, asJSON := write()
	if strings.Contains(text, "note: ") || strings.Contains(asJSON, `"notes"`) {
		t.Errorf("no feature, and the report has a note:\n%s\n%s", text, asJSON)
	}
	RegisterNote(func(context.Context, *config.Machine) []string { return []string{"put this right\x1b[2J"} })
	noted, text, asJSON := write()
	if !strings.Contains(text, "\nnote: put this right") || strings.Contains(text, "\x1b") || !strings.Contains(asJSON, `"notes":["put this right`) {
		t.Errorf("the note is not in the report:\n%q\n%s", text, asJSON)
	}
	if plain.ExitCode() != noted.ExitCode() {
		t.Errorf("exit %d with a note, %d without", noted.ExitCode(), plain.ExitCode())
	}
}
