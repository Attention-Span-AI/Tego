// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
)

// TestLogsPanelNamesTheLinesNumberNotItsRow: a row opened in place says "In the record: line N", with the N the row's
// header, its "Open line N" link and its page use (the line's seq, which starts at 0), and where it stands among the
// run's lines apart from it. It said "line 3 of 7" for line 2: the row's position under the name of a line number (PW-8).
func TestLogsPanelNamesTheLinesNumberNotItsRow(t *testing.T) {
	s := newServer(t, fixture(t))
	body := get(t, s, login(t, s), "/logs/line?run="+harmRun+"&seq=2")
	for _, want := range []string{`aria-label="Line 2 of `, ">Open line 2<", "<dt>In the record</dt><dd", "line 2, number 3 of 7 in the file"} {
		if !strings.Contains(body, want) {
			t.Errorf("the panel of line 2 lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "line 3 of 7") {
		t.Errorf("the panel calls the row's position a line number:\n%s", body)
	}
}
