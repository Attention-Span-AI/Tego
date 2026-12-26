// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"strings"
	"testing"
)

// TestContractsSayTheyAreRulesFiles: the dashboard says contract where the terminal says rules (tego rules import,
// edit, check). The Contracts page's heading and the Glossary's Contract say in one line that they are the same file,
// and the empty page says that rules saved by tego rules import or tego setup are listed from their first run, so a
// person who has just imported does not read "No contracts yet" as a failed import.
func TestContractsSayTheyAreRulesFiles(t *testing.T) {
	t.Parallel()
	const bridge = "A contract is a rules file: the file tego rules import, tego rules edit and tego rules check work on."
	const fromFirstRun = "Rules you save with tego rules import or tego setup appear here after their first run."
	s := newServer(t, t.TempDir())
	c := login(t, s)
	empty := pageText(t, do(s, "GET", "/rules", "127.0.0.1:8484", c).Body.String())
	for _, want := range []string{"No contracts yet", bridge, fromFirstRun} {
		if !strings.Contains(empty, want) {
			t.Errorf("the empty Contracts page lacks %q:\n%s", want, empty)
		}
	}
	f := newRulesFix(t)
	_, listed := f.get(t, "/rules")
	if text := pageText(t, listed); !strings.Contains(text, bridge) || strings.Contains(text, fromFirstRun) {
		t.Errorf("the Contracts list should say the bridge line and not the empty page's line:\n%s", text)
	}
	if g := pageText(t, get(t, s, c, "/glossary")); !strings.Contains(g, "In a terminal it is a rules file: tego rules import, tego rules edit and tego rules check manage it.") {
		t.Errorf("the Glossary's Contract does not name the rules file:\n%s", g)
	}
}
