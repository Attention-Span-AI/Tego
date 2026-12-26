// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"testing"
)

// TestBaselineConflictsBesideACoreToolsFile: where the core tools are one program file, an exec.allow entry with words
// that names a command the machine baseline denies is a conflict in every layout of that file, and bare entries of core
// tools beside a baseline deny of another one are none. Where each tool has a link of its own (Ubuntu's Rust core
// tools) a worded entry of another tool is none either. Where every name leads to one link the entry's image is read as
// the file itself too, which starts any tool, so compile reports such an entry whatever the baseline denies (ADR 0174
// D23); a change of that is a change of this table.
func TestBaselineConflictsBesideACoreToolsFile(t *testing.T) {
	const ubuntu, oneLink = 1, 2
	for _, tc := range []struct {
		deny  string
		allow []string
		// conflict says in which layouts compile refuses the contract.
		conflict int
	}{
		{"cat", []string{"bash", `"cat -n"`}, ubuntu | oneLink},
		{"rm -r", []string{"bash", `"rm -r"`}, ubuntu | oneLink},
		{"rm -r", []string{"bash", `"rm -r x"`}, ubuntu | oneLink},
		{"rm", []string{"bash", "ls", "cat"}, 0},
		{"rm -r", []string{"bash", `"jq -r"`}, 0},
		{"rm", []string{"bash", "ls", `"cat -n"`}, oneLink},
		{"curl", []string{"bash", `"cat -n"`}, oneLink},
	} {
		for layout, bit := range map[string]int{CoreLayoutUbuntu: ubuntu, CoreLayoutNixRust: oneLink, CoreLayoutGNU: oneLink} {
			h := NewCoreOrderHost(t, layout).h
			m := baselineMachine(t, h.f, "  exec: {deny: ['"+tc.deny+"']}\n")
			_, ds, err := Compile(h.f.load(contractAllow(tc.allow...)), m, h.f.opts(WithPATH(h.usr+":"+h.sys+":"+h.f.bin))...)
			if got, want := err != nil || HasErrors(ds), tc.conflict&bit != 0; got != want {
				t.Errorf("%s: baseline deny %q beside exec.allow %q refused %t, want %t (%v)\n%s", layout, tc.deny, tc.allow, got, want, err, render(ds))
			}
		}
	}
}
