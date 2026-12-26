// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import "testing"

func TestProbeKeptFromTheMachineAnswer(t *testing.T) {
	for _, tc := range []struct {
		name        string
		a           MachineAnswer
		kept, known bool
	}{
		{"not root", MachineAnswer{Why: "only root reads /run/tego"}, false, false},
		{"no shared answer for this process", MachineAnswer{Readable: true}, false, false},
		{"none kept this boot", MachineAnswer{Readable: true, Shared: true}, false, true},
		{"one kept", MachineAnswer{Readable: true, Shared: true, Present: true}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if kept, known := probeKeptFrom(tc.a); kept != tc.kept || known != tc.known {
				t.Fatalf("kept=%v known=%v, want %v %v", kept, known, tc.kept, tc.known)
			}
		})
	}
}
