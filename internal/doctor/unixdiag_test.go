// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"context"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// TestUnixDiagNoteOnEveryTier: on a kernel with no sock_diag for AF_UNIX every tier's unix sockets row says that a
// socket under an fs.write path is refused unix-origin-unread, after the row's own
// note where it has one; a kernel that answers, or a state where nobody asked, adds nothing.
func TestUnixDiagNoteOnEveryTier(t *testing.T) {
	no, yes := false, true
	for _, tier := range []backend.Tier{backend.TierLandlock, backend.TierCgroup, backend.TierBPFLSM} {
		for _, tc := range []struct {
			name string
			diag *bool
			want bool
		}{{"missing", &no, true}, {"present", &yes, false}, {"not asked", nil, false}} {
			t.Run(string(tier)+"/"+tc.name, func(t *testing.T) {
				st := state(func(st *probeState) { st.unixDiag = tc.diag })
				_, notes := st.machineMatrix(tier)
				got := strings.Contains(notes[backend.CapUnixSockets], "unix-origin-unread")
				if got != tc.want {
					t.Fatalf("unix sockets note %q: names the refusal %t, want %t", notes[backend.CapUnixSockets], got, tc.want)
				}
				if tc.want && tier == backend.TierLandlock && !strings.Contains(notes[backend.CapUnixSockets], "Landlock ABI") {
					t.Fatalf("the row's own note was replaced: %q", notes[backend.CapUnixSockets])
				}
			})
		}
	}
}

// TestUnixDiagNoteOnATierWithNoOtherNotes: the observe and auto tiers have no note of their own, and the sock_diag note is
// still said there, as the only one; where the kernel answers, a tier with no notes has none.
func TestUnixDiagNoteOnATierWithNoOtherNotes(t *testing.T) {
	no, yes := false, true
	for _, tier := range []backend.Tier{backend.TierObserve, backend.TierAuto} {
		t.Run(string(tier)+"/missing", func(t *testing.T) {
			_, notes := state(func(st *probeState) { st.unixDiag = &no }).machineMatrix(tier)
			if len(notes) != 1 || !strings.Contains(notes[backend.CapUnixSockets], "unix-origin-unread") {
				t.Fatalf("notes %v: want the sock_diag note on the unix sockets row, alone", notes)
			}
		})
		for name, diag := range map[string]*bool{"present": &yes, "not asked": nil} {
			t.Run(string(tier)+"/"+name, func(t *testing.T) {
				if _, notes := state(func(st *probeState) { st.unixDiag = diag }).machineMatrix(tier); notes != nil {
					t.Fatalf("notes %v: want none", notes)
				}
			})
		}
	}
}

// TestUnixDiagAskedByDoctorOnly: doctor's scope asks whether sock_diag for AF_UNIX works; a run's scope (ForRun's
// reach) does not, so a run's start pays nothing for it — its supervisor warns on its own.
func TestUnixDiagAskedByDoctorOnly(t *testing.T) {
	for _, reach := range []backend.Tier{"", backend.TierLandlock} {
		asked := 0
		var counts calls
		c := passingChecks(&counts)
		c.unixDiag = func() bool { asked++; return false }
		st := scope{reach: reach, checks: c, root: true}.run(context.Background())
		if want := reach == ""; (asked == 1) != want || (st.unixDiag != nil) != want {
			t.Fatalf("reach %q: asked %d times, state %v; want asked only by doctor", reach, asked, st.unixDiag)
		}
	}
}

// TestUnixDiagNoteOnNixOSNamesTheModule: the note that says unix sockets are refused had no remedy; on NixOS it names
// the module to load and the option that keeps it across boots (boot.kernelModules, with unix_diag in it).
func TestUnixDiagNoteOnNixOSNamesTheModule(t *testing.T) {
	no := false
	for _, id := range []string{"nixos", "debian"} {
		t.Run(id, func(t *testing.T) {
			onNixOS(t, id)
			_, notes := state(func(st *probeState) { st.unixDiag = &no }).machineMatrix(backend.TierCgroup)
			got := notes[backend.CapUnixSockets]
			if has := strings.Contains(got, "boot.kernelModules") && strings.Contains(got, `"unix_diag"`) && strings.Contains(got, "modprobe unix_diag"); has != (id == "nixos") {
				t.Errorf("%s: note %q", id, got)
			}
			if id != "nixos" && strings.Contains(got, "nixos") {
				t.Errorf("a machine that is not NixOS got NixOS words: %q", got)
			}
		})
	}
}
