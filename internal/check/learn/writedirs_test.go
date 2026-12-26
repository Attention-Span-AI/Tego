// SPDX-License-Identifier: AGPL-3.0-only

package learn

import (
	"slices"
	"testing"
)

// TestWriteDirsAreAbsolute: the proposal's own project temp folder is written relative (./.tego/tmp/), but a caller
// asking "is this file inside a folder the contract may write" compares absolute paths, so the folder comes back joined
// to the run's working folder. Devices stay out; with no working folder a relative entry stays as written.
func TestWriteDirsAreAbsolute(t *testing.T) {
	items := func(vs ...string) []Item {
		var out []Item
		for _, v := range vs {
			out = append(out, Item{Value: v})
		}
		return out
	}
	for _, tc := range []struct {
		name string
		p    Proposal
		want []string
	}{
		{"temp folder joined to the run's folder", Proposal{Cwd: "/w/proj", Write: items("/w/proj/out/", tempFolder, "/dev/null")},
			[]string{"/w/proj/out/", "/w/proj/.tego/tmp/"}},
		{"a project under /dev/shm is a folder", Proposal{Cwd: "/dev/shm/proj", Write: items("/dev/shm/proj/out/", "/dev/tty")},
			[]string{"/dev/shm/proj/out/"}},
		{"no working folder", Proposal{Write: items(tempFolder)}, []string{tempFolder}},
		{"a relative working folder is not joined", Proposal{Cwd: "proj", Write: items(tempFolder)}, []string{tempFolder}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.p.WriteDirs(); !slices.Equal(got, tc.want) {
				t.Errorf("WriteDirs() = %q, want %q", got, tc.want)
			}
		})
	}
}
