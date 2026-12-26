// SPDX-License-Identifier: AGPL-3.0-only

package cli

import "testing"

// TestLoadModeTextSaysHowABuildWasLoaded is the words of a build's line about how its programs were loaded: the
// threads of a parallel load, one at a time for a serial one, nothing for a build that recorded none.
func TestLoadModeTextSaysHowABuildWasLoaded(t *testing.T) {
	t.Parallel()
	for mode, want := range map[string]string{
		"parallel4": ", loaded in parallel on 4 threads",
		"parallel2": ", loaded in parallel on 2 threads",
		"serial":    ", loaded one program at a time",
		"":          "",
		"other":     "",
	} {
		if got := loadModeText(mode); got != want {
			t.Errorf("loadModeText(%q) = %q, want %q", mode, got, want)
		}
	}
}
