// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// TestWriteEntryShown: an fs.write entry inside the project folder reads from it, and the folder itself reads ./ and
// not ././ (filepath.Rel answers "." for it).
func TestWriteEntryShown(t *testing.T) {
	for _, tc := range []struct{ dir, entry, want string }{
		{"/w/proj", "/w/proj/", "./"},
		{"/w/proj", "/w/proj", "./"},
		{"/w/proj/", "/w/proj/", "./"},
		{"/w/proj", "/w/proj/out/", "./out/"},
		{"/w/proj", "/w/proj/out", "./out"},
		{"/w/proj", "/w/projx/", "/w/projx/"},
		{"/w/proj", "/w/", "/w/"},
		{"/w/proj", "/tmp/x/", "/tmp/x/"},
		{"", "/w/proj/", "/w/proj/"},
		{"/w/proj", "./out/", "./out/"},
	} {
		if got := writeEntryShown(tc.dir, tc.entry); got != tc.want {
			t.Errorf("writeEntryShown(%q, %q) = %q, want %q", tc.dir, tc.entry, got, tc.want)
		}
	}
}
