// SPDX-License-Identifier: AGPL-3.0-only

package rules

import "testing"

// TestFsStillCovered: an entry that remains covers a removed entry when it is the same folder, above it, or beneath it
// (a write block on the removed folder would refuse there too). A removed entry of `/` is above every other entry.
func TestFsStillCovered(t *testing.T) {
	const cwd, home = "/w/proj", "/home/u"
	for _, tc := range []struct {
		name string
		v    string
		rest []string
		want string
	}{
		{"the same folder", "/w/proj", []string{"/w/proj/"}, "/w/proj/"},
		{"one above", "/w/proj/sub", []string{"/w/proj/"}, "/w/proj/"},
		{"one beneath", "/w", []string{"/w/proj/"}, "/w/proj/"},
		{"a folder that only shares the prefix", "/w/pro", []string{"/w/proj/"}, ""},
		{"the root above an entry", "/", []string{"/w/proj/"}, "/w/proj/"},
		{"the root, with the root remaining", "/w", []string{"/"}, "/"},
		{"the root above a home entry", "/", []string{"~/notes"}, "~/notes"},
		{"a pattern's folder", "/w", []string{"/w/proj/*.log"}, "/w/proj/*.log"},
		{"nothing remains", "/", nil, ""},
		{"an unrelated entry", "/w/proj", []string{"/srv/data"}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := fsStillCovered(tc.v, tc.rest, cwd, home)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("fsStillCovered(%q, %q) = %q, %v; want %q", tc.v, tc.rest, got, ok, tc.want)
			}
		})
	}
}
