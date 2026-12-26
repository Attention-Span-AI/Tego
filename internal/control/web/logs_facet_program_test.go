// SPDX-License-Identifier: AGPL-3.0-only

package web

import "testing"

// TestProgramFacetSaysWhichFolder: a program name that ran from one folder names it in the title; one that ran from
// two says so in the label, so two programs of one name are not read as one.
func TestProgramFacetSaysWhichFolder(t *testing.T) {
	for _, tc := range []struct {
		folders       []string
		label, titled string
	}{
		{nil, "curl", "prog:curl"},
		{[]string{"/usr/bin"}, "curl", "prog:curl · from /usr/bin"},
		{[]string{"/opt/py/bin", "/usr/bin"}, "curl · 2 folders", "prog:curl · from /opt/py/bin, /usr/bin"},
	} {
		if l, ti := programFacet("curl", tc.folders); l != tc.label || ti != tc.titled {
			t.Errorf("folders %v: label %q title %q, want %q and %q", tc.folders, l, ti, tc.label, tc.titled)
		}
	}
}
