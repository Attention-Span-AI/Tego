// SPDX-License-Identifier: AGPL-3.0-only

//go:build (!cgo && !darwin) || osusergo

package config

import (
	"os"
	"path/filepath"
	"testing"
)

// TestPasswdHomeIsCleaned: a home field as the administrator typed it (a trailing slash, a doubled one) comes out as
// the clean path every caller compares against; `/` stays `/` and an empty field stays empty.
func TestPasswdHomeIsCleaned(t *testing.T) {
	for _, tc := range []struct{ field, want string }{
		{"/home/u", "/home/u"},
		{"/home/u/", "/home/u"},
		{"/home//u/", "/home/u"},
		{"/", "/"},
		{"//", "/"},
		{"", ""},
	} {
		t.Run(tc.field, func(t *testing.T) {
			saved := passwdFile
			t.Cleanup(func() { passwdFile = saved })
			passwdFile = filepath.Join(t.TempDir(), "passwd")
			if err := os.WriteFile(passwdFile, []byte("u:x:4242:4242::"+tc.field+":/bin/sh\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			u, err := LookupPasswd(4242)
			if err != nil {
				t.Fatal(err)
			}
			if u.HomeDir != tc.want {
				t.Errorf("home field %q gives %q, want %q", tc.field, u.HomeDir, tc.want)
			}
		})
	}
}
