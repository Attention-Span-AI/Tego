// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "testing"

// TestPackageNoteVersion: the upstream version of the named package's ELF package note, as Ubuntu's rust-coreutils files
// carry it (read from the 25.10 and 26.04 files on 2026-12-20), with an epoch and a Debian revision taken off, and none
// for a file whose notes name other packages only or whose note is not JSON.
func TestPackageNoteVersion(t *testing.T) {
	const glibc = `{"type":"deb","os":"ubuntu","name":"glibc","version":"2.42-0ubuntu3","architecture":"amd64"}`
	for _, c := range []struct{ name, bytes, want string }{
		{"25.10", "\x00" + glibc + "\x00" + `{"type":"deb","os":"ubuntu","name":"rust-coreutils","version":"0.2.2-0ubuntu2.1","architecture":"amd64"}` + "\x00", "0.2.2"},
		{"26.04", `x{"type":"deb","os":"ubuntu","name":"rust-coreutils","version":"0.10.0-1ubuntu2~26.04.1","architecture":"amd64"}y`, "0.10.0"},
		{"an epoch", `{"name":"rust-coreutils","version":"1:0.13.0-1"}`, "0.13.0"},
		{"no revision", `{"name":"rust-coreutils","version":"0.12.0"}`, "0.12.0"},
		{"another package's only", glibc, ""},
		{"the name outside a note", `"name":"rust-coreutils" no object`, ""},
		{"a broken note, then a good one", `{"name":"rust-coreutils","version":}` + `{"name":"rust-coreutils","version":"0.10.0-1"}`, "0.10.0"},
		{"an empty version", `{"name":"rust-coreutils","version":""}`, ""},
		{"nothing", "", ""},
	} {
		if got := packageNoteVersion([]byte(c.bytes), "rust-coreutils"); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}
