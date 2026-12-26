// SPDX-License-Identifier: AGPL-3.0-only

package supervisor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestAlternateWithTwoLinksStillRefused: ADR 0174 D5 leaves the alternate's one-name check as it is (a second name
// could be a denied one, which the alternate would deliver); a file with two links is refused as before, outside the
// store with the old words. A store file's refusal adds the store's cause, which only a NixOS guest can show.
func TestAlternateWithTwoLinksStillRefused(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "notes")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(f, filepath.Join(dir, "twin")); err != nil {
		t.Skipf("hardlink unsupported here: %v", err)
	}
	pin, err := unix.Open(f, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(pin) }()
	_, _, err = openAlternate(pin, f, -1, func(string) string { return "" })
	if err == nil || !strings.Contains(err.Error(), "has 2 links; an alternate has one name only") {
		t.Fatalf("openAlternate of a file with two links: %v, want the one-name refusal", err)
	}
}
