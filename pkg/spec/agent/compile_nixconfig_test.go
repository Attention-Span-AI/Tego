// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"testing"
)

// nixConfigHost is a Nix host whose configuration folder is the fixture's own, with flake.nix a link into a folder of
// the person's (the usual way to keep a configuration under home).
func nixConfigHost(t *testing.T) (h *nixHost, etc, mine string) {
	t.Helper()
	h = newNixHost(t)
	etc = filepath.Join(h.f.root, "etc", "nixos")
	mine = filepath.Join(h.f.home, "cfgs", "nixos-config")
	for _, d := range []string{etc, mine} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h.f.file(filepath.Join(mine, "flake.nix"), "{}", 0o644)
	if err := os.Symlink(filepath.Join(mine, "flake.nix"), filepath.Join(etc, "flake.nix")); err != nil {
		t.Fatal(err)
	}
	prev := nixConfigDir
	t.Cleanup(func() { nixConfigDir = prev })
	nixConfigDir = etc
	return h, etc, mine
}

// TestNixConfigWritableWarns: a write entry at, above or beneath the folder the system is built from, or the folder its
// flake.nix links to, warns that the agent chooses what the names of the next rebuild lead to; an entry elsewhere, a
// machine with no Nix store and a machine with no configuration folder draw nothing. Nothing is refused.
func TestNixConfigWritableWarns(t *testing.T) {
	h, etc, mine := nixConfigHost(t)
	for _, tc := range []struct {
		name, write string
		want        string
	}{
		{"the configuration folder", etc, etc},
		{"the folder its flake.nix links to", mine + "/", mine},
		{"a folder above it", filepath.Dir(mine) + "/", mine},
		{"a folder beneath it", mine + "/modules/", mine},
		{"elsewhere", h.f.project + "/out/", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nfs: {write: [\""+tc.write+"\"]}\nexec:\n  allow: [bash]\n")
			if rt == nil {
				t.Fatalf("refused:\n%s", render(ds))
			}
			if tc.want == "" {
				if hasLiveCode(ds, CodeNixConfigWritable, SeverityWarning) {
					t.Errorf("a warning for an entry that reaches nothing:\n%s", render(ds))
				}
				return
			}
			if !hasLiveCode(ds, CodeNixConfigWritable, SeverityWarning, tc.want, "after your next nixos-rebuild switch") {
				t.Errorf("no warning naming %s:\n%s", tc.want, render(ds))
			}
		})
	}
	t.Run("no Nix store", func(t *testing.T) {
		prev := wrapperStore
		t.Cleanup(func() { wrapperStore = prev })
		wrapperStore = filepath.Join(h.f.root, "no-nix", "store")
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nfs: {write: [\""+mine+"/\"]}\n")
		if hasLiveCode(ds, CodeNixConfigWritable, SeverityWarning) {
			t.Errorf("a warning with no Nix store:\n%s", render(ds))
		}
	})
	t.Run("no configuration folder", func(t *testing.T) {
		prev := nixConfigDir
		t.Cleanup(func() { nixConfigDir = prev })
		nixConfigDir = filepath.Join(h.f.root, "absent")
		_, ds := h.compile(t, "version: 0\nname: w\ncommand: [static-tool]\nfs: {write: [\""+mine+"/\"]}\n")
		if hasLiveCode(ds, CodeNixConfigWritable, SeverityWarning) {
			t.Errorf("a warning with no configuration folder:\n%s", render(ds))
		}
	})
}
