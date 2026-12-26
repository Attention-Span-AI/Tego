// SPDX-License-Identifier: AGPL-3.0-only

package nixos

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rig is a fake machine: a store with one tego, and the places a Nix install links from.
type rig struct {
	root, store, self, home string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{root: root, store: filepath.Join(root, "nix", "store"), home: filepath.Join(root, "home", "u")}
	r.self = filepath.Join(r.store, "abc-tego-v1", "bin", "tego")
	for _, d := range []string{filepath.Dir(r.self), r.home} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(r.self, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := storeDir
	storeDir = r.store
	t.Cleanup(func() { storeDir = old })
	return r
}

func (r *rig) link(t *testing.T, target, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func TestHowInstalled(t *testing.T) {
	t.Run("a program outside the store is not a Nix install", func(t *testing.T) {
		r := newRig(t)
		if got := howInstalled(filepath.Join(r.home, ".local", "bin", "tego"), r.home, nil, ""); got != NotStore {
			t.Errorf("got %v", got)
		}
	})
	t.Run("the system profile is the system configuration", func(t *testing.T) {
		r := newRig(t)
		sw := filepath.Join(r.root, "run", "current-system", "sw", "bin")
		r.link(t, r.self, filepath.Join(sw, "tego"))
		if got := howInstalled(r.self, r.home, []string{sw}, ""); got != System {
			t.Errorf("got %v", got)
		}
	})
	t.Run("a per-user profile of the system is the system configuration", func(t *testing.T) {
		r := newRig(t)
		r.link(t, r.self, filepath.Join(r.root, "etc", "profiles", "per-user", "u", "bin", "tego"))
		if got := howInstalled(r.self, r.home, []string{filepath.Join(r.root, "etc", "profiles", "per-user", "*", "bin")}, ""); got != System {
			t.Errorf("got %v", got)
		}
	})
	t.Run("nix profile names the package in manifest.json", func(t *testing.T) {
		r := newRig(t)
		prof := filepath.Join(r.root, "profiles", "profile-1-link")
		r.link(t, r.self, filepath.Join(prof, "bin", "tego"))
		if err := os.WriteFile(filepath.Join(prof, "manifest.json"), []byte(`{"elements":{"tego":{"storePaths":["`+filepath.Dir(filepath.Dir(r.self))+`"]}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		r.link(t, prof, filepath.Join(r.home, ".nix-profile"))
		if got := howInstalled(r.self, r.home, nil, ""); got != Profile {
			t.Errorf("got %v", got)
		}
	})
	t.Run("root's default profile, written by nix profile, is a profile", func(t *testing.T) {
		r := newRig(t)
		prof := filepath.Join(r.root, "nix", "var", "nix", "profiles", "default")
		r.link(t, r.self, filepath.Join(prof, "bin", "tego"))
		if err := os.WriteFile(filepath.Join(prof, "manifest.json"), []byte(`{"elements":{"tego":{"storePaths":["`+filepath.Dir(filepath.Dir(r.self))+`"]}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := howInstalled(r.self, r.home, nil, prof); got != Profile {
			t.Errorf("got %v", got)
		}
	})
	t.Run("root's default profile written by nix-env names no package: unknown", func(t *testing.T) {
		r := newRig(t)
		prof := filepath.Join(r.root, "nix", "var", "nix", "profiles", "default")
		r.link(t, r.self, filepath.Join(prof, "bin", "tego"))
		if got := howInstalled(r.self, r.home, nil, prof); got != Unknown {
			t.Errorf("got %v", got)
		}
	})
	t.Run("the profile folder under the state directory is a profile too", func(t *testing.T) {
		r := newRig(t)
		prof := filepath.Join(r.home, ".local", "state", "nix", "profiles", "profile")
		r.link(t, r.self, filepath.Join(prof, "bin", "tego"))
		if err := os.WriteFile(filepath.Join(prof, "manifest.json"), []byte(`{"elements":{"tego":{"storePaths":["`+filepath.Dir(filepath.Dir(r.self))+`"]}}}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := howInstalled(r.self, r.home, nil, ""); got != Profile {
			t.Errorf("got %v", got)
		}
	})
	t.Run("home-manager leaves its generation link beside the profile", func(t *testing.T) {
		r := newRig(t)
		prof := filepath.Join(r.root, "profiles", "profile-2-link")
		r.link(t, r.self, filepath.Join(prof, "bin", "tego"))
		r.link(t, prof, filepath.Join(r.home, ".nix-profile"))
		r.link(t, "home-manager-3-link", filepath.Join(r.home, ".local", "state", "nix", "profiles", "home-manager"))
		if got := howInstalled(r.self, r.home, nil, ""); got != HomeManager {
			t.Errorf("got %v", got)
		}
	})
	t.Run("a store program no profile links to is unknown", func(t *testing.T) {
		r := newRig(t)
		if got := howInstalled(r.self, r.home, nil, ""); got != Unknown {
			t.Errorf("got %v", got)
		}
	})
}

func TestEveryMethodSaysItsOwnCommand(t *testing.T) {
	want := map[Method][]string{
		System:      {"nixos-rebuild switch", "programs.tego", "sudo nixos-rebuild switch"},
		HomeManager: {"home-manager switch", "programs.tego from your home-manager"},
		Profile:     {"nix profile upgrade tego", "nix profile remove tego"},
	}
	for m, subs := range want {
		text := m.UpdateHow() + strings.Join(m.UpdateLines(), "\n") + m.RemoveHow()
		for _, s := range subs {
			if !strings.Contains(text, s) {
				t.Errorf("method %v: %q missing in %q", m, s, text)
			}
		}
		if strings.Contains(text, "sudo rm") {
			t.Errorf("method %v offers sudo rm: %q", m, text)
		}
	}
	for _, s := range []string{"nix profile upgrade tego", "nixos-rebuild switch", "home-manager switch"} {
		if !strings.Contains(Unknown.UpdateHow(), s) {
			t.Errorf("an unknown install names every way, missing %q", s)
		}
	}
}

// home-manager's own command exists only where programs.home-manager.enable is set, or where home-manager is a module of
// the NixOS configuration (then the rebuild applies it): the words name both ways.
func TestHomeManagerWordsDoNotAssumeTheCommand(t *testing.T) {
	for name, text := range map[string]string{
		"update":         HomeManager.UpdateHow() + "\n" + strings.Join(HomeManager.UpdateLines(), "\n"),
		"remove":         HomeManager.RemoveHow(),
		"unknown update": Unknown.UpdateHow(),
		"unknown remove": Unknown.RemoveHow(),
	} {
		if !strings.Contains(text, "programs.home-manager.enable") || !strings.Contains(text, "nixos-rebuild switch") {
			t.Errorf("%s words assume a home-manager command: %q", name, text)
		}
	}
}

func TestNeedsSudoWhereTheConfigurationFolderIsRoots(t *testing.T) {
	for _, tc := range []struct {
		name     string
		owner    int
		mode     os.FileMode
		euid     int
		wantSudo bool
	}{
		{"root's folder, an ordinary user", 0, 0o755, 1000, true},
		{"the user's own folder", 1000, 0o755, 1000, false},
		{"root's folder open to a group", 0, 0o775, 1000, false},
		{"root itself", 0, 0o755, 0, false},
	} {
		if got := needsSudo(tc.owner, tc.mode, tc.euid); got != tc.wantSudo {
			t.Errorf("%s: needsSudo = %v, want %v", tc.name, got, tc.wantSudo)
		}
	}
}

func TestSystemUpdateLineSaysSudoForARootsConfiguration(t *testing.T) {
	prev := configIsRoots
	t.Cleanup(func() { configIsRoots = prev })
	configIsRoots = func() bool { return true }
	if got := System.UpdateLines()[0]; !strings.HasPrefix(got, "sudo nix flake update tego") || !strings.Contains(got, "/etc/nixos") {
		t.Errorf("first line = %q", got)
	}
	configIsRoots = func() bool { return false }
	if got := System.UpdateLines()[0]; strings.Contains(got, "sudo") {
		t.Errorf("first line = %q", got)
	}
}
