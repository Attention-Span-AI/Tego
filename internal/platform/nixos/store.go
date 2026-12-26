// SPDX-License-Identifier: AGPL-3.0-only

package nixos

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// StoreDir is the Nix store. A program in it was put there by a Nix build and is read-only to everyone, root included
// on a normal system: nothing here can update it or remove it, and the install line, `sudo rm` and a new copy in
// ~/.local/bin all do the wrong thing for it.
const StoreDir = "/nix/store"

// Method is how a Tego in the Nix store came to be the one that runs.
type Method int

const (
	// NotStore is a program outside the store: the installer's, or a build in a checkout.
	NotStore Method = iota
	// System is the NixOS module, or any program of the system configuration (environment.systemPackages,
	// users.users.<name>.packages).
	System
	// HomeManager is the home-manager module (or home.packages).
	HomeManager
	// Profile is `nix profile install`.
	Profile
	// Unknown is a program in the store that none of the above links to: `nix run`, a path typed by hand.
	Unknown
)

// storeDir is StoreDir; a test points it at a fixture folder.
var storeDir = StoreDir

// UseStoreDir points InStore at another folder and returns the function that puts it back. For tests.
func UseStoreDir(dir string) (restore func()) {
	prev := storeDir
	storeDir = dir
	return func() { storeDir = prev }
}

// InStore reports whether path is a file in the Nix store. path should have its links resolved.
func InStore(path string) bool {
	return strings.HasPrefix(filepath.Clean(path), storeDir+"/")
}

// The folders that hold a system configuration's programs for every user and for one user.
var systemBins = []string{"/run/current-system/sw/bin", "/etc/profiles/per-user/*/bin"}

// sharedProfile is the profile every user's PATH has when root ran `nix profile install` or nix-env.
const sharedProfile = "/nix/var/nix/profiles/default"

// HowInstalled says how the Tego at self (links resolved) was installed, by which of the places a Nix install links
// from reaches the very same file. home is the user's home folder.
func HowInstalled(self, home string) Method {
	return howInstalled(self, home, systemBins, sharedProfile)
}

func howInstalled(self, home string, system []string, shared string) Method {
	if !InStore(self) {
		return NotStore
	}
	for _, pat := range system {
		dirs, _ := filepath.Glob(pat)
		for _, d := range dirs {
			if sameFile(filepath.Join(d, "tego"), self) {
				return System
			}
		}
	}
	// The profile folders of root (nix profile or nix-env) and of the account (nix profile; with home-manager too).
	pkg := filepath.Dir(filepath.Dir(self)) // /nix/store/<hash>-tego-...
	if shared != "" && sameFile(filepath.Join(shared, "bin", "tego"), self) {
		return profileMethod(shared, pkg)
	}
	if home == "" {
		return Unknown
	}
	for _, profile := range []string{
		filepath.Join(home, ".nix-profile"),
		filepath.Join(home, ".local", "state", "nix", "profiles", "profile"),
	} {
		if !sameFile(filepath.Join(profile, "bin", "tego"), self) {
			continue
		}
		if m := profileMethod(profile, pkg); m == Profile {
			return Profile
		}
		// home-manager keeps its own generation link beside the profile.
		if _, err := os.Lstat(filepath.Join(home, ".local", "state", "nix", "profiles", "home-manager")); err == nil {
			return HomeManager
		}
		return Unknown
	}
	return Unknown
}

// profileMethod is Profile when the profile's manifest.json, which `nix profile` writes and nix-env does not, names the
// package, else Unknown.
func profileMethod(profile, pkg string) Method {
	if b, err := os.ReadFile(filepath.Join(profile, "manifest.json")); err == nil && strings.Contains(string(b), pkg) {
		return Profile
	}
	return Unknown
}

// sameFile reports whether the file at link, links resolved, is the file at target (already resolved).
func sameFile(link, target string) bool {
	r, err := filepath.EvalSymlinks(link)
	return err == nil && r == target
}

// etcNixos is where a system configuration usually lives, and the one folder whose owner decides whether the first update
// command needs sudo.
const etcNixos = "/etc/nixos"

// configIsRoots says whether the system configuration folder is root's alone to change; a test replaces it.
var configIsRoots = func() bool {
	st, err := os.Stat(etcNixos)
	if err != nil {
		return false
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && needsSudo(int(s.Uid), st.Mode(), os.Geteuid())
}

// needsSudo is whether a person with euid cannot change a folder of owner and mode: root owns it and nobody else can write.
func needsSudo(owner int, mode os.FileMode, euid int) bool {
	return owner == 0 && euid != 0 && mode&0o022 == 0
}

// hmCommandNote and hmRebuildNote say when the home-manager command exists and what to run where it does not: the guide's
// own home-manager example sets neither, so a person must not be told to type a command that is not there.
const (
	hmCommandNote = "the home-manager command exists when programs.home-manager.enable = true; is set"
	hmRebuildNote = "where home-manager is a module of your NixOS configuration, run sudo nixos-rebuild switch --flake . instead"
)

// UpdateLines are the commands that update a Tego installed by m, one per line. Unknown names each way, since none can
// be told from the others.
func (m Method) UpdateLines() []string {
	first := "nix flake update tego   (in the folder of your system configuration)"
	if configIsRoots() {
		first = "sudo nix flake update tego   (in /etc/nixos, which only root can change)"
	}
	system := []string{first, "sudo nixos-rebuild switch --flake ."}
	home := []string{
		"nix flake update tego   (in the folder of your home-manager configuration)",
		"home-manager switch --flake .   (" + hmCommandNote + ")",
		"sudo nixos-rebuild switch --flake .   (instead, where home-manager is a module of your NixOS configuration)",
	}
	profile := []string{"nix profile upgrade tego"}
	switch m {
	case System:
		return system
	case HomeManager:
		return home
	case Profile:
		return profile
	case NotStore, Unknown:
	}
	return nil
}

// UpdateHow is the sentence that introduces UpdateLines.
func (m Method) UpdateHow() string {
	switch m {
	case System:
		return "This Tego is part of your NixOS configuration. Update it through the configuration: move the flake input on, then rebuild:"
	case HomeManager:
		return "This Tego is part of your home-manager configuration. Update it through the configuration: move the flake input on, then switch:"
	case Profile:
		return "This Tego was installed with nix profile. Update it with:"
	case NotStore, Unknown:
	}
	return "This Tego is in the Nix store. How you update it depends on how you installed it: in a NixOS configuration, `nix flake update tego` (with sudo where /etc/nixos is root's) and `sudo nixos-rebuild switch --flake .`; " +
		"in home-manager, `nix flake update tego` and `home-manager switch --flake .` (" + hmCommandNote + "; " + hmRebuildNote + "); with nix profile, `nix profile upgrade tego`."
}

// RemoveHow is the sentence that says how to remove a Tego installed by m: Tego cannot, and must not offer `sudo rm`.
func (m Method) RemoveHow() string {
	switch m {
	case System:
		return "remove programs.tego (programs.tego.enable = true;) from your NixOS configuration and run sudo nixos-rebuild switch: the module owns the program and /etc/tego, and removes them"
	case HomeManager:
		return "remove programs.tego from your home-manager configuration and run home-manager switch (" + hmCommandNote + "; " + hmRebuildNote + ")"
	case Profile:
		return "run nix profile remove tego"
	case NotStore, Unknown:
	}
	return "remove it the way you installed it: programs.tego from your NixOS or home-manager configuration, then run sudo nixos-rebuild switch, or home-manager switch (" + hmCommandNote + "); or nix profile remove tego"
}
