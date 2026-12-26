// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
)

// searchedFolders is where guideLookPath looks for a program named by a bare name: the folders of PATH, once each, in
// order, shown at most maxSearchedShown at a time.
func searchedFolders() string {
	const maxSearchedShown = 8
	var dirs []string
	seen := map[string]bool{}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d == "" || seen[d] {
			continue
		}
		seen[d] = true
		dirs = append(dirs, d)
	}
	if len(dirs) == 0 {
		return "no folder (PATH is empty)"
	}
	if len(dirs) > maxSearchedShown {
		return strings.Join(dirs[:maxSearchedShown], ", ") + " and " + strconv.Itoa(len(dirs)-maxSearchedShown) + " more"
	}
	return strings.Join(dirs, ", ")
}

// nixosAgentWays is what a NixOS user does to get an agent. The vendor's installer for Claude Code downloads a
// program that NixOS cannot start (its stub loader stops it) unless nix-ld is on; the packages of nixpkgs need neither
// (measured on NixOS 26.11: both start under the contract the guide writes).
const nixosAgentWays = "On NixOS there are two ways: install the nixpkgs package (claude-code, codex or pi-coding-agent, in environment.systemPackages or with nix-shell -p), " +
	"or set programs.nix-ld.enable = true; in your configuration before the vendor's installer, which otherwise stops with the stub loader's error."

// nixosAgentWaysNixLD is nixosAgentWays where nix-ld is already on: the vendor's installer works there, so only the
// nixpkgs package is left to say.
const nixosAgentWaysNixLD = "On NixOS you can also install the nixpkgs package (claude-code, codex or pi-coding-agent, in environment.systemPackages or with nix-shell -p)."

// nixLDActive says nix-ld is on here. A variable so a test says.
var nixLDActive = nixos.NixLDActive

// agentWaysHere is the NixOS sentence for this machine: both ways, or, with nix-ld on, the one that is still news.
func agentWaysHere() string {
	if nixLDActive() {
		return nixosAgentWaysNixLD
	}
	return nixosAgentWays
}

// namesList is names as a sentence lists them: "claude", "claude and codex", "claude, codex and pi".
func namesList(names []string) string {
	if len(names) < 3 {
		return strings.Join(names, " and ")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// notFoundNotes are the detail lines for programs the guide did not find: the folders it looked in, and on NixOS the
// two ways to get one. names are the programs.
func notFoundNotes(names []string) []string {
	if len(names) == 0 {
		return nil
	}
	notes := []string{namesList(names) + " not found in " + searchedFolders() + "."}
	if nixos.Is() {
		notes = append(notes, agentWaysHere())
	}
	return notes
}
