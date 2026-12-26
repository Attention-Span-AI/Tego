// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// nixConfigDir is the folder NixOS builds the system from by default; a test points it elsewhere.
var nixConfigDir = "/etc/nixos"

// nixConfigFolders are the folders the system's configuration may be built from: nixConfigDir, and where its
// flake.nix or configuration.nix is a link (the usual way to keep the configuration in a folder of one's own) the
// folder the link leads to. Compile cannot see a configuration that is built from somewhere else (nixos-rebuild --flake
// path#host, -I nixos-config=...).
func (k *compiler) nixConfigFolders() []string {
	if _, err := os.Stat(nixConfigDir); err != nil {
		return nil
	}
	folders := []string{k.resolve(nixConfigDir)}
	for _, name := range []string{"flake.nix", "configuration.nix"} {
		if real := k.resolve(filepath.Join(nixConfigDir, name)); real != "" && !isAncestorOrSelf(folders[0], real) {
			folders = append(folders, filepath.Dir(real))
		}
	}
	return folders
}

// nixConfigWritable warns when a write or ask entry reaches the folder the configuration is built from, on a system
// with a Nix store. Programs the declarative way leads to are decided by root only while the agent cannot write that
// folder: an agent that can writes the overlay, and the next nixos-rebuild switch builds it.
func (k *compiler) nixConfigWritable() {
	if k.c.FS == nil || len(k.c.FS.Write)+len(k.c.FS.Ask) == 0 || !nixStorePresent() {
		return
	}
	folders := k.nixConfigFolders()
	if len(folders) == 0 {
		return
	}
	var reached []string
	for _, list := range [][]string{k.c.FS.Write, k.c.FS.Ask} {
		for _, raw := range list {
			entry := globFreeDir(k.resolve(k.abs(raw)))
			for _, folder := range folders {
				if entry != "" && (isAncestorOrSelf(entry, folder) || isAncestorOrSelf(folder, entry)) && !slices.Contains(reached, folder) {
					reached = append(reached, folder)
				}
			}
		}
	}
	if len(reached) == 0 {
		return
	}
	k.ds.warnf(k.pos("fs.write"), CodeNixConfigWritable, "the agent can write in %s, which the system is built from: what it puts there decides what a program name in exec.allow, a fence entry or a package: entry leads to after your next nixos-rebuild switch, though only root builds it", strings.Join(reached, ", ")).
		fix("keep the configuration's folder out of fs.write and fs.ask, or review its changes before you rebuild")
}
