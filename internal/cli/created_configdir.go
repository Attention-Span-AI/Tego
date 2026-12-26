// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
)

// configDirRel is ~/.config, the folder tego setup creates on a machine that has none (a fresh account on NixOS has
// none), by making ~/.config/tego under it.
const configDirRel = ".config"

// configDirExists reports whether ~/.config is there now, a link included.
func configDirExists(home string) bool {
	if home == "" || !filepath.IsAbs(home) {
		return true // nothing is listed for a home that is not one
	}
	_, err := os.Lstat(filepath.Join(home, configDirRel))
	return err == nil
}

// recordConfigDirMade lists ~/.config in the list of what Tego created when it was not there before and is now: the
// uninstall then takes it away once it is empty, and never when it existed before or holds anything of the person's.
func recordConfigDirMade(home string, existed bool) {
	if existed || !configDirExists(home) {
		return
	}
	full := filepath.Join(home, configDirRel)
	if st, err := os.Lstat(full); err != nil || !st.IsDir() {
		return
	}
	recordCreated(home, createdThing{Kind: createdFolder, Path: full})
}

// configDirEntry is the list's line for ~/.config, if it has one.
func (c *createdList) configDirEntry(home string) bool {
	full := filepath.Join(home, configDirRel)
	for _, t := range c.of(createdFolder) {
		if t.Path == full {
			return true
		}
	}
	return false
}
