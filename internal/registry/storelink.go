// SPDX-License-Identifier: AGPL-3.0-only

package registry

import (
	"os"
	"path/filepath"
	"strings"
)

// nixStore is the Nix store; a variable so a test can name a folder of its own.
var nixStore = "/nix/store"

// storeLinkNote is the cause and the way out when the entry that cannot be read is a link into the Nix store, which is
// what a contract delivered by home-manager (xdg.configFile) or environment.etc is on NixOS: the registry reads an entry
// only if it is a file inside the folder, or a relative link that stays inside it, and a link into the store leaves
// the folder. "" for any other entry.
func storeLinkNote(path string) string {
	store := nixStore + "/"
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		return ""
	}
	target, err := filepath.EvalSymlinks(path)
	if err != nil || !strings.HasPrefix(target, store) {
		return ""
	}
	return "; this file is a link into the Nix store (" + target + "), as home-manager's xdg.configFile and environment.etc make " +
		"them: copy the file into place instead of linking it (on NixOS, for environment.etc, set mode = \"0644\"; for " +
		"home-manager, copy it at activation), or run it by its path: tego run " + target
}
