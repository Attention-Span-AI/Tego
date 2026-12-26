// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"

	"github.com/attention-span-ai/tego/pkg/spec/backend"
)

// cargoTargetMissing notes, at Plus and Max, a folder of the built-in .env scope (the one the run starts in, the
// contract's) that holds a Cargo.toml and no target: cargo makes target by renaming a new folder to it, and a folder
// is not renamed to a dependency-folder name there (ADR 0043 D5), so the first build is refused. Nothing is allowed or
// refused differently; the note says what to make first. Cargo builds in the workspace root, which a member's Cargo.toml
// does not tell, so the note names that folder as the place for the command.
func (k *compiler) cargoTargetMissing() {
	if k.rt.Tier != backend.TierCgroup && k.rt.Tier != backend.TierBPFLSM {
		return
	}
	seen := map[string]bool{}
	for _, dir := range []string{k.o.cwd, filepath.Dir(k.rt.ContractPath)} {
		if dir == "" || dir == "." || seen[dir] {
			continue
		}
		seen[dir] = true
		if fi, err := os.Lstat(filepath.Join(dir, "Cargo.toml")); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, "target")); err == nil || !os.IsNotExist(err) {
			continue
		}
		k.ds.warnf(k.cpos, CodeCargoTarget, "%s holds a Cargo.toml and no target folder: cargo makes target by renaming a new folder to it, and at Plus and Max "+
			"the built-in .env protection refuses that rename (a folder is not renamed to the name of a dependency folder), so a first build here stops with "+
			"\"failed to create directory ... target: Permission denied\"", dir).
			fix("make the folder first with `mkdir -p target` in the folder cargo builds from (the workspace root, which is not always this one), and again whenever it is missing (a fresh clone, after cargo clean)").
			info()
	}
}
