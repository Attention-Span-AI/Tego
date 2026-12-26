// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"os"
	"path/filepath"
)

// ProjectTempDir is the run's own temporary folder, relative to its working directory: the one write entry whose
// missing parent the run makes too (ADR 0174 D15), so a contract learned in a dev shell runs in a clean clone.
const ProjectTempDir = ".tego/tmp"

// isProjectTemp reports whether p, an absolute write entry, is the working directory's ProjectTempDir.
func (k *compiler) isProjectTemp(p string) bool {
	return k.o.cwd != "" && p == filepath.Join(filepath.Clean(k.o.cwd), filepath.FromSlash(ProjectTempDir))
}

// projectTempFolders refuses a ProjectTempDir whose .tego or tmp is there and is not a real folder: a link or a file
// there is never followed, and a run that made the entry through it would grant what the link names.
func (k *compiler) projectTempFolders(pos Pos, raw, p string) bool {
	for _, d := range []string{filepath.Dir(p), p} {
		fi, err := os.Lstat(d)
		if err != nil || fi.IsDir() {
			continue // missing is the run's to make; any other error is os.Stat's below
		}
		what := "a file"
		if fi.Mode()&os.ModeSymlink != 0 {
			what = "a symbolic link"
		}
		k.ds.errorf(pos, CodePathMissing, "fs.write %q: %s is %s, and the run's temporary folder is made and granted only as a real folder, never through a link", raw, d, what).
			fix("remove %s and let the run make it, or give the entry another folder", d)
		return false
	}
	return true
}
