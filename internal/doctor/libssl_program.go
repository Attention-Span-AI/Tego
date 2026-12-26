// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"debug/elf"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// libsslPrograms are the programs whose libraries D7 follows when libsslDirs holds no libssl: a program that links
// OpenSSL, as an agent's own client does. On NixOS the library is in the store, found only by reading a program's
// RUNPATH.
var libsslPrograms = []string{"openssl", "curl"}

// extraProgramDirs are searched after PATH for those programs: a root login through sudo may not have NixOS's
// system profile on its PATH.
var extraProgramDirs = []string{"/run/current-system/sw/bin"}

// maxLibDepth bounds how far down a program's needed libraries the search goes: curl, libcurl, libssl.
const maxLibDepth = 4

// libsslThroughPrograms finds a libssl the way the dynamic loader would for a program: the DT_NEEDED entries of its
// ELF file, each looked up in that file's RUNPATH (or RPATH), then down the libraries found. It starts no program.
// path is the PATH to search the programs on. It returns the library and the program it came through, or "".
func libsslThroughPrograms(programs []string, path string) (lib, through string) {
	dirs := append(filepath.SplitList(path), extraProgramDirs...)
	for _, name := range programs {
		for _, d := range dirs {
			if d == "" || !filepath.IsAbs(d) {
				continue
			}
			real, err := filepath.EvalSymlinks(filepath.Join(d, name))
			if err != nil {
				continue
			}
			if lib := neededLibssl(real, 0, map[string]bool{}); lib != "" {
				return lib, name
			}
			break // the first program of that name on PATH is the one a run would start
		}
	}
	return "", ""
}

// neededLibssl is the first regular file named like libssl that the ELF file at path needs, directly or through the
// libraries it needs.
func neededLibssl(path string, depth int, seen map[string]bool) string {
	if depth > maxLibDepth || seen[path] {
		return ""
	}
	seen[path] = true
	f, file, err := openProgram(path)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	needed, err := f.ImportedLibraries()
	if err != nil {
		return ""
	}
	origin := filepath.Dir(path)
	var search []string
	for _, tag := range []elf.DynTag{elf.DT_RUNPATH, elf.DT_RPATH} {
		vals, _ := f.DynString(tag)
		for _, v := range vals {
			for _, d := range strings.Split(v, ":") {
				d = strings.ReplaceAll(strings.ReplaceAll(d, "${ORIGIN}", origin), "$ORIGIN", origin)
				if filepath.IsAbs(d) && !slices.Contains(search, d) {
					search = append(search, d)
				}
			}
		}
	}
	// libssl first, so a program that links it directly does not walk its other libraries.
	slices.SortStableFunc(needed, func(a, b string) int {
		return boolInt(!libsslName.MatchString(a)) - boolInt(!libsslName.MatchString(b))
	})
	for _, name := range needed {
		for _, d := range search {
			p := filepath.Join(d, name)
			fi, err := os.Stat(p)
			if err != nil || !fi.Mode().IsRegular() {
				continue
			}
			if libsslName.MatchString(name) {
				return p
			}
			if lib := neededLibssl(p, depth+1, seen); lib != "" {
				return lib
			}
			break
		}
	}
	return ""
}

// maxProgramSize bounds a program or library file the search reads.
const maxProgramSize = 256 << 20

// openProgram opens path as an ELF file when it is a regular file of at most maxProgramSize bytes, and reads no further
// than that. A FIFO or a device named like a program on PATH (a folder a contract may let an agent write) is never
// opened: os.Stat says what it is first, and the descriptor, opened without blocking, is checked again.
// The caller closes the returned file, which the ELF reader reads from.
func openProgram(path string) (*elf.File, *os.File, error) {
	if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
		return nil, nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxProgramSize {
		_ = f.Close()
		return nil, nil, fmt.Errorf("%s is not a regular file of at most %d bytes", path, maxProgramSize)
	}
	e, err := elf.NewFile(io.NewSectionReader(f, 0, fi.Size()))
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	return e, f, nil
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// libsslNotFound is the error for no libssl: where D7 looked.
func libsslNotFound(dirs []string) error {
	return fmt.Errorf("no system libssl found in %s, nor through the libraries of %s on PATH",
		strings.Join(dirs, " "), strings.Join(libsslPrograms, " or "))
}
