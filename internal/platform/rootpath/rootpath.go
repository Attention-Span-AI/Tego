// SPDX-License-Identifier: AGPL-3.0-only

package rootpath

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// FS is what Walk reads of the file system, so a test can lay out a Debian or a NixOS tree without being root.
type FS struct {
	Lstat    func(string, *unix.Stat_t) error
	Readlink func(string) (string, error)
}

// Real is the machine's own file system.
var Real = FS{Lstat: unix.Lstat, Readlink: os.Readlink}

// ErrNoFile is Walk's answer for a path that leads to nothing, to something that is no regular executable file, or
// through more links than the kernel follows: not a candidate, and nothing to report.
var ErrNoFile = errors.New("no executable regular file there")

// nixStore is the one directory the walk accepts although a group can write it: the Nix store is root:nixbld 1775, the
// build users' group writing the new store paths it registers, and the sticky bit keeps one build user from replacing
// another's. It is accepted by name and only for that owner and mode shape (sticky, no write for others); what is
// inside is judged like any other file, root-owned and not writable. Every other directory on the way must be root's
// alone.
const nixStore = "/nix/store"

// maxLinks bounds the links one walk follows, as the kernel does (ELOOP at 40).
const maxLinks = 40

// Walk resolves path one component at a time and returns the regular executable file it ends at, when every directory
// searched on the way and every link followed is owned by root and writable by neither group nor others (the store
// excepted, above), and the file itself is root's and writable by root alone. On NixOS
// /run/current-system -> the system's store path -> sw/bin/x -> the package's file is judged link by link and directory
// by directory: a link in a folder the user can write would send the start to the user's own program however the last
// file looks. The caller starts the returned path, the one that was checked, never the name it looked up. The error is
// ErrNoFile when there is nothing to judge, else the reason the way is not root's alone.
func Walk(fsys FS, path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", ErrNoFile
	}
	cur, parts, links := "/", splitPath(path), 0
	checked := map[string]bool{}
	for len(parts) > 0 {
		name := parts[0]
		parts = parts[1:]
		switch name {
		case ".":
			continue
		case "..":
			cur = filepath.Dir(cur)
			continue
		}
		if !checked[cur] {
			if err := trustedDir(fsys, cur); err != nil {
				return "", err
			}
			checked[cur] = true
		}
		next := filepath.Join(cur, name)
		var st unix.Stat_t
		if err := fsys.Lstat(next, &st); err != nil {
			return "", ErrNoFile
		}
		if st.Mode&unix.S_IFMT != unix.S_IFLNK {
			cur = next
			continue
		}
		if st.Uid != 0 {
			return "", fmt.Errorf("the link %s is owned by uid %d, not root", next, st.Uid)
		}
		if links++; links > maxLinks {
			return "", ErrNoFile
		}
		target, err := fsys.Readlink(next)
		if err != nil {
			return "", ErrNoFile
		}
		if filepath.IsAbs(target) {
			cur = "/"
		}
		parts = append(splitPath(target), parts...)
	}
	var st unix.Stat_t
	if err := fsys.Lstat(cur, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0o111 == 0 {
		return "", ErrNoFile
	}
	if st.Uid != 0 || st.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0 {
		return "", fmt.Errorf("%s is not a file owned by root that only root can write", cur)
	}
	return cur, nil
}

// trustedDir is nil when dir is a directory only root can change, else why not.
func trustedDir(fsys FS, dir string) error {
	var st unix.Stat_t
	if err := fsys.Lstat(dir, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return nil // the next component's lstat fails on it, which ends the walk
	}
	switch {
	case st.Uid != 0:
		return fmt.Errorf("the directory %s is owned by uid %d, not root", dir, st.Uid)
	case dir == nixStore && st.Mode&unix.S_ISVTX != 0 && st.Mode&unix.S_IWOTH == 0:
		return nil
	case st.Mode&(unix.S_IWGRP|unix.S_IWOTH) != 0:
		return fmt.Errorf("the directory %s can be written by its group or by others", dir)
	}
	return nil
}

func splitPath(p string) []string {
	var out []string
	for _, c := range strings.Split(p, "/") {
		if c != "" {
			out = append(out, c)
		}
	}
	return out
}
