// SPDX-License-Identifier: AGPL-3.0-only

package wslmarks

import (
	"errors"
	"strings"

	"golang.org/x/sys/unix"
)

// Files are the files a WSL 2 distribution has: the folder of its launcher's sockets and the binfmt_misc entries that
// hand Windows programs to its launcher. The two binfmt_misc entries are one mark (the same registration, made early or
// late); the folder is another; the kernel release a third.
var Files = []string{"/run/WSL", "/proc/sys/fs/binfmt_misc/WSLInterop", "/proc/sys/fs/binfmt_misc/WSLInterop-late"}

// Count counts the independent marks of WSL that hold: the kernel release names Microsoft or WSL (a release that cannot
// be read counts as this mark), WSL's launcher folder is there, and one of WSL's binfmt_misc entries is there. A mark whose
// file cannot be looked at counts as there (exists fails closed), so a refusal to look at one file adds one mark, never
// two.
func Count(release string, releaseRead bool, exists func(string) bool) int {
	n := 0
	release = strings.ToLower(release)
	if !releaseRead || strings.Contains(release, "microsoft") || strings.Contains(release, "wsl") {
		n++
	}
	if exists(Files[0]) {
		n++
	}
	if exists(Files[1]) || exists(Files[2]) {
		n++
	}
	return n
}

// Machine is Count over this machine.
func Machine() int {
	release, err := Release()
	return Count(release, err == nil, Exists)
}

// Release is the kernel release, uname's.
func Release() (string, error) {
	var u unix.Utsname
	if err := unix.Uname(&u); err != nil {
		return "", err
	}
	return unix.ByteSliceToString(u.Release[:]), nil
}

// Exists reports whether path is there, without following a final link. Anything but "no such file" counts as there:
// the gate that asks fails closed.
func Exists(path string) bool {
	var st unix.Stat_t
	err := unix.Lstat(path, &st)
	return err == nil || !errors.Is(err, unix.ENOENT) && !errors.Is(err, unix.ENOTDIR)
}
