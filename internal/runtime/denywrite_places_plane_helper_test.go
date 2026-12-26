// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// placesPlaneArg starts the test binary as the agent of the places scene's plane-alone run (ADR 0177):
// `<binary> places-plane <dots2> <out>` renames the folder that holds a held link and unlinks that link, then renames a
// free folder, and writes one "<case> <op> <result>" line each to <out>/results, as placesProbe does: the result "ok"
// or the errno's name.
const placesPlaneArg = "places-plane"

// placesPlaneHelper returns at once when the binary was not started as the helper, and never returns when it was.
func placesPlaneHelper() {
	if len(os.Args) != 4 || os.Args[1] != placesPlaneArg {
		return
	}
	d, out := os.Args[2], os.Args[3]
	var b strings.Builder
	line := func(c, op string, err error) {
		r := "ok"
		var errno syscall.Errno
		switch {
		case errors.As(err, &errno):
			r = unix.ErrnoName(errno)
		case err != nil:
			r = strings.ReplaceAll(err.Error(), " ", "_")
		}
		fmt.Fprintf(&b, "%s %s %s\n", c, op, r)
	}
	line("plane-zp", "rename-folder", os.Rename(filepath.Join(d, "zp"), filepath.Join(d, "zp3")))
	line("plane-zp", "unlink-link", os.Remove(filepath.Join(d, "zp", "x")))
	line("plane-free", "rename", os.Rename(filepath.Join(d, "free"), filepath.Join(d, "free2")))
	if err := os.WriteFile(filepath.Join(out, "results"), []byte(b.String()), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(9)
	}
	os.Exit(0)
}
