// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// What this file exports, only this package's tests call.

// HandOverRun hands a finished run directory, and everything the writer created in it, to the owner of
// the ledger root holding it under the hand-over rule (handOverDir). It does nothing unless this process
// is root and the ledger root is another uid's. Writer.Close does the same through the descriptor it
// held for the whole run; this is the by-name form, whose walk refuses a link the user left in their own
// ledger root.
func HandOverRun(runDir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	runDir = filepath.Clean(runDir)
	root := filepath.Dir(runDir)
	rd, err := openDir(root, false)
	if err != nil {
		return err
	}
	defer func() { _ = rd.Close() }()
	o, ok, err := ownerOf(rd, root)
	if err != nil || !ok {
		return err
	}
	d, err := rd.Openat(filepath.Base(runDir), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: "open", Path: runDir, Err: err}
	}
	defer func() { _ = d.Close() }()
	return handOverDir(d, runDir, o)
}

// WithWriterOptions passes options to the Writers the sweep opens (clock, anchor, logger).
func WithWriterOptions(opts ...Option) GCOption {
	return func(o *gcOptions) { o.writer = append(o.writer, opts...) }
}

// VerifyRunDirChain is the disk-vector bridge to the integrity scope. Production verifies schemas too;
// the twin's disk runner uses this bridge so both file adapters share the same opens, rescan and anchor rules.
func VerifyRunDirChain(ctx context.Context, dir string, anchor ChainAnchor) (VerifyReport, error) {
	return verifyRunDir(ctx, dir, anchor, false)
}
