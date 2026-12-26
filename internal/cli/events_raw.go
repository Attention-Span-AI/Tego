// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// runEventsRaw is `tego events <run> --raw`: the record's stored bytes, exactly, and nothing else. A record kept in one
// file is that file; a record split into segment files (CHAIN.md §1a) is the segments joined in index order. No line is
// parsed, decoded, skipped, filtered or ended with a newline it does not have, so what comes out hashes to what the
// kept receipt's chain.sha256 says (`cat events.*.jsonl | sha256sum`), a torn tail, a newer version's lines and an
// unterminated last line included. It is what the CI step exports into the bundle's one events.jsonl.
//
// It refuses to print a record the names of its files break (a missing segment, a segment that does not end in a newline
// before another that has bytes, a file that is no regular file, events.jsonl beside segments), as every reader that hands
// out lines does (ledger.ErrNotWhole): those are not a record to hand on. It checks nothing of the lines; `tego events --verify` is that check.
func runEventsRaw(ctx context.Context, ref string, stdout, stderr io.Writer) int {
	dir, err := resolveRunDir("events", ref, true, &machineOnce{stderr: stderr})
	if err != nil {
		return runRefFailed(stderr, "events", err)
	}
	r, err := ledger.OpenReader(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			message(stderr, "", 0, 0, fmt.Sprintf("tego events: no run record at %s", dir), codeIO)
			return identity.ExitError
		}
		message(stderr, "", 0, 0, "tego events: "+err.Error(), codeIO)
		return identity.ExitError
	}
	defer func() { _ = r.Close() }()
	// The record the names show to be whole, as every reader that hands out lines asks (ledger.ErrNotWhole).
	if err := r.CheckWhole(); err != nil {
		message(stderr, "", 0, 0, fmt.Sprintf("tego events: %s: the record is not exported: %v", dir, err), codeUnverified)
		return identity.ExitFinding
	}
	st := r.Stream()
	size, err := st.Size()
	if err != nil {
		return readFailed(stderr, "events", err)
	}
	buf := make([]byte, 1<<20)
	for off := int64(0); off < size; {
		if err := ctx.Err(); err != nil {
			return readFailed(stderr, "events", err)
		}
		n, rerr := st.ReadAt(buf[:min(int64(len(buf)), size-off)], off)
		if n > 0 {
			if _, werr := stdout.Write(buf[:n]); werr != nil {
				message(stderr, "", 0, 0, "tego events: "+werr.Error(), codeIO)
				return identity.ExitError
			}
			off += int64(n)
		}
		if rerr != nil && n == 0 {
			return readFailed(stderr, "events", rerr)
		}
	}
	return identity.ExitOK
}
