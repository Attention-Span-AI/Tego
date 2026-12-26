// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// WindowBefore returns a bounded window ending before seq, with the run's full
// incremental summary. Old history stays on disk; this fallback scans it with
// bounded decoding rather than populating an unbounded index of line offsets.
// A replaced or rewritten source is rejected before and after the scan: new
// events cannot be mixed with the published run context and complete totals.
func WindowBefore(root string, r *Run, seq uint64) (*Run, error) {
	if !validRunID(r.ID) {
		return nil, os.ErrNotExist
	}
	rec, err := openRecord(filepath.Join(root, r.ID), r.file)
	if err != nil {
		if errors.Is(err, errRecordNotRegular) {
			return nil, os.ErrNotExist
		}
		return nil, err
	}
	defer func() { _ = rec.Close() }()
	const changedSource = "record changed; reload before opening older lines"
	if rewritten(rec.id, r.file, r.file.total()) || rec.broken(r.file, r.sealed) {
		return nil, errors.New(changedSource)
	}
	if err := rec.checkJoins(0); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(io.NewSectionReader(rec, 0, rec.id.total()), 64<<10)
	st := newRunState(r.ID, "")
	var off int64
	for {
		raw, size, err := boundedLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, fmt.Errorf("line at %d: longer than %d bytes", off, maxLineBytes)
		}
		if raw != nil {
			if e, _, decodeErr := decodeLine(raw[:len(raw)-1]); decodeErr != nil {
				return nil, decodeErr
			} else {
				if e.Seq >= seq {
					break
				}
				e.off = off
				if e.blob != "" {
					resolveBlob(filepath.Join(root, r.ID), &e)
				}
				st.take(e)
			}
		}
		off += size
	}
	after, err := rec.look()
	if err != nil {
		return nil, err
	}
	if rewritten(after, r.file, r.file.total()) {
		return nil, errors.New(changedSource)
	}
	out := *r
	out.Events = st.b.Events
	out.memo = &runMemo{}
	out.st = nil
	return &out, nil
}
