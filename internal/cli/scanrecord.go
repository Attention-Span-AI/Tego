// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/scan"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// scanRecordNames is how the scan package learns the record files of the run directory path it has pinned: the
// ledger's own listing, since only the ledger knows the layouts (one events file, or segments). A directory with no
// record is the error a missing file gave, and one that holds both layouts is refused.
func scanRecordNames(path string) func(sys.Lender) (scan.RecordNames, error) {
	return func(dir sys.Lender) (scan.RecordNames, error) {
		layout, segs, err := ledger.RecordFilesAt(dir, path)
		if err != nil {
			return scan.RecordNames{}, err
		}
		switch layout {
		case ledger.LayoutNone:
			return scan.RecordNames{}, &os.PathError{Op: "openat", Path: path, Err: unix.ENOENT}
		case ledger.LayoutMixed:
			return scan.RecordNames{}, ledger.ErrMixedLayout
		case ledger.LayoutOneFile, ledger.LayoutSegmented:
		}
		out := scan.RecordNames{First: segs[0].Name, Last: segs[len(segs)-1].Name}
		if layout == ledger.LayoutSegmented {
			out.First = ledger.SegmentName(0) // line 0 is in segment 000000 or the record is not whole
		}
		for _, s := range segs {
			out.All = append(out.All, s.Name)
		}
		return out, nil
	}
}

var (
	errScanRecordNotLive = errors.New("record is not live")
	errScanRecordStart   = errors.New("invalid record start")
)

// scanRecordProbe confirms a bounded first line and a running state both before
// and after it. State reads only the ledger tail and probes the held writer lock;
// the tail also rejects a run_end whose writer is still inside Close. No record
// payload or operating-system error text reaches an observation.
func scanRecordProbe(ctx context.Context, root, id string, finished time.Time) (bool, string) {
	return scanRecordProbeFor(ctx, root, id, finished, uint32(os.Getuid()))
}

// scanRecordProbeFor checks the recipient-selected ledger after the advanced
// credential drop. Root-owned files remain eligible only if the recipient can
// read them; ownership checks never grant access to private root data.
func scanRecordProbeFor(ctx context.Context, root, id string, finished time.Time, uid uint32) (bool, string) {
	if !identity.RunID(id).Valid() {
		return false, "syntax"
	}
	if err := ctx.Err(); err != nil {
		return false, "deadline"
	}
	path := filepath.Join(root, id)
	err := scan.WithRecordBytes(ctx, root, id, uid, scanRecordNames(path), func(dir sys.Lender, events *os.File, checked []scan.CheckedFile, readStart func() ([]byte, error)) error {
		return scan.WithRecordLock(ctx, dir, uid, func(lock *os.File) error {
			r, err := openProbeReader(dir, events, lock, checked, path)
			if err != nil {
				return err
			}
			defer func() { _ = r.Close() }()
			checkState := func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				state, err := r.State()
				if err != nil {
					return err
				}
				if state != ledger.StateRunning {
					return errScanRecordNotLive
				}
				return ctx.Err()
			}
			if err := checkState(); err != nil {
				return err
			}
			b, err := readStart()
			if err != nil {
				return err
			}
			e, err := record.Decode(b)
			if err != nil || e.Kind != record.KindRunStart || e.Run != id || e.Seq != 0 || e.TS.After(finished) {
				return errScanRecordStart
			}
			return checkState()
		})
	})
	return probeReason(err)
}

// openProbeReader opens the Reader the probe reads the record through, over what the trust checks passed: for a record
// that is one file, the very descriptor they were made on (ADR 0145: read only the pinned inode); for a split one,
// the segments on the checked list, each held to the device and inode checked, with no segment found that was made
// since. A swap is refused as a change of the record, not read.
func openProbeReader(dir sys.Lender, events, lock *os.File, checked []scan.CheckedFile, path string) (*ledger.Reader, error) {
	if checked == nil {
		return ledger.OpenReaderFiles(events, lock, path)
	}
	list := make([]ledger.CheckedFile, len(checked))
	for i, c := range checked {
		list[i] = ledger.CheckedFile{Name: c.Name, Dev: c.Dev, Ino: c.Ino}
	}
	return ledger.OpenReaderDirFiles(dir, lock, path, list)
}

// probeReason is the probe's answer for the error its visit and the checks around it ended with.
func probeReason(err error) (bool, string) {
	if err == nil {
		return true, "none"
	}
	if errors.Is(err, chaincheck.ErrLedgerReplaced) {
		// A segment that is not the file the checks saw (swapped, or gone) is a change of the record, whichever read found it.
		return false, scan.RecordReadReason(scan.ErrRecordChanged)
	}
	if errors.Is(err, ledger.ErrMixedLayout) {
		// events.jsonl beside segment files is neither layout: the record is not the kind of file a record is (reason "type").
		return false, "type"
	}
	if errors.Is(err, errScanRecordNotLive) {
		return false, "not-live"
	}
	if errors.Is(err, errScanRecordStart) || errors.Is(err, ledger.ErrCorruptLedger) || errors.Is(err, record.ErrNewerRecord) {
		// A record this build cannot parse. A newer Tego's is whole, but its first line says nothing this scan may take for
		// evidence (the scan is told no reason a person reads; the commands that read the record word it, readText).
		return false, "syntax"
	}
	return false, scan.RecordReadReason(err)
}
