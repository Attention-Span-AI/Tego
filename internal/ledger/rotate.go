// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
)

// A split run's Writer (ADR 0170). Whether a run is split is decided when its Writer opens (planRecord) and never
// changes. Before a line, once the segment holds rotateBytes, the Writer fsyncs the blobs and then the segment,
// creates the next one O_EXCL, fsyncs the directory and writes the line there; the line continues the chain, so the
// segments joined are the bytes a never-rotating Writer writes. A crash between any two of those steps leaves a
// prefix resume reads (resumeSegments); a rotation that fails is logged and the run goes on in the segment it has.

// segmentation is the Writer's state for a record that may be split. The zero value is a run that is one file.
type segmentation struct {
	// segment is the index of the file events is; 0 for a one-file run.
	segment int
	// rotateBytes is the size a segment is rotated at; 0 for a one-file run and for a split run this Writer does not
	// rotate (a reaper or gc ending a run, or the last segment's number reached).
	rotateBytes int64
	// retryAt is the segment size at which a failed rotation is tried again, so a full disk does not make every line
	// pay for an fsync.
	retryAt int64
	// syncErr is the first fsync that failed inside a rotation (the blobs', the segment's, or its close). A later fsync
	// of the same file may return 0 for the failure the first one reported, so it is kept and reported by every sync
	// that claims durability (syncRequired, Close), as a one-file run reports a failed blob or segment fsync.
	syncErr error
	ops     segmentOps
}

// segmentOps are the system steps of a rotation; a test replaces one to make it fail.
type segmentOps struct {
	syncFile func(*os.File) error
	create   func(at *sys.FD, dir, name string) (*os.File, error)
	syncDir  func(*sys.FD) error
}

func defaultSegmentOps() segmentOps {
	return segmentOps{
		syncFile: func(f *os.File) error { return f.Sync() },
		create:   createSegmentAt,
		syncDir:  func(d *sys.FD) error { return fsyncDir(d) },
	}
}

// recordPlan is the record files of a run directory a Writer opens: split says whether they are segments, and files
// the ones that exist, in order, the last being the one appended to. A new run has none.
type recordPlan struct {
	split bool
	files []string
}

// appendName is the file the Writer appends to, which it creates when no file exists yet.
func (p recordPlan) appendName() string {
	switch {
	case len(p.files) > 0:
		return p.files[len(p.files)-1]
	case p.split:
		return SegmentName(0)
	}
	return EventsFile
}

// planRecord decides what the Writer appends to, under the run's lock. A directory that holds events.jsonl is one
// file; one that holds segments is split, and they must be consecutive from events.000000.jsonl; both together are
// refused (ErrSplitRecord, ErrMixedLayout), as a hole in the numbers is, since which file is the record is then not
// the Writer's to guess. A directory with neither is split when the Writer was asked to split (segmentBytes). A
// fresh run directory was just found empty, so it is not listed.
func planRecord(d *sys.FD, dir string, fresh bool, segmentBytes int64) (recordPlan, error) {
	if fresh {
		return recordPlan{split: segmentBytes > 0}, nil
	}
	one, indexes, err := recordNames(d, dir)
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return recordPlan{}, nil // a directory that cannot be listed holds no layout this build would read either
		}
		return recordPlan{}, err
	}
	switch {
	case len(indexes) == 0:
		return recordPlan{split: !one && segmentBytes > 0}, nil
	case one:
		return recordPlan{}, fmt.Errorf("%w: %w: %s holds events.jsonl and %s", ErrSplitRecord, ErrMixedLayout, dir,
			SegmentName(indexes[0]))
	}
	files := make([]string, len(indexes))
	for i, at := range indexes {
		if at != i {
			return recordPlan{}, fmt.Errorf("%w: %s holds %s but not %s: the segments are not consecutive from %s",
				ErrSplitRecord, dir, SegmentName(at), SegmentName(i), SegmentName(0))
		}
		files[i] = SegmentName(i)
	}
	return recordPlan{split: true, files: files}, nil
}

// startSegmentation sets what Open knows about the record: whether it is split, which segment is the last, and the
// size to rotate at. A run that is not split is never rotated, whatever segmentBytes says.
func (w *Writer) startSegmentation(p recordPlan, segmentBytes int64) {
	w.segmentation = segmentation{ops: defaultSegmentOps()}
	if !p.split {
		return
	}
	w.rotateBytes = segmentBytes
	if n := len(p.files); n > 0 {
		w.segment = n - 1
	}
}

// rotateIfDue starts the next segment when the current one holds rotateBytes; w.mu must be held. A rotation that
// cannot be made is not the line's failure: the line goes into the segment the run has, the cause is logged, and
// the next attempt waits until the segment has grown by an eighth of rotateBytes.
func (w *Writer) rotateIfDue() {
	if w.rotateBytes <= 0 || w.segSize < w.rotateBytes || w.segSize < w.retryAt {
		return
	}
	if w.segment+1 >= MaxSegments {
		w.log.Warn("ledger: the run has the last segment number; it goes on in that segment", "run", w.ref.ID,
			"segment", SegmentName(w.segment))
		w.rotateBytes = 0
		return
	}
	if err := w.rotate(); err != nil {
		w.retryAt = w.segSize + max(w.rotateBytes/8, 512)
		w.log.Warn("ledger: the next segment was not started; the run goes on in the segment it has", "run", w.ref.ID,
			"segment", SegmentName(w.segment), "bytes", w.segSize, "err", err)
	}
}

// rotate ends the current segment and makes the next the one events is. The order is the crash story: blobs, then the
// segment (no reference to the Writer's own blobs becomes durable before the blob it names, R6), then the new name,
// then the directory entry. A failed fsync of the blobs or of the segment makes no segment (the rotation is retried)
// and is kept in syncErr, since the retry's fsync may return 0 for the failure the first one reported. A directory
// fsync that fails after the segment exists is logged and the segment is used: the next AppendSync or Close syncs the
// directory again and reports it.
func (w *Writer) rotate() error {
	if err := w.blobs.Sync(); err != nil {
		err = fmt.Errorf("fsync blobs: %w", err)
		w.keepSyncErr(err)
		return err
	}
	if err := w.ops.syncFile(w.events); err != nil {
		err = fmt.Errorf("fsync %s: %w", SegmentName(w.segment), err)
		w.keepSyncErr(err)
		return err
	}
	next := SegmentName(w.segment + 1)
	f, err := w.ops.create(w.dirFD, w.dir, next)
	if err != nil {
		return fmt.Errorf("create %s: %w", next, err)
	}
	if err := ignoreUnsyncableDir(w.ops.syncDir(w.dirFD)); err != nil {
		w.log.Warn("ledger: fsync run directory after starting a segment", "run", w.ref.ID, "segment", next, "err", err)
	}
	old := w.events
	if w.out == io.Writer(old) { // w.out is another writer only in a test that makes writes fail
		w.out = f
	}
	w.events, w.truncate = f, f.Truncate
	w.segment++
	w.segSize, w.retryAt = 0, 0
	if err := old.Close(); err != nil {
		w.log.Warn("ledger: close a finished segment", "run", w.ref.ID, "segment", SegmentName(w.segment-1), "err", err)
		w.keepSyncErr(fmt.Errorf("close %s: %w", SegmentName(w.segment-1), err))
	}
	return nil
}

// keepSyncErr remembers the first fsync failure of a rotation.
func (w *Writer) keepSyncErr(err error) {
	if w.syncErr == nil {
		w.syncErr = fmt.Errorf("ledger: during a rotation: %w", err)
	}
}

// ignoreUnsyncableDir is err unless it is what a filesystem that cannot fsync a directory answers (EINVAL, EROFS).
func ignoreUnsyncableDir(err error) error {
	if errors.Is(err, unix.EINVAL) || errors.Is(err, unix.EROFS) {
		return nil
	}
	return err
}

// createSegmentAt makes the segment name in the directory open at at: O_EXCL, so a name that is already there (a
// file someone else put, or a segment an earlier rotation left) is EEXIST and never written into, 0600, handed over
// as every file the Writer makes is. What it made and could not hand over is removed, so a retry finds the name free.
func createSegmentAt(at *sys.FD, dir, name string) (*os.File, error) {
	path := filepath.Join(dir, name)
	fd, err := at.Openat(name, unix.O_WRONLY|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = fd.Close() }() // a no-op once Release has handed the number to f
	if err := giveCreated(at, dir, fd, path); err != nil {
		_ = unlinkAt(at, name)
		return nil, err
	}
	f, err := fd.Release(path)
	if err != nil {
		_ = unlinkAt(at, name)
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return f, nil
}
