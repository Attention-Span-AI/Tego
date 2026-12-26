// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// The openers below are for the commands and views that read a run's record by byte offset or by its files (`tego
// pause`'s scan, `tego scan`'s probe, the guide's page snapshot): they take the same Stream a Reader reads through, so a
// record that is one file and a record split into segments (CHAIN.md §1a) read the same way, and no caller names a
// record file itself.

// OpenStream opens the record of the run directory dir as a Stream (one file, or its segments joined), read-only. The
// error is OpenReader's, without its mode advice: os.ErrNotExist (an *os.PathError for the record) when the directory
// holds none, ErrMixedLayout for events.jsonl beside segment files.
func OpenStream(dir string) (*Stream, error) { return openStreamPath(dir) }

// OpenStreamAt is OpenStream for the run directory dir lends, which stays the caller's; path names it in errors. Like
// OpenReaderAt it reopens nothing by path. Unlike OpenReaderAt it asks for no right on the directory beyond what a
// by-name open needs: a directory that may be searched and not read is the one-file layout, as OpenReader reads it.
func OpenStreamAt(dir sys.Lender, path string) (*Stream, error) {
	if dir == nil {
		return nil, fmt.Errorf("ledger: open record: %s: %w", path, sys.ErrClosed)
	}
	d, err := dupLent(dir)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return openStream(d, path, true)
}

// dupLent is a descriptor of its own for the directory dir lends: "." opened O_PATH under it, which names the same
// directory and asks for no right on it that the lender's own descriptor did not (a read of the directory is not one).
func dupLent(dir sys.Lender) (*sys.FD, error) {
	var d *sys.FD
	err := dir.Borrow(func(n int) error {
		var err error
		d, err = sys.Own(unix.Openat(n, ".", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
		return err
	})
	return d, err
}

// NameFacts is what the naming rules of CHAIN.md §1a read about a split record (chaincheck.CheckNames): each
// segment's name and size, and whether it ends in a newline. A caller that checks the joined bytes itself, as the
// guide's snapshot does, gives the result to chaincheck.CheckNames and the walk. Nil for a record that is one file.
func (s *Stream) NameFacts() ([]chaincheck.NameFact, error) {
	if !s.segmented() {
		return nil, nil
	}
	return s.nameFacts()
}

// Stat is fstat of the newest record file the Stream holds: the file itself for a record that is one file.
func (s *Stream) Stat() (os.FileInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	return s.last.Stat()
}

// RecordFiles lists the record files of the run directory dir, in index order, each lstat'ed once: the layout and the
// files (Segments). A directory that may be searched and not read lists events.jsonl alone with no facts, as OpenReader
// falls back to it; a directory that does not exist is the *os.PathError an open of its record gives.
func RecordFiles(dir string) (Layout, []Segment, error) {
	d, err := openRunDirForRead(dir)
	if err != nil {
		return LayoutNone, nil, err
	}
	defer func() { _ = d.Close() }()
	return recordFiles(d, dir)
}

// RecordFilesAt is RecordFiles for the run directory dir lends; path names it in errors.
func RecordFilesAt(dir sys.Lender, path string) (Layout, []Segment, error) {
	d, err := dupLent(dir)
	if err != nil {
		return LayoutNone, nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	defer func() { _ = d.Close() }()
	return recordFiles(d, path)
}

func recordFiles(d *sys.FD, dir string) (Layout, []Segment, error) {
	layout, segs, err := Segments(d, dir)
	if err != nil && (errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM)) {
		s, serr := statSegment(d, dir, EventsFile, 0)
		if serr != nil {
			return LayoutNone, nil, serr
		}
		return LayoutOneFile, []Segment{s}, nil
	}
	return layout, segs, err
}

// RecordDescription is the name a message gives the run directory dir's record: dir/events.jsonl for a record that is one
// file, as it always read, and for a split one dir/events.*.jsonl, the files the segments are. It lists the directory
// only when events.jsonl is not there, so a message about a record that is one file costs one lstat.
//
// It is words for a message, never a path to open: for a split record it is a glob that names no file. A caller that
// needs the record's files lists them (RecordFiles) or reads the record (OpenReader, OpenStream); the structure test
// refuses it as an argument to an open or a read.
func RecordDescription(dir string) string {
	one := filepath.Join(dir, EventsFile)
	if _, err := os.Lstat(one); err == nil {
		return one
	}
	if layout, _, err := RecordFiles(dir); err == nil && layout == LayoutSegmented {
		return filepath.Join(dir, "events.*.jsonl")
	}
	return one
}

// CheckedFile is a segment of a split record as a caller that trust-checked it saw it: its name under the run directory
// and the device and inode the checks were made on.
type CheckedFile struct {
	Name     string
	Dev, Ino uint64
}

// OpenReaderDirFiles is OpenReaderFiles for a record split into segments, which cannot be lent as one descriptor: dir
// lends the run directory the caller has pinned and checked, lock is its already-open lock file, and checked is the
// caller's list of the record's segments with the identity the checks were made on, in index order. The Reader opens
// exactly those files, by name under dir, and refuses any whose device and inode are not the checked ones, before a byte
// is read (a swapped segment is ErrLedgerReplaced's finding, as a changed segment is everywhere); it lists nothing and
// looks for no segment made since, so what it reads is the record as it was checked. The caller retains both inputs;
// the Reader owns a duplicate of each, opens no path, and reads no blobs. lock must be a regular file; callers check
// ownership and permissions before calling and open the lock independently of the Writer (flock follows the open
// description). A record that is one file is read with OpenReaderFiles, over the descriptor that passed the checks.
func OpenReaderDirFiles(dir sys.Lender, lock *os.File, path string, checked []CheckedFile) (*Reader, error) {
	if dir == nil || lock == nil || len(checked) == 0 {
		return nil, fmt.Errorf("ledger: open record and lock: %s: %w", path, sys.ErrClosed)
	}
	d, err := dupLent(dir)
	if err != nil {
		return nil, fmt.Errorf("ledger: open events: %w", &os.PathError{Op: "open", Path: path, Err: err})
	}
	s, err := openStreamChecked(d, path, checked)
	if err != nil {
		return nil, fmt.Errorf("ledger: open events: %w", err)
	}
	fd, err := sys.DupFile(lock, 0)
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("ledger: duplicate lock: %w", err)
	}
	l, err := regularFile(fd, filepath.Join(path, LockFile))
	if err != nil {
		_ = s.Close()
		return nil, fmt.Errorf("ledger: duplicate lock: %w", err)
	}
	return &Reader{dir: path, src: s, lock: l, blobs: &blobStore{dir: filepath.Join(path, BlobsDir), closed: true}}, nil
}

// openStreamChecked opens the segments of checked, in the order given (ascending segment indexes), as a frozen Stream
// over the run directory open at d, which the Stream owns: no listing is made, each name is lstat'ed and must carry the
// checked device and inode, and Refresh finds no segment more.
func openStreamChecked(d *sys.FD, dir string, checked []CheckedFile) (s *Stream, err error) {
	defer func() {
		if err != nil {
			if s != nil {
				_ = s.Close()
			} else {
				_ = d.Close()
			}
		}
	}()
	s = &Stream{dir: dir, d: d, ownsD: true, layout: LayoutSegmented, frozen: true}
	var start int64
	prev := -1
	for _, c := range checked {
		i, ok := ParseSegmentName(c.Name)
		if !ok || i <= prev {
			return s, fmt.Errorf("%w: %s is not the name of a segment after %s", ErrCorruptLedger, c.Name, SegmentName(max(prev, 0)))
		}
		prev = i
		seg, err := statSegment(d, dir, c.Name, i)
		if errors.Is(err, unix.ENOENT) {
			return s, errChanged(c.Name, "it was checked and then it was gone")
		}
		if err != nil {
			return s, err
		}
		if !seg.Regular() {
			return s, errNotRegularAt(filepath.Join(dir, c.Name), seg.Mode)
		}
		if seg.Dev != c.Dev || seg.Ino != c.Ino {
			return s, errChanged(c.Name, "not the file that was checked: device and inode differ")
		}
		s.segs = append(s.segs, streamSegment{Segment: seg, start: start})
		start += seg.Size
	}
	newest := &s.segs[len(s.segs)-1]
	f, err := s.openSegment(newest.Segment)
	if err != nil {
		return s, err
	}
	s.last = f
	newest.Size = 0 // it may grow
	return s, nil
}

// notWhole is what a reader that hands out lines (Lines, Iter, Entries, LinesFrom, Backward, State) says of a record
// whose names show that lines are not there or that the layout cannot be trusted: a segment missing (below the highest
// one, or 000000 itself), or a segment without its final newline while another follows (CHAIN.md §1a rules 1 and 2).
// It is ErrCorruptLedger, naming the segment and the command that gives the finding, never a partial record handed out as
// if it were whole. Verify does not use it: it reports the exact finding. A record that is one file has no such names.
// The layouts that cannot be opened at all (events.jsonl beside segments, a segment that is not a regular file) are
// refused when the Stream is opened (corruptOpen).
func (s *Stream) notWhole() error {
	if !s.segmented() {
		return nil
	}
	facts, err := s.nameFacts()
	if err != nil {
		return err // a segment that changed after the listing, or cannot be read: the Stream's own finding
	}
	naming, err := chaincheck.CheckNames(facts)
	if err != nil {
		return s.wholeErr(err.Error())
	}
	if _, msg, ok := naming.Hole(); ok {
		return s.wholeErr(msg)
	}
	if _, msg, ok := naming.Fused(); ok {
		return s.wholeErr(msg)
	}
	return nil
}

// holeAt is the byte offset past the first missing segment of a split record: the offset a read must not go beyond,
// with the finding that ends it. ok is false when no segment is missing among those the Stream lists. Only a hole is
// looked for: the follower reads lines as they are written and applies the chain, so a segment that lacks its newline
// joins into the line the writer wrote (CHAIN.md §1 "Reading while the run is written").
func (s *Stream) holeAt() (at int64, ok bool, finding error) {
	if !s.segmented() {
		return 0, false, nil
	}
	naming, nerr := s.naming()
	if nerr != nil {
		return 0, false, nil // a layout the Stream could not have been opened on: Refresh reports it
	}
	at, msg, ok := naming.Hole()
	if !ok {
		return 0, false, nil
	}
	return at, true, s.wholeErr(msg)
}

func (s *Stream) naming() (chaincheck.Naming, error) {
	facts, err := s.nameFacts()
	if err != nil {
		return chaincheck.Naming{}, err
	}
	return chaincheck.CheckNames(facts)
}

// ErrNotWhole is a record whose names show that lines are not there or that its layout cannot be trusted (notWhole). It is
// also ErrCorruptLedger. A view that keeps going over a read it could not finish (a count it leaves at zero) says this one
// out loud: a hole is about lines that are not there, and a count of what is left would read as the run.
var ErrNotWhole = errors.New("ledger: the record is not whole")

// notWholeError is ErrCorruptLedger and ErrNotWhole, with its words and, for a refusal to open, its cause.
type notWholeError struct {
	msg   string
	cause error
}

func (e *notWholeError) Error() string { return e.msg }
func (e *notWholeError) Is(target error) bool {
	return target == ErrCorruptLedger || target == ErrNotWhole
}
func (e *notWholeError) Unwrap() error { return e.cause }

func (s *Stream) wholeErr(what string) error {
	return &notWholeError{msg: fmt.Sprintf("%s: the record is not whole: %s; lines are missing, so nothing is shown as if it were the run (tego events %s --verify reports it)",
		ErrCorruptLedger, what, s.dir)}
}

// corruptOpen makes the refusal to open a record that cannot be trusted (both layouts in one directory, a segment that is
// not a regular file) the same ErrCorruptLedger a record with a segment missing gives, keeping the cause matchable.
func corruptOpen(dir string, err error) error {
	var pe *os.PathError
	switch {
	case errors.Is(err, ErrMixedLayout):
	case errors.As(err, &pe) && errors.Is(pe.Err, errNotRegular):
		if _, seg := ParseSegmentName(filepath.Base(pe.Path)); !seg {
			return err
		}
	case errors.As(err, &pe) && errors.Is(pe.Err, unix.ELOOP):
		if _, seg := ParseSegmentName(filepath.Base(pe.Path)); !seg {
			return err
		}
	default:
		return err
	}
	return &notWholeError{msg: fmt.Sprintf("%s: the record is not trustworthy: %s (tego events %s --verify reports it)", ErrCorruptLedger, err, dir), cause: err}
}

// refreshWhole is refresh for the readers that hand lines out: it also refuses a record that is not whole (notWhole).
func (r *Reader) refreshWhole() error {
	if err := r.refresh(); err != nil {
		return err
	}
	return r.src.notWhole()
}
