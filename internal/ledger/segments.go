// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

// A run's record is one file, events.jsonl, or, for a run a later release splits, the segment files
// events.000000.jsonl, events.000001.jsonl, ... and no events.jsonl (CHAIN.md §1a). This file is the one read path
// over both: Segments names what a run directory holds, and a Stream reads it as one file. Nothing here writes, and
// no run in the field is split: every reader below opens a Stream and gets what the file gave it before.

// SegmentName is the name of segment i ("events.000000.jsonl" for 0), "" outside 0 to MaxSegments-1.
func SegmentName(i int) string { return chaincheck.SegmentName(i) }

// ParseSegmentName is the index a segment name carries; ok is false for every name that is not exactly
// "events.", six digits and ".jsonl".
func ParseSegmentName(name string) (index int, ok bool) { return chaincheck.ParseSegmentName(name) }

// MaxSegments is how many segments a run directory may hold.
const MaxSegments = chaincheck.MaxSegments

// maxOpenSegments bounds the sealed segments a Stream keeps open at once; the newest segment is always open.
const maxOpenSegments = 8

// Layout is how a run directory holds its record.
type Layout int

// The layouts. LayoutMixed is events.jsonl beside segment files: a finding (chaincheck.ErrLedgerReplaced), never a
// layout a writer makes.
const (
	LayoutNone Layout = iota
	LayoutOneFile
	LayoutSegmented
	LayoutMixed
)

// String names the layout.
func (l Layout) String() string {
	switch l {
	case LayoutOneFile:
		return "one-file"
	case LayoutSegmented:
		return "segmented"
	case LayoutMixed:
		return "mixed"
	case LayoutNone:
	}
	return "none"
}

// ErrMixedLayout is a run directory that holds events.jsonl and segment files. VerifyRunDir reports it as
// chaincheck.ErrLedgerReplaced; every other reader refuses to guess which of the two is the record.
var ErrMixedLayout = errors.New("ledger: the run directory holds events.jsonl and segment files (events.NNNNNN.jsonl)")

// Segment is one record file of a run directory as the listing saw it. For the one-file layout it is the one
// segment, "events.jsonl", Index 0.
type Segment struct {
	Index int
	Name  string
	// Size, Dev and Ino are the file's size and identity when the listing was made; Mode is its st_mode, ModTime
	// its modification time and Ctime its inode change time. A sealed segment is never written again, and no system
	// call sets a ctime back, so an in-place rewrite of one (same inode, same size, mtime put back with utimes) still
	// moves its Ctime.
	Size     int64
	Dev, Ino uint64
	Mode     uint32
	ModTime  time.Time
	Ctime    time.Time
}

// Regular reports whether the entry is a regular file.
func (s Segment) Regular() bool { return s.Mode&unix.S_IFMT == unix.S_IFREG }

// errNotRegularAt is the open error for a record file that is not a regular file, as an open with O_NOFOLLOW gives
// it: ELOOP for a link, errNotRegular for anything else.
func errNotRegularAt(path string, mode uint32) error {
	if mode&unix.S_IFMT == unix.S_IFLNK {
		return &os.PathError{Op: "open", Path: path, Err: unix.ELOOP}
	}
	return &os.PathError{Op: "open", Path: path, Err: errNotRegular}
}

// recordNames lists the run directory open at d: whether events.jsonl is there, and the indexes of the segment names,
// ascending. Any other name, a lookalike such as "events.1.jsonl" among them, is not part of the record.
func recordNames(d *sys.FD, dir string) (one bool, indexes []int, err error) {
	names, err := readDirNames(d, dir)
	if err != nil {
		return false, nil, err
	}
	for _, name := range names {
		if name == EventsFile {
			one = true
		} else if i, ok := ParseSegmentName(name); ok {
			indexes = append(indexes, i)
		}
	}
	sort.Ints(indexes)
	return one, indexes, nil
}

// layoutOf is the layout a listing means.
func layoutOf(one bool, indexes []int) Layout {
	switch {
	case one && len(indexes) > 0:
		return LayoutMixed
	case one:
		return LayoutOneFile
	case len(indexes) > 0:
		return LayoutSegmented
	}
	return LayoutNone
}

// statSegment is the lstat of name under d.
func statSegment(d *sys.FD, dir, name string, index int) (Segment, error) {
	var st unix.Stat_t
	if err := d.Fstatat(name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return Segment{}, &os.PathError{Op: "lstat", Path: filepath.Join(dir, name), Err: err}
	}
	return Segment{Index: index, Name: name, Size: st.Size, Dev: uint64(st.Dev), Ino: st.Ino, Mode: st.Mode,
		ModTime: time.Unix(st.Mtim.Unix()), Ctime: time.Unix(st.Ctim.Unix())}, nil
}

// Segments lists the record files of the run directory open at d (named dir in errors): the layout, and the files
// in index order, each lstat'ed once (a link is not followed). The one-file layout lists events.jsonl alone, the
// mixed layout events.jsonl first and then the segments. A run directory with no record file is LayoutNone.
func Segments(d *sys.FD, dir string) (Layout, []Segment, error) {
	one, indexes, err := recordNames(d, dir)
	if err != nil {
		return LayoutNone, nil, err
	}
	layout := layoutOf(one, indexes)
	var out []Segment
	if one {
		s, err := statSegment(d, dir, EventsFile, 0)
		if err != nil {
			return LayoutNone, nil, err
		}
		out = append(out, s)
	}
	for _, i := range indexes {
		s, err := statSegment(d, dir, SegmentName(i), i)
		if err != nil {
			return LayoutNone, nil, err
		}
		out = append(out, s)
	}
	return layout, out, nil
}

// RecordInfo is what a run directory's record looks like from outside: the layout, how many files, their total size
// and the newest modification time.
type RecordInfo struct {
	Layout   Layout
	Segments int
	Size     int64
	ModTime  time.Time
}

// openRunDirForRead opens the directory dir for a reader, following links as a path does: O_PATH, so no right on the
// directory itself is needed beyond what opening events.jsonl by name needed. An error is the one opening
// dir/events.jsonl would have given, so a reader's messages and ModeAdvice read as they did.
func openRunDirForRead(dir string) (*sys.FD, error) {
	d, err := sys.Own(unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: filepath.Join(dir, EventsFile), Err: err}
	}
	return d, nil
}

// namesOrByName is recordNames, and, when the directory may be searched and not read (EACCES or EPERM on the
// listing: mode 0300 or 0100, a Landlock domain without READ_DIR), the one answer a by-name probe can give: whether
// events.jsonl is there. It is the fallback every reader has (openStream), so that a directory that was read before
// is read still.
func namesOrByName(d *sys.FD, dir string) (one bool, indexes []int, err error) {
	one, indexes, err = recordNames(d, dir)
	if err == nil || (!errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM)) {
		return one, indexes, err
	}
	var st unix.Stat_t
	switch ferr := d.Fstatat(EventsFile, &st, unix.AT_SYMLINK_NOFOLLOW); {
	case ferr == nil:
		return true, nil, nil
	case errors.Is(ferr, unix.ENOENT):
		return false, nil, nil
	default:
		return false, nil, &os.PathError{Op: "lstat", Path: filepath.Join(dir, EventsFile), Err: ferr}
	}
}

// RecordStat is the layout, the number of record files, their total size and the newest file's time of the run
// directory dir, without opening any of them. It is os.ErrNotExist (an *os.PathError for events.jsonl) when the
// directory holds no record, and refuses a record file that is not a regular file as a reader's open does. A
// directory that cannot be listed is asked for events.jsonl by name, as the readers ask.
func RecordStat(dir string) (RecordInfo, error) {
	d, err := openRunDirForRead(dir)
	if err != nil {
		return RecordInfo{}, err
	}
	defer func() { _ = d.Close() }()
	one, indexes, err := namesOrByName(d, dir)
	if err != nil {
		return RecordInfo{}, err
	}
	layout := layoutOf(one, indexes)
	switch layout {
	case LayoutNone:
		return RecordInfo{}, &os.PathError{Op: "stat", Path: filepath.Join(dir, EventsFile), Err: unix.ENOENT}
	case LayoutMixed:
		return RecordInfo{}, fmt.Errorf("ledger: stat %s: %w", dir, ErrMixedLayout)
	case LayoutOneFile, LayoutSegmented:
	}
	type entry struct {
		name  string
		index int
	}
	var files []entry
	if one {
		files = append(files, entry{EventsFile, 0})
	}
	for _, i := range indexes {
		files = append(files, entry{SegmentName(i), i})
	}
	info := RecordInfo{Layout: layout, Segments: len(files)}
	var newest Segment
	for _, f := range files {
		seg, err := statSegment(d, dir, f.name, f.index)
		if err != nil {
			return RecordInfo{}, err
		}
		if !seg.Regular() {
			return RecordInfo{}, errNotRegularAt(filepath.Join(dir, seg.Name), seg.Mode)
		}
		info.Size += seg.Size
		newest = seg
	}
	info.ModTime = newest.ModTime
	return info, nil
}

// HasRecord reports whether the run directory dir holds a record file: events.jsonl or any segment. A directory that
// does not exist holds none. A directory that cannot be listed is asked for events.jsonl by name.
func HasRecord(dir string) (bool, error) {
	d, err := sys.Own(unix.Open(dir, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	defer func() { _ = d.Close() }()
	one, indexes, err := namesOrByName(d, dir)
	return one || len(indexes) > 0, err
}

// RecordSize is the total size of the record files of the run directory dir (RecordStat's Size).
func RecordSize(dir string) (int64, error) {
	info, err := RecordStat(dir)
	return info.Size, err
}

// ErrSplitRecord is what this build's Writer says of a run directory whose record is in segment files, or in both
// layouts: a later Tego wrote it (or someone put a segment name beside events.jsonl), and this build neither appends
// to such a record nor ends the run. It matches ErrUnverified, for the callers that already treat that as "the
// record is not what a writer of this build left".
var ErrSplitRecord = fmt.Errorf("ledger: this run's record is in segment files (events.NNNNNN.jsonl), or in those and "+
	"events.jsonl; this build does not append to it and cannot end the run [split-record]: %w", ErrUnverified)

// refuseSplit is the Writer's guard under the run's lock: this build's Writer appends to events.jsonl only, never
// splits a run and never resumes a split one, so a run directory that holds segment files is refused (ErrSplitRecord,
// and ErrMixedLayout too when events.jsonl is beside them), whether it holds events.jsonl as well or not. Appending
// to events.jsonl beside segments would write a second chain into a ledger that is neither layout; no segment is
// written either, since which segment a resumed run continues is stage b's to decide.
func refuseSplit(d *sys.FD, dir string) error {
	one, indexes, err := recordNames(d, dir)
	if err != nil {
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return nil // a directory that cannot be listed cannot hold a layout this build would read either
		}
		return err
	}
	switch {
	case len(indexes) == 0:
		return nil
	case one:
		return fmt.Errorf("%w: %w: %s holds events.jsonl and %s", ErrSplitRecord, ErrMixedLayout, dir, SegmentName(indexes[0]))
	}
	return fmt.Errorf("%w: %s holds %s", ErrSplitRecord, dir, SegmentName(indexes[0]))
}

// changedError is a segment that is not what the listing saw: replaced, cut, appended to after it was sealed, or gone,
// between the listing and the read. It is a finding about the record (ErrUnverified, chaincheck.ErrLedgerReplaced) and
// ErrCorruptLedger for the readers that only decode.
type changedError struct{ msg string }

func (e *changedError) Error() string { return e.msg }
func (e *changedError) Is(target error) bool {
	return target == ErrUnverified || target == ErrCorruptLedger || target == chaincheck.ErrLedgerReplaced
}

func errChanged(name, why string) error {
	return &changedError{msg: fmt.Sprintf("ledger: segment %s changed after the run directory was listed (%s): the record "+
		"was replaced or written to while it was read", name, why)}
}

// A Stream reads a run's record, one file or its segments, as one io.ReaderAt over the joined bytes. Every offset it
// takes and gives is global: a byte of segment k counts the sizes of segments 0 to k-1 before it, so a cursor, a
// window or a pause offset names the same byte whether the run was split or not.
//
// The listing is made once, at open. The newest segment is open for the Stream's life and may grow; the older ones,
// sealed, are opened when read, at most maxOpenSegments at a time, and a reopened one must be the file the listing
// saw (same device and inode, same size) or the read is ErrCorruptLedger: a sealed segment replaced under its name is
// the record changed. Refresh finds segments created since, by name, without listing the directory.
//
// A Stream is safe for concurrent use. The one-file layout opens one descriptor and nothing else.
type Stream struct {
	mu     sync.Mutex
	dir    string
	d      *sys.FD // the run directory; nil for a one-file Stream, which never needs it again
	ownsD  bool
	layout Layout
	segs   []streamSegment
	last   *os.File // the newest segment, always open
	cache  []cached // sealed segments held open, most recently read first
	closed bool
	// frozen is a Stream opened over a caller's list of checked files: Refresh finds no segment made since.
	frozen bool
	// endsNL is whether each sealed segment (by index) ends in a newline, once read (nameFacts); nlMu guards it.
	nlMu   sync.Mutex
	endsNL map[int]bool
}

type streamSegment struct {
	Segment
	start int64 // the global offset of the segment's first byte
}

type cached struct {
	index int
	f     *os.File
}

// afterRecordListing runs between the listing of a run directory and the lstat of what it listed; a test removes a
// file there.
var afterRecordListing = func() {}

// openStream opens the record of the run directory open at d (named dir in errors) as a Stream. ownsD says the
// Stream closes d; on an error d is closed when it is owned. LayoutNone is an *os.PathError for events.jsonl
// (os.ErrNotExist), LayoutMixed ErrMixedLayout, and a record file that is not a regular file the error an open of
// it with O_NOFOLLOW would give.
func openStream(d *sys.FD, dir string, ownsD bool) (s *Stream, err error) {
	defer func() {
		if err != nil && ownsD {
			_ = d.Close()
		}
	}()
	one, indexes, err := recordNames(d, dir)
	if err != nil {
		if !errors.Is(err, unix.EACCES) && !errors.Is(err, unix.EPERM) {
			return nil, err
		}
		// A directory that may be searched and not read still opens its files by name: events.jsonl, as before.
		one, indexes = true, nil
	}
	afterRecordListing()
	switch layoutOf(one, indexes) {
	case LayoutNone:
		return nil, &os.PathError{Op: "open", Path: filepath.Join(dir, EventsFile), Err: unix.ENOENT}
	case LayoutMixed:
		return nil, fmt.Errorf("%w: %s", ErrMixedLayout, dir)
	case LayoutOneFile:
		f, err := openRegularAt(d, EventsFile, filepath.Join(dir, EventsFile))
		if err != nil {
			return nil, err
		}
		if ownsD {
			_ = d.Close()
			d = nil
		}
		return &Stream{dir: dir, layout: LayoutOneFile, last: f, segs: []streamSegment{{Segment: Segment{Name: EventsFile}}}}, nil
	case LayoutSegmented:
	}
	s = &Stream{dir: dir, d: d, ownsD: ownsD, layout: LayoutSegmented}
	var start int64
	for _, i := range indexes {
		seg, err := statSegment(d, dir, SegmentName(i), i)
		if errors.Is(err, unix.ENOENT) {
			return nil, errChanged(SegmentName(i), "it was listed and then it was gone")
		}
		if err != nil {
			return nil, err
		}
		if !seg.Regular() {
			return nil, errNotRegularAt(filepath.Join(dir, seg.Name), seg.Mode)
		}
		s.segs = append(s.segs, streamSegment{Segment: seg, start: start})
		start += seg.Size
	}
	newest := &s.segs[len(s.segs)-1]
	f, err := s.openSegment(newest.Segment)
	if errors.Is(err, unix.ENOENT) {
		return nil, errChanged(newest.Name, "it was listed and then it was gone")
	}
	if err != nil {
		return nil, err
	}
	s.last = f
	// The size the newest segment had when it was listed is not kept: it grows.
	newest.Size = 0
	return s, nil
}

// openSegment opens seg read-only and checks it is the file the listing saw.
func (s *Stream) openSegment(seg Segment) (*os.File, error) {
	path := filepath.Join(s.dir, seg.Name)
	f, err := openRegularAt(s.d, seg.Name, path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if err := sys.FileDo(f, func(n int) error { return unix.Fstat(n, &st) }); err != nil {
		_ = f.Close()
		return nil, &os.PathError{Op: "fstat", Path: path, Err: err}
	}
	if uint64(st.Dev) != seg.Dev || st.Ino != seg.Ino {
		_ = f.Close()
		return nil, errChanged(seg.Name, "not the file the listing saw: device and inode differ")
	}
	return f, nil
}

// Layout is the layout the Stream was opened on.
func (s *Stream) Layout() Layout { return s.layout }

// segmented reports whether the record is split into segments (so the names need checking).
func (s *Stream) segmented() bool { return s.layout == LayoutSegmented }

// Segments is the listing as the Stream holds it: the sealed segments with their sizes, the newest with its size now.
func (s *Stream) Segments() ([]Segment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, os.ErrClosed
	}
	out := make([]Segment, len(s.segs))
	for i, g := range s.segs {
		out[i] = g.Segment
	}
	size, err := s.lastSize()
	if err != nil {
		return nil, err
	}
	out[len(out)-1].Size = size
	return out, nil
}

// lastSize is the newest segment's size now; s.mu must be held.
func (s *Stream) lastSize() (int64, error) {
	st, err := s.last.Stat()
	if err != nil {
		return 0, err
	}
	return st.Size(), nil
}

// Size is the joined length now: the sealed segments' sizes and the newest segment's, as fstat says.
func (s *Stream) Size() (int64, error) {
	if s.layout == LayoutOneFile {
		return s.lastSize()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, os.ErrClosed
	}
	size, err := s.lastSize()
	if err != nil {
		return 0, err
	}
	return s.segs[len(s.segs)-1].start + size, nil
}

// ReadAt reads len(p) bytes of the joined record from the global offset off. A read that reaches the end of one
// segment goes on in the next. It returns io.EOF at the end of the newest segment the Stream knows (Refresh looks for
// more), and ErrCorruptLedger when a sealed segment is not what the listing saw.
func (s *Stream) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 {
		return 0, errors.New("ledger: negative offset")
	}
	if s.layout == LayoutOneFile {
		// One descriptor that never changes: no lock, as when the Reader held the file itself.
		return s.last.ReadAt(p, off)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, os.ErrClosed
	}
	n := 0
	for n < len(p) {
		pos := off + int64(n)
		i := s.segmentAt(pos)
		seg := s.segs[i]
		newest := i == len(s.segs)-1
		want := len(p) - n
		if !newest {
			if rem := seg.Size - (pos - seg.start); int64(want) > rem {
				want = int(rem)
			}
		}
		f := s.last
		if !newest {
			var err error
			if f, err = s.sealed(i); err != nil {
				return n, err
			}
		}
		m, err := f.ReadAt(p[n:n+want], pos-seg.start)
		n += m
		if m < want {
			if err != nil && !errors.Is(err, io.EOF) {
				return n, err
			}
			if newest {
				return n, io.EOF
			}
			return n, errChanged(seg.Name, fmt.Sprintf("it is shorter than the %d bytes it had when it was sealed", seg.Size))
		}
	}
	return n, nil
}

// segmentAt is the index of the segment holding the global offset pos: the first sealed segment that ends after it,
// else the newest. s.mu must be held.
func (s *Stream) segmentAt(pos int64) int {
	return sort.Search(len(s.segs)-1, func(i int) bool { return s.segs[i].start+s.segs[i].Size > pos })
}

// sealed is the open file of sealed segment i, from the cache or opened now; s.mu must be held.
func (s *Stream) sealed(i int) (*os.File, error) {
	for k, c := range s.cache {
		if c.index == i {
			copy(s.cache[1:k+1], s.cache[:k])
			s.cache[0] = c
			return c.f, nil
		}
	}
	seg := s.segs[i].Segment
	f, err := s.openSegment(seg)
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.ELOOP) || errors.Is(err, errNotRegular) {
			// The segment the listing saw is gone or is no file now: the record changed under the reader. Any other
			// refusal (a permission, a descriptor limit) says nothing about the record and is returned as it is.
			err = errChanged(seg.Name, err.Error())
		}
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || st.Size() != seg.Size {
		_ = f.Close()
		return nil, errChanged(seg.Name, fmt.Sprintf("it is not the %d bytes it had when it was sealed", seg.Size))
	}
	if !sameStamps(st, seg) {
		_ = f.Close()
		return nil, errChanged(seg.Name, "it was written to after it was sealed (its modification or change time moved)")
	}
	s.keep(i, f)
	return f, nil
}

// sameStamps reports whether st, a sealed segment's fstat, has the modification and change time the listing saw. The
// change time is the one no program can put back.
func sameStamps(st os.FileInfo, seg Segment) bool {
	if !st.ModTime().Equal(seg.ModTime) {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return !ok || time.Unix(sys.Ctim.Unix()).Equal(seg.Ctime)
}

// keep puts f at the front of the cache of open sealed segments, closing the least recently read when it is full.
func (s *Stream) keep(i int, f *os.File) {
	if len(s.cache) == maxOpenSegments {
		_ = s.cache[len(s.cache)-1].f.Close()
		s.cache = s.cache[:len(s.cache)-1]
	}
	s.cache = append(s.cache, cached{})
	copy(s.cache[1:], s.cache)
	s.cache[0] = cached{index: i, f: f}
}

// Refresh looks for segments created since the Stream last looked: it asks for the name after the newest one's, and
// the next, until a name is absent; it never lists the directory, so a run of ten thousand segments costs one
// fstat and one fstatat per call. The previous newest segment is sealed at its size now (its descriptor joins the
// cache) and the new one becomes the newest. changed says whether it found any. A one-file Stream never changes.
func (s *Stream) Refresh() (changed bool, err error) {
	if s.layout != LayoutSegmented || s.frozen {
		return false, nil // a record that is one file is never split, and a frozen one is the record as it was checked
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, os.ErrClosed
	}
	for {
		cur := s.segs[len(s.segs)-1]
		next := SegmentName(cur.Index + 1)
		if next == "" {
			return changed, nil
		}
		seg, err := statSegment(s.d, s.dir, next, cur.Index+1)
		if errors.Is(err, unix.ENOENT) {
			return changed, nil
		}
		if err != nil {
			return changed, err
		}
		if !seg.Regular() {
			return changed, errNotRegularAt(filepath.Join(s.dir, next), seg.Mode)
		}
		last, err := s.last.Stat()
		if err != nil {
			return changed, err
		}
		size := last.Size()
		f, err := s.openSegment(seg)
		if err != nil {
			return changed, err
		}
		// The old newest is sealed at what it is now: the size and the stamps a later reopen of it must find.
		s.segs[len(s.segs)-1].Size = size
		s.segs[len(s.segs)-1].ModTime = last.ModTime()
		if sys, ok := last.Sys().(*syscall.Stat_t); ok {
			s.segs[len(s.segs)-1].Ctime = time.Unix(sys.Ctim.Unix())
		}
		s.keep(len(s.segs)-1, s.last)
		s.segs = append(s.segs, streamSegment{Segment: seg, start: cur.start + size})
		s.segs[len(s.segs)-1].Size = 0
		s.last = f
		changed = true
	}
}

// SegmentOf is the segment that holds the global byte offset off; ok is false for an offset outside the record.
// An empty segment holds no byte. The newest segment's Size is its size now.
func (s *Stream) SegmentOf(off int64) (Segment, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || off < 0 {
		return Segment{}, false
	}
	size, err := s.lastSize()
	if err != nil || off >= s.segs[len(s.segs)-1].start+size {
		return Segment{}, false
	}
	i := s.segmentAt(off)
	out := s.segs[i].Segment
	if i == len(s.segs)-1 {
		out.Size = size
	}
	return out, true
}

// Close releases the descriptors the Stream holds, and the run directory's when it owns it.
func (s *Stream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	var err error
	if s.last != nil {
		err = s.last.Close()
	}
	for _, c := range s.cache {
		err = errors.Join(err, c.f.Close())
	}
	s.cache = nil
	if s.ownsD && s.d != nil {
		err = errors.Join(err, s.d.Close())
	}
	return err
}

// nameFacts are the facts the naming rules read (chaincheck.CheckNames): each segment's name and size and whether it
// ends in a newline, which is read for every non-empty segment but the last one holding a byte.
func (s *Stream) nameFacts() ([]chaincheck.NameFact, error) {
	segs, err := s.Segments()
	if err != nil {
		return nil, err
	}
	lastNonEmpty := -1
	for i, g := range segs {
		if g.Size > 0 {
			lastNonEmpty = i
		}
	}
	facts := make([]chaincheck.NameFact, len(segs))
	start := int64(0)
	for i, g := range segs {
		facts[i] = chaincheck.NameFact{Name: g.Name, Size: g.Size}
		if g.Size > 0 && i < lastNonEmpty {
			// A segment below the newest is sealed and never changes: its last byte is read once for the Stream's life.
			s.nlMu.Lock()
			ends, known := s.endsNL[g.Index]
			s.nlMu.Unlock()
			if !known {
				var b [1]byte
				if _, err := s.ReadAt(b[:], start+g.Size-1); err != nil {
					return nil, fmt.Errorf("ledger: read the end of %s: %w", g.Name, err)
				}
				ends = b[0] == '\n'
				s.nlMu.Lock()
				if s.endsNL == nil {
					s.endsNL = make(map[int]bool)
				}
				s.endsNL[g.Index] = ends
				s.nlMu.Unlock()
			}
			facts[i].EndsInNewline = ends
		}
		start += g.Size
	}
	return facts, nil
}
