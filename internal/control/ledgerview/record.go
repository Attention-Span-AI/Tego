// SPDX-License-Identifier: AGPL-3.0-only

package ledgerview

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
)

// A run's record is one file, events.jsonl, or the segment files of a run a later release splits (events.000000.jsonl,
// events.000001.jsonl, ... and no events.jsonl: CHAIN.md §1a). The read model reads both as one file at global byte
// offsets: a byte of segment k counts the sizes of the segments before it, so a line's offset, a window's start and a
// download's position name the same byte whether the run is split or not. A run that is one file takes exactly the
// paths it took before: one lstat to look at it, one open to read it.

// ledgerID is what says a record is still the one a runState read, a segmented record or a one-file one. For one file
// it is that file's fileID and nothing else. For a split record it is the sealed prefix, the segments before the
// newest, which the writer never touches again (their number, their sizes added up and the last of them by device,
// inode and size), and the newest segment's fileID, the one that grows. A segment the writer created since the last
// look is an append: the newest segment became sealed and a new one is the newest.
type ledgerID struct {
	fileID // the newest segment, or the one file; its size is that file's own
	// segmented says the record is split into segments (the fields below are then in use).
	segmented bool
	// idx is the newest segment's index, sealed how many segments come before it, sealedBytes their sizes added up, and
	// the last* fields the last of them (by its index, device, inode and size).
	idx              int
	sealed           int
	sealedBytes      int64
	lastIdx          int
	lastDev, lastIno uint64
	lastSize         int64
	lastMtime        int64
	lastCtime        int64
}

// total is the length of the joined record: every byte offset of the record lies below it.
func (id ledgerID) total() int64 { return id.sealedBytes + id.size }

// segments is how many segment files the record has (0 for a record that is one file).
func (id ledgerID) segments() int {
	if !id.segmented {
		return 0
	}
	return id.sealed + 1
}

// segmentedID is the ledgerID of a split record whose sealed segments are sealed (in index order) and whose newest
// segment, of index idx, is newest.
func segmentedID(sealed []fileID, idx int, idxs []int, newest os.FileInfo) ledgerID {
	id := ledgerID{fileID: fileIDOf(newest), segmented: true, idx: idx, sealed: len(sealed)}
	for _, s := range sealed {
		id.sealedBytes += s.size
	}
	if n := len(sealed); n > 0 {
		l := sealed[n-1]
		id.lastIdx, id.lastDev, id.lastIno, id.lastSize, id.lastMtime, id.lastCtime = idxs[n-1], l.dev, l.ino, l.size, l.mtime, l.ctime
	}
	return id
}

// rewrittenFile is the rule for one file: now, a later look at the file was read as was (its complete lines ending at
// off), is no longer that file with lines appended.
func rewrittenFile(now, was fileID, off int64) bool {
	return now.dev != was.dev || now.ino != was.ino || now.size < off || now != was && now.size <= was.size
}

// rewritten reports whether now, a later look at the record a runState read as was (its complete lines ending at the
// global offset off), is no longer that record with lines appended: another file (device or inode), shorter than what
// was read, or changed without growing (another mtime or ctime at the same size or less: bytes rewritten in place).
// Its lines are then read again from the start; only an append leaves the lines read before as they were.
//
// For a split record the same holds of the newest segment, and of the sealed prefix: fewer segments than were looked
// at, or a last sealed segment that is another file or another size, is a rewrite. A new segment is not: the segment
// that was the newest is now the last sealed one (or, when several were made between the looks, one of the sealed
// ones, which only a full read, record.broken, can tell) and it must be the same file and no shorter. A record that
// was one file and is segmented now (or the other way) is another record.
func rewritten(now, was ledgerID, off int64) bool {
	if now.segmented != was.segmented {
		return true
	}
	if !now.segmented {
		return rewrittenFile(now.fileID, was.fileID, off)
	}
	switch {
	case now.sealed < was.sealed:
		return true
	case now.sealed == was.sealed:
		if now.idx != was.idx || now.sealedBytes != was.sealedBytes || now.lastIdx != was.lastIdx || now.lastDev != was.lastDev ||
			now.lastIno != was.lastIno || now.lastSize != was.lastSize || now.lastMtime != was.lastMtime || now.lastCtime != was.lastCtime {
			return true
		}
		return rewrittenFile(now.fileID, was.fileID, off-now.sealedBytes)
	}
	return splitBroken(now, was)
}

// splitBroken is rewritten's rule for segments made since was (now.sealed > was.sealed): what was the newest segment is
// sealed now, the same file and no shorter, or, with several made, at least the bytes before it are.
func splitBroken(now, was ledgerID) bool {
	if now.sealed == was.sealed+1 && (now.lastDev != was.dev || now.lastIno != was.ino || now.lastSize < was.size) {
		return true
	}
	return now.sealedBytes < was.sealedBytes+was.size
}

// grewFrom reports whether now is the record of was with bytes added, and nothing else: the same file or the same
// segments, no shorter, whatever the stamps say (the read of one line at a known offset asks no more of it).
func grewFrom(now, was ledgerID) bool {
	if now.segmented != was.segmented {
		return false
	}
	if !now.segmented || now.sealed == was.sealed {
		return now.idx == was.idx && now.dev == was.dev && now.ino == was.ino && now.size >= was.size &&
			now.sealedBytes == was.sealedBytes && now.lastIno == was.lastIno && now.lastDev == was.lastDev && now.lastSize == was.lastSize &&
			now.lastMtime == was.lastMtime && now.lastCtime == was.lastCtime
	}
	return now.sealed > was.sealed && !splitBroken(now, was)
}

// segInfo is the os.FileInfo of one look at a split record: its size is the whole record's, its modification time the
// newest segment's, and its Sys the ledgerID, which idOf reads back.
type segInfo struct {
	name string
	id   ledgerID
	mod  time.Time
}

func (s segInfo) Name() string       { return s.name }
func (s segInfo) Size() int64        { return s.id.total() }
func (s segInfo) Mode() fs.FileMode  { return 0o600 }
func (s segInfo) ModTime() time.Time { return s.mod }
func (s segInfo) IsDir() bool        { return false }
func (s segInfo) Sys() any           { return s.id }

// lookLstatHook, set by tests alone, is told every lstat a look at a record makes.
var lookLstatHook func(path string)

// lookLstat is the lstat of one name a look makes.
func lookLstat(path string) (os.FileInfo, error) {
	if h := lookLstatHook; h != nil {
		h(path)
	}
	return os.Lstat(path)
}

func lstatSegment(dir string, index int) (os.FileInfo, error) {
	return lookLstat(filepath.Join(dir, ledger.SegmentName(index)))
}

// lookRecord is the cheap look at the record of run id under root that the listing and every poll make: no file is
// opened. A record that is one file costs one lstat, as it always did. When events.jsonl is not there the record may be
// split: hint is the ledgerID the run was last read with, and when it names a split record the look asks for the
// newest segment it knew, the segment after it (the next name, never a listing of the directory: a run of ten
// thousand segments costs the same as one of two) and the last sealed one, a constant number of lstat calls; a new
// segment is found by its name and the ones sealed since are counted as it goes. Without a hint, or when the hint no
// longer fits, the directory is listed once. The result is the lstat of events.jsonl, or a FileInfo whose Sys is the
// ledgerID (idOf), or the error that said there is no record (fs.ErrNotExist for events.jsonl) or that a segment is
// not a regular file.
func lookRecord(root, id string, hint ledgerID) (os.FileInfo, error) {
	fi, err := lookLstat(filepath.Join(root, id, ledger.EventsFile))
	if err == nil || !errors.Is(err, fs.ErrNotExist) {
		return fi, err
	}
	dir := filepath.Join(root, id)
	if hint.segmented {
		if info, ok := lookHinted(dir, hint); ok {
			return info, nil
		}
	}
	return lookListed(dir, err)
}

// lookHinted is lookRecord's look under hint; false when what it finds is not the record hint described, or is not
// plain, and the directory must be listed.
func lookHinted(dir string, hint ledgerID) (os.FileInfo, bool) {
	cur, err := lstatSegment(dir, hint.idx)
	if err != nil || !cur.Mode().IsRegular() {
		return nil, false
	}
	if c := fileIDOf(cur); c.dev != hint.dev || c.ino != hint.ino {
		return nil, false
	}
	id := ledgerID{segmented: true, sealed: hint.sealed, sealedBytes: hint.sealedBytes, lastIdx: hint.lastIdx,
		lastDev: hint.lastDev, lastIno: hint.lastIno, lastSize: hint.lastSize, lastMtime: hint.lastMtime, lastCtime: hint.lastCtime}
	if hint.sealed > 0 {
		last, err := lstatSegment(dir, hint.lastIdx)
		if err != nil || !last.Mode().IsRegular() {
			return nil, false
		}
		if l := fileIDOf(last); l.dev != hint.lastDev || l.ino != hint.lastIno || l.size != hint.lastSize || l.mtime != hint.lastMtime || l.ctime != hint.lastCtime {
			return nil, false
		}
	}
	idx := hint.idx
	for {
		next, err := lstatSegment(dir, idx+1)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			return nil, false
		}
		if !next.Mode().IsRegular() {
			return nil, false
		}
		c := fileIDOf(cur)
		id.sealed++
		id.sealedBytes += c.size
		id.lastIdx, id.lastDev, id.lastIno, id.lastSize, id.lastMtime, id.lastCtime = idx, c.dev, c.ino, c.size, c.mtime, c.ctime
		cur, idx = next, idx+1
	}
	id.fileID, id.idx = fileIDOf(cur), idx
	return segInfo{name: ledger.SegmentName(idx), id: id, mod: cur.ModTime()}, true
}

// dirStamp is a directory's identity and times, taken as they are (a coarse clock of a test is not applied): a name created in or
// removed from it moves its mtime and ctime.
type dirStamp struct {
	dev, ino     uint64
	mtime, ctime int64
}

func dirStampOf(fi os.FileInfo) dirStamp {
	d := dirStamp{mtime: fi.ModTime().UnixNano()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		d.dev, d.ino, d.ctime = uint64(st.Dev), st.Ino, st.Ctim.Nano() //nolint:unconvert // Dev's type differs between platforms
	}
	return d
}

// noSegments holds, per run directory that was listed and held no segment name (and no events.jsonl), the directory as it
// was: a run directory with no record, such as a launch that ended before its first line, is then looked at again by one lstat
// of the directory, not a listing, until a name is created or removed in it.
var noSegments sync.Map

// lookListed lists dir for segment files and looks at each: the record when there are any, else noRecord, the error that said
// events.jsonl is not there. A record that lost segment 000000 is listed all the same, and the read that follows says it is
// not whole (damaged), as the ledger's own readers do.
func lookListed(dir string, noRecord error) (os.FileInfo, error) {
	di, derr := lookLstat(dir)
	if derr == nil {
		if v, ok := noSegments.Load(dir); ok && v.(dirStamp) == dirStampOf(di) {
			return nil, noRecord
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, noRecord // a directory that cannot be listed shows no segment, as it shows no other name
	}
	var sealed []fileID
	var idxs []int
	var cur os.FileInfo
	idx := 0
	for _, e := range ents { // in name order, which is index order: exactly six digits
		i, ok := ledger.ParseSegmentName(e.Name())
		if !ok {
			continue
		}
		fi, err := lookLstat(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, damaged(dir, &os.PathError{Op: "lstat", Path: filepath.Join(dir, e.Name()), Err: errors.New("not a regular file")})
		}
		if cur != nil {
			sealed, idxs = append(sealed, fileIDOf(cur)), append(idxs, idx)
		}
		cur, idx = fi, i
	}
	if cur == nil {
		if derr == nil {
			noSegments.Store(dir, dirStampOf(di))
		}
		return nil, noRecord
	}
	return segInfo{name: ledger.SegmentName(idx), id: segmentedID(sealed, idx, idxs, cur), mod: cur.ModTime()}, nil
}

// firstSegmentName is segment 000000's name.
var firstSegmentName = ledger.SegmentName(0)

// segmentsDigest is a digest of the identity (device, inode, size, modification and change time) of every segment of the split
// record in dir, taken by name from 000000 on until a name is absent: one lstat per segment and one for the name after the last.
// A segment that is not a regular file, or a name that cannot be looked at, is an error.
func segmentsDigest(dir string) ([sha256.Size]byte, error) {
	h := sha256.New()
	var b [8 * 5]byte
	for i := 0; i < ledger.MaxSegments; i++ {
		fi, err := lstatSegment(dir, i)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return [sha256.Size]byte{}, err
		}
		if !fi.Mode().IsRegular() {
			return [sha256.Size]byte{}, errRecordNotRegular
		}
		c := fileIDOf(fi)
		for k, v := range [5]uint64{c.dev, c.ino, uint64(c.size), uint64(c.mtime), uint64(c.ctime)} {
			binary.LittleEndian.PutUint64(b[k*8:], v)
		}
		_, _ = h.Write(b[:])
	}
	var d [sha256.Size]byte
	copy(d[:], h.Sum(nil))
	return d, nil
}

// recordOpenFlags are what opening a record file adds to O_RDONLY: no link followed, and a FIFO planted under the name
// does not block the open.
const recordOpenFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

var (
	errRecordNotRegular = errors.New("events file is not a regular file")
	// errSegmentMissing is a split record with a hole: a segment between the first and the newest is not there.
	errSegmentMissing = errors.New("the record has a segment missing")
	errRecordChanged  = errors.New("the record changed while it was opened")
	// errSegmentJoined is a sealed segment that does not end in a newline: its last line would run into the next one.
	errSegmentJoined = errors.New("a segment does not end in a newline")
)

// recordReadHook, set by tests alone, is told every read the read model makes of a record: the run directory, the
// global offset and the number of bytes it got.
var recordReadHook func(dir string, off int64, n int)

// recordFile is a run's record opened for reading: one file, or a Stream over its segments, read at global offsets.
// It is not safe for concurrent use by itself (the one-file layout is, the Stream locks itself): every operation opens
// its own and closes it, and the runState's read, which owns the run while it reads (runState.reading), is the only
// one that holds one across calls.
type recordFile struct {
	dir    string
	f      *os.File
	stream *ledger.Stream
	// id is the record as it was when opened; segs the listing a split record was opened on, the newest segment's size
	// as of id.
	id   ledgerID
	segs []ledger.Segment
	// keep is set on a record whose Stream a runState keeps between reads (runState.stream): Close leaves it open.
	keep bool
}

// ReadAt reads from the joined record at the global offset off.
func (r *recordFile) ReadAt(p []byte, off int64) (int, error) {
	var n int
	var err error
	if r.stream != nil {
		n, err = r.stream.ReadAt(p, off)
	} else {
		n, err = r.f.ReadAt(p, off)
	}
	if h := recordReadHook; h != nil {
		h(r.dir, off, n)
	}
	return n, err
}

// ErrRecordChanged is what a read made for a page says when the record on disk is no longer the one the page was built from: a
// download, a line's explanation or a line must not hand out bytes the page never showed, and the page reloads into whatever
// the record is now, a finding included.
var ErrRecordChanged = errors.New("the record changed since this page was built: reload")

// changedSince reports whether r is not the record a page was built from, whose ledgerID and sealed segments are file and
// sealed: the record rewritten (rewritten: another file, shorter, or changed in place, whatever mtime it was given back), or a
// sealed segment of a split one that is another file or changed (broken). A record that only grew is the same record. A page
// of a run the store never read (the zero ledgerID) has nothing to compare.
func (r *recordFile) changedSince(file ledgerID, sealed []fileID) bool {
	if file.ino == 0 && !file.segmented {
		return false
	}
	return rewritten(r.id, file, file.total()) || r.broken(file, sealed)
}

// knownOneFile reports whether known is this record's file, already found to be a record that is one file.
func (r *recordFile) knownOneFile(known ledgerID) bool {
	return r.stream == nil && !known.segmented && known.ino != 0 && known.dev == r.id.dev && known.ino == r.id.ino
}

// strayProbes counts the looks for a stray segment (tests read it: a known one-file run makes none).
var strayProbes atomic.Int64

// streamOpens counts the full openings of a split record (a listing of the run directory and one lstat per segment).
var streamOpens atomic.Int64

// look is a new look at the record as it is now, for a reader that wants to know it did not change under a read: the
// open file's fstat for one file, the cheap look (lookRecord, from the ledgerID it was opened with) for segments.
func (r *recordFile) look() (ledgerID, error) {
	if r.stream == nil {
		fi, err := r.f.Stat()
		if err != nil {
			return ledgerID{}, err
		}
		return idOf(fi), nil
	}
	fi, err := lookRecord(filepath.Dir(r.dir), filepath.Base(r.dir), r.id)
	if err != nil {
		return ledgerID{}, err
	}
	return idOf(fi), nil
}

// Close releases the record's descriptors, except a Stream the run's cache entry keeps between reads (keep).
func (r *recordFile) Close() error {
	if r.keep {
		return nil
	}
	if r.stream != nil {
		return r.stream.Close()
	}
	return r.f.Close()
}

// openRecord opens the record of run directory dir read-only: events.jsonl, or, when that is not there, the segments.
// The errors are the one an open of events.jsonl would give (fs.ErrNotExist when there is no record), errRecordNotRegular,
// ledger.ErrMixedLayout for events.jsonl beside segment files (the record was replaced), errSegmentMissing and
// errRecordChanged. A record that is one file also looks for a stray segment (stray), unless known, the ledgerID the run
// was last read with, says this very file was already found to be a record that is one file.
func openRecord(dir string, known ledgerID) (*recordFile, error) {
	return openRecordAt(filepath.Join(dir, ledger.EventsFile), known, false)
}

// openRecordAt is openRecord for the record whose events file is named path (the read model's own name for it, which is
// always events.jsonl in a run directory): its segments, when it is not there, are looked for beside it.
func openRecordAt(path string, known ledgerID, full bool) (*recordFile, error) {
	rec, err := openRecordBare(path)
	if err != nil {
		return nil, err
	}
	if err := rec.stray(full, known); err != nil {
		_ = rec.Close()
		return nil, err
	}
	return rec, nil
}

// openRecordBare is openRecordAt without its look for a segment beside events.jsonl (stray), for a reader that may not
// need the record at all once it is open (a racy look that finds the same tail) and asks for it after.
func openRecordBare(path string) (*recordFile, error) {
	dir := filepath.Dir(path)
	f, err := os.OpenFile(path, os.O_RDONLY|recordOpenFlags, 0)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return openSegments(dir)
		}
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, errRecordNotRegular
	}
	return &recordFile{dir: dir, f: f, id: idOf(fi)}, nil
}

// stray is the finding that a record that is one file has a segment beside it: ledger.ErrMixedLayout, the record replaced.
// The whole directory is looked at when full (a read from the start), segment 000000 by name otherwise, one lstat. Nothing
// is looked at for a file that known, the ledgerID the run was last read with, names by device and inode: the layout of a
// run is remembered with its file and asked again only when the file is another one.
func (r *recordFile) stray(full bool, known ledgerID) error {
	if r.stream != nil || r.knownOneFile(known) {
		return nil
	}
	strayProbes.Add(1)
	if !straySegment(r.dir, full) {
		return nil
	}
	return damaged(r.dir, fmt.Errorf("%w: %s", ledger.ErrMixedLayout, r.dir))
}

// straySegment reports whether a segment file sits beside events.jsonl: any when full, else the first by its name.
func straySegment(dir string, full bool) bool {
	if !full {
		var st syscall.Stat_t // not a look: a read's own probe, one lstat of segment 000000 by name
		return syscall.Lstat(dir+"/"+firstSegmentName, &st) == nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return false // as the ledger's readers: a directory that cannot be listed is read by name
	}
	defer func() { _ = d.Close() }()
	names, _ := d.Readdirnames(-1)
	for _, n := range names {
		if _, ok := ledger.ParseSegmentName(n); ok {
			return true
		}
	}
	return false
}

// openSegments opens dir's split record, whose events.jsonl is not there: a listing of the run directory and one lstat per
// segment (ledger.OpenStream).
func openSegments(dir string) (*recordFile, error) {
	s, err := ledger.OpenStream(dir)
	if err != nil {
		return nil, err
	}
	streamOpens.Add(1)
	if s.Layout() != ledger.LayoutSegmented {
		_ = s.Close()
		return nil, errRecordChanged
	}
	rec, err := recordOfStream(dir, s)
	if err != nil {
		_ = s.Close()
		return nil, err
	}
	return rec, nil
}

// recordOfStream is the record s reads, as it lists now: every segment from 000000 on with none missing, the newest looked
// at for its stamps and the ledgerID made of both.
func recordOfStream(dir string, s *ledger.Stream) (*recordFile, error) {
	segs, err := s.Segments()
	if err != nil {
		return nil, err
	}
	for i, g := range segs {
		if g.Index != i {
			return nil, damaged(dir, fmt.Errorf("%w: %s is not there, the next one is %s", errSegmentMissing, ledger.SegmentName(i), g.Name))
		}
	}
	newest := segs[len(segs)-1]
	fi, err := lookLstat(filepath.Join(dir, newest.Name))
	if err != nil {
		return nil, err
	}
	if c := fileIDOf(fi); c.dev != newest.Dev || c.ino != newest.Ino {
		return nil, errRecordChanged
	}
	sealed := make([]fileID, len(segs)-1)
	idxs := make([]int, len(segs)-1)
	for i, g := range segs[:len(segs)-1] {
		sealed[i], idxs[i] = sigOf(g), g.Index
	}
	segs[len(segs)-1].Size = fi.Size()
	return &recordFile{dir: dir, stream: s, id: segmentedID(sealed, newest.Index, idxs, fi), segs: segs}, nil
}

// resumeStream is the record of a run whose Stream the cache entry kept from its last read: the Stream is asked for the
// segments made since (Refresh: one fstat and one fstatat of the next name, never a listing), and the record is what it
// holds now. False when the directory no longer looks as it did (events.jsonl is there, the newest segment is another file),
// and the caller opens the record whole.
func resumeStream(dir string, s *ledger.Stream) (*recordFile, bool) {
	if _, err := lookLstat(filepath.Join(dir, ledger.EventsFile)); err == nil || !errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if _, err := s.Refresh(); err != nil {
		return nil, false
	}
	rec, err := recordOfStream(dir, s)
	if err != nil {
		return nil, false
	}
	rec.keep = true
	return rec, true
}

// sigOf is a listed segment's identity as the read model keeps it: device, inode, size, modification time and change time
// (coarse stamps of a test included). A sealed segment is never written again, so any of the five differing is a rewrite;
// the change time is the one no program can put back, which an in-place rewrite at the same size, inode and mtime still moves.
func sigOf(g ledger.Segment) fileID {
	id := fileID{dev: g.Dev, ino: g.Ino, size: g.Size, mtime: g.ModTime.UnixNano(), ctime: g.Ctime.UnixNano()}
	if coarseStamps != nil {
		id = coarseStamps(id)
	}
	return id
}

// extendSealed is the identity of each of r's sealed segments (sigOf), which a runState keeps from one read to the next:
// a sealed segment is never written again, so any of them differing is a rewrite. prev is what the last read of this same
// Stream kept (its sealed segments are the first of these: nothing is listed again), and only the segments sealed since are added.
func (r *recordFile) extendSealed(prev []fileID) []fileID {
	if r.stream == nil {
		return nil
	}
	n := len(r.segs) - 1
	if len(prev) > n {
		prev = nil
	}
	out := prev
	for _, g := range r.segs[len(prev):n] {
		out = append(out, sigOf(g))
	}
	return out
}

// broken reports whether the split record r is not the record was described (with sealed, the segments it had sealed) with
// segments added. The look keeps only the last sealed segment in the ledgerID (rewritten); a read has the listing of every
// segment, so each one sealed at the last read must be the same file still, and the segment that was the newest then,
// sealed now, the same file and no shorter.
func (r *recordFile) broken(was ledgerID, sealed []fileID) bool {
	if !r.id.segmented || !was.segmented {
		return false
	}
	if len(sealed) > len(r.segs)-1 {
		return true
	}
	for i, w := range sealed {
		if sigOf(r.segs[i]) != w {
			return true
		}
	}
	if r.id.sealed > was.sealed {
		g := r.segs[was.sealed]
		return g.Dev != was.dev || g.Ino != was.ino || g.Size < was.size
	}
	return false
}

// joins is where the sealed segments of a split record end, as global offsets, for a reader that takes lines in order: a
// line that spans one of them ran from a segment that does not end in a newline into the next segment's first line.
type joins struct {
	ends  []int64
	names []string
	next  int
}

// joins is the ends of r's sealed segments that hold bytes and have a later segment holding bytes (a sealed segment
// whose lines are all complete ends there too, where no line spans it).
func (r *recordFile) joins() *joins {
	if r.stream == nil {
		return nil
	}
	j := &joins{}
	var start int64
	for i, g := range r.segs[:len(r.segs)-1] {
		start += g.Size
		if g.Size > 0 && i+1 < len(r.segs) {
			j.ends, j.names = append(j.ends, start), append(j.names, g.Name)
		}
	}
	return j
}

// crosses reports the segment whose end lies strictly inside the line that starts at the global offset at and is size
// bytes long. Lines are asked in order.
func (j *joins) crosses(at, size int64) (string, bool) {
	if j == nil {
		return "", false
	}
	for j.next < len(j.ends) && j.ends[j.next] <= at {
		j.next++
	}
	if j.next < len(j.ends) && j.ends[j.next] < at+size {
		return j.names[j.next], true
	}
	return "", false
}

// errJoined is the finding for a line that runs from the segment name into the next one.
func errJoined(dir, name string) error {
	return damaged(dir, fmt.Errorf("%w: %s ends inside a line, which runs on into the next segment", errSegmentJoined, name))
}

// damaged is the finding the ledger's own readers give for the record of dir when its names show lines are not there or the
// layout cannot be trusted (ledger.ErrNotWhole, which is also ErrCorruptLedger): a segment missing, one without its final
// newline while another follows, events.jsonl beside segments, a segment that is no regular file. The dashboard shows the same
// words as `tego events` for the same folder, never a finding of its own beside it. fallback is returned when the ledger finds
// nothing to say (the record changed meanwhile).
func damaged(dir string, fallback error) error {
	r, err := ledger.OpenReader(dir)
	if err != nil {
		if errors.Is(err, ledger.ErrNotWhole) {
			return err
		}
		return fallback
	}
	defer func() { _ = r.Close() }()
	for _, lerr := range r.Lines() {
		if errors.Is(lerr, ledger.ErrNotWhole) {
			return lerr
		}
		break // the first line is enough: the finding is of the record's names, before any line
	}
	return fallback
}

// checkJoins reports a sealed segment that does not end in a newline while a later segment holds bytes: read as one
// file its last line would run into the next segment's first. Only the segments with bytes at or after the global offset
// off are looked at (what lies before was taken whole, with its newline).
func (r *recordFile) checkJoins(off int64) error {
	if r.stream == nil {
		return nil
	}
	lastNon := -1
	for i, g := range r.segs {
		if g.Size > 0 {
			lastNon = i
		}
	}
	var start int64
	for i, g := range r.segs {
		end := start + g.Size
		if g.Size > 0 && i < lastNon && end > off {
			var b [1]byte
			if _, err := r.ReadAt(b[:], end-1); err != nil {
				return fmt.Errorf("read the end of %s: %w", g.Name, err)
			}
			if b[0] != '\n' {
				return damaged(r.dir, fmt.Errorf("%w: %s ends inside a line, which runs into %s", errSegmentJoined, g.Name, r.segs[i+1].Name))
			}
		}
		start = end
	}
	return nil
}

// recordReadError is err as the page words a failure to read a record: the ledger's own findings (ErrNotWhole) as they are, so
// that the dashboard and `tego events` say the same of the same folder.
func recordReadError(err error) error { return err }

var _ io.ReaderAt = (*recordFile)(nil)
