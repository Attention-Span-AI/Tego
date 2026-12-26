// SPDX-License-Identifier: AGPL-3.0-only

package guide

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/record"
	"github.com/attention-span-ai/tego/pkg/spec/record/chaincheck"
)

const (
	maxAgentChecks      = 32
	maxAgentCheckBytes  = 32 << 20
	maxAgentRecordBytes = 8 << 20
	maxSnapshotCache    = 256
	maxAgentAnchorBytes = 4 << 20
)

// recordStamp includes ctime as well as inode identity, size and mtime. The
// content digest below also prevents a cached verdict surviving an mmap edit.
// A record split into segments has no one file to stamp: Segments is how many it
// holds and Fold a digest of every segment's name and stamp in order (the fields
// of the one-file stamp stay zero).
type recordStamp struct {
	Dev, Ino     uint64
	Size         int64
	Mtime, Ctime syscall.Timespec
	Segments     int
	Fold         [32]byte
}

func stamp(info os.FileInfo) recordStamp {
	s, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return recordStamp{}
	}
	return recordStamp{Dev: uint64(s.Dev), Ino: s.Ino, Size: s.Size, Mtime: s.Mtim, Ctime: s.Ctim}
}
func pathStamp(path string) (recordStamp, error) {
	i, err := os.Lstat(path)
	if err != nil {
		return recordStamp{}, err
	}
	if !i.Mode().IsRegular() {
		return recordStamp{}, errors.New("record is not a regular file")
	}
	return stamp(i), nil
}

// recordStampOf is the stamp of the record of the run directory dir now: the one file's, as pathStamp gives it, for a
// record that is one file, and for a split one the fold of its segments' stamps. A directory with no record is
// fs.ErrNotExist, as a missing file was.
func recordStampOf(dir string) (recordStamp, error) {
	layout, segs, err := ledger.RecordFiles(dir)
	if err != nil {
		return recordStamp{}, err
	}
	switch layout {
	case ledger.LayoutNone:
		return recordStamp{}, &fs.PathError{Op: "lstat", Path: dir, Err: fs.ErrNotExist}
	case ledger.LayoutMixed:
		return recordStamp{}, ledger.ErrMixedLayout
	case ledger.LayoutOneFile:
		return pathStamp(filepath.Join(dir, segs[0].Name))
	case ledger.LayoutSegmented:
	}
	names := make([]string, len(segs))
	stamps := make([]recordStamp, len(segs))
	for i, seg := range segs {
		s, err := pathStamp(filepath.Join(dir, seg.Name))
		if err != nil {
			return recordStamp{}, err
		}
		names[i], stamps[i] = seg.Name, s
	}
	return foldStamps(names, stamps), nil
}

// foldStamps is the stamp of a split record: the segments' names and stamps (device, inode, size, mtime, ctime) in index
// order, folded.
func foldStamps(names []string, stamps []recordStamp) recordStamp {
	h := sha256.New()
	for i, s := range stamps {
		_, _ = fmt.Fprintf(h, "%s %d %d %d %d.%d %d.%d\n", names[i], s.Dev, s.Ino, s.Size, s.Mtime.Sec, s.Mtime.Nsec, s.Ctime.Sec, s.Ctime.Nsec)
	}
	out := recordStamp{Segments: len(stamps)}
	copy(out.Fold[:], h.Sum(nil))
	return out
}

// stampOfOpen is the stamp of the record st holds open: fstat of the file for a record that is one file, so that what is
// stamped is what is read, and for a split one the stamp of the segments the Stream itself lists.
func stampOfOpen(st *ledger.Stream, dir string) (recordStamp, error) {
	if st.Layout() == ledger.LayoutOneFile {
		info, err := st.Stat()
		if err != nil {
			return recordStamp{}, err
		}
		return stamp(info), nil
	}
	// A split record is stamped from the Stream's own list of segments: each name's stamp now (size and ctime, which a
	// listing does not carry) must be of the device and inode the Stream holds, else the record is not the one it opened.
	segs, err := st.Segments()
	if err != nil {
		return recordStamp{}, err
	}
	names := make([]string, len(segs))
	stamps := make([]recordStamp, len(segs))
	for i, seg := range segs {
		s, err := pathStamp(filepath.Join(dir, seg.Name))
		if err != nil {
			return recordStamp{}, err
		}
		if s.Dev != seg.Dev || s.Ino != seg.Ino {
			return recordStamp{}, errors.New("record is not the file that was opened")
		}
		names[i], stamps[i] = seg.Name, s
	}
	return foldStamps(names, stamps), nil
}

type snapshotKey struct {
	Path, Anchor, Head string
	File               recordStamp
	Content            [32]byte
}
type snapshotValue struct {
	ended   bool
	verdict verdict
	at      time.Time
}

// Setup and the dashboard share this bounded record-verification cache. A hit
// still requires a pinned read and the current anchor head, never just a run id.
var snapshots = struct {
	sync.Mutex
	entries map[snapshotKey]snapshotValue
}{entries: make(map[snapshotKey]snapshotValue)}

// checkSnapshot verifies the record of run r from one read of its bytes and says what it found. The verdict, the
// run's state and its start are all derived from that one immutable byte slice: no path is reopened to get displayed
// fields after these bytes have passed their check. Anything that stops the check is an unknown verdict that says why.
func (f *facts) checkSnapshot(r *run) verdict {
	unknown := func(why string) verdict { return verdict{err: errors.New(why)} }
	if err := f.ctx.Err(); err != nil {
		return unknown("not checked yet: verification time budget ended")
	}
	if f.in.Anchor == "" {
		return unknown("the chain anchor could not be named")
	}
	if f.agentChecks >= maxAgentChecks || f.agentBytes >= maxAgentCheckBytes {
		return unknown("not checked yet: page verification budget reached")
	}
	f.agentChecks++
	snap, why := f.readSnapshot(r)
	if snap == nil {
		return unknown(why)
	}
	defer func() { _ = snap.file.Close() }()
	f.readAgentAnchor()
	if f.anchorErr != nil {
		return unknown("the chain anchor could not be read: " + errText(f.anchorErr))
	}
	ah := f.anchorHeads[r.id]
	if ah.Err != nil {
		return unknown("the chain anchor could not be read: " + errText(ah.Err))
	}
	v, ended, why := f.chainVerdict(r, snap, ah)
	if why != "" {
		return unknown(why)
	}
	after, err := stampOfOpen(snap.file, r.dir)
	if err != nil || after != snap.before {
		return unknown("record changed during verification; refresh and check it again")
	}
	named, err := recordStampOf(r.dir)
	if err != nil || named != snap.before {
		return unknown("record changed during verification; refresh and check it again")
	}
	if err := f.ctx.Err(); err != nil {
		return unknown("not checked yet: verification time budget ended")
	}
	if v.v == ledger.Verified {
		event, e := record.Decode(snap.data[:snap.end])
		if e != nil {
			return unknown("checked run start could not be read")
		}
		var start record.RunStartPayload
		if e := event.DecodePayload(&start); e != nil {
			return unknown(fmt.Sprintf("checked run start could not be read: %v", e))
		}
		r.start, r.started = start, event.TS
		// The ended status comes from the same checked bytes, never the old tail.
		if ended {
			r.state = ledger.StateEnded
		} else {
			r.state = ledger.StateRunning
		}
	}
	return v
}

// snapshotRead is one read of a record: the open stream, its stamp before the read, the bytes and where the first
// line ends.
type snapshotRead struct {
	file   *ledger.Stream
	before recordStamp
	names  []chaincheck.NameFact // nil for a record that is one file
	data   []byte
	end    int
}

// readSnapshot opens the record of r and reads it whole, within the page's byte budget, when it is still the record
// discovery saw. A nil read says why not.
func (f *facts) readSnapshot(r *run) (snap *snapshotRead, why string) {
	file, err := ledger.OpenStream(r.dir)
	if err != nil {
		return nil, "record could not be opened for checking"
	}
	defer func() {
		if snap == nil {
			_ = file.Close()
		}
	}()
	before, err := stampOfOpen(file, r.dir)
	if err != nil {
		return nil, "record identity could not be checked"
	}
	if before != r.stamp {
		return nil, "record changed between discovery and verification; refresh and check it again"
	}
	size, err := file.Size()
	if err != nil {
		return nil, "record identity could not be checked"
	}
	if size > maxAgentRecordBytes || size > int64(maxAgentCheckBytes-f.agentBytes) {
		return nil, "not checked yet: record exceeds page verification byte budget; use tego events " + r.id + " --verify"
	}
	names, err := file.NameFacts()
	if err != nil {
		return nil, "record could not be read within the verification byte budget"
	}
	data, err := io.ReadAll(io.NewSectionReader(file, 0, size))
	f.agentBytes += len(data)
	if err != nil || int64(len(data)) != size {
		return nil, "record could not be read within the verification byte budget"
	}
	end := bytes.IndexByte(data, '\n')
	if end < 0 {
		end = len(data)
	}
	if sha256.Sum256(data[:end]) != r.first {
		return nil, "record changed between discovery and verification; refresh and check it again"
	}
	return &snapshotRead{file: file, before: before, names: names, data: data, end: end}, ""
}

// chainVerdict is the verdict on the chain in snap, and whether the run ended: a verified one from the cache when the
// same bytes were checked in the last 15 seconds against the same anchor head, otherwise by walking the chain. A
// non-empty why is a run the page cannot call checked.
func (f *facts) chainVerdict(r *run, snap *snapshotRead, ah chaincheck.AnchorHead) (v verdict, ended bool, why string) {
	key := snapshotKey{r.dir, f.in.Anchor, ah.Head, snap.before, sha256.Sum256(snap.data)}
	snapshots.Lock()
	cached, hit := snapshots.entries[key]
	snapshots.Unlock()
	if hit && time.Since(cached.at) <= 15*time.Second {
		return cached.verdict, cached.ended, ""
	}
	w := chaincheck.NewWalk(r.id, true)
	why, verr := f.walkChain(w, snap)
	if why != "" {
		return verdict{}, false, why
	}
	if verr == nil {
		verr = w.Finish()
	}
	if verr == nil {
		next, e := w.Anchor(chaincheck.AnchorHead{Head: ah.Head, OK: ah.OK}, true)
		verr = e
		if next == chaincheck.AnchorAwait {
			return verdict{}, false, "the ended run has no chain anchor; refresh if it just ended, otherwise inspect tego events " + r.id + " --verify"
		}
	}
	v = verdict{v: ledger.VerdictOf(w.Report(), verr), err: verr}
	ended = w.Report().Ended
	// An unanchored live chain is not checked evidence for inventory ticks.
	if v.v == ledger.Verified && !w.Report().Anchored {
		return verdict{}, false, "the run has no chain anchor yet; check it again after it ends"
	}
	if v.v == ledger.Verified {
		snapshots.Lock()
		if len(snapshots.entries) >= maxSnapshotCache {
			clear(snapshots.entries)
		}
		snapshots.entries[key] = snapshotValue{ended: ended, verdict: v, at: time.Now()}
		snapshots.Unlock()
	}
	return v, ended, ""
}

// walkChain feeds the record's lines to w and returns the first error the walk found. A split record is its joined
// bytes plus the naming rules (CHAIN.md §1a), which the walk reports where the bytes reach them. A non-empty why is
// the time budget ending.
func (f *facts) walkChain(w *chaincheck.Walk, snap *snapshotRead) (why string, verr error) {
	if snap.names != nil {
		naming, nerr := chaincheck.CheckNames(snap.names)
		if nerr != nil {
			return "", nerr
		}
		w.UseNaming(naming)
	}
	for line, scanErr := range chaincheck.ScanLines(bytes.NewReader(snap.data)) {
		if err := f.ctx.Err(); err != nil {
			return "not checked yet: verification time budget ended", nil
		}
		stop, e := w.Step(line, scanErr)
		if e != nil {
			return "", e
		}
		if stop {
			break
		}
	}
	return "", nil
}

// checkAgents spends at most the remaining page budget; every skipped record
// remains visible as recorded, not checked. Existing guide checks are reused.
func (f *facts) checkAgents() {
	if f.runs == nil {
		return
	}
	for _, r := range f.runs.all {
		if _, ok := f.verdicts[r.id]; ok {
			continue
		}
		if f.agentChecks >= maxAgentChecks || f.agentBytes >= maxAgentCheckBytes || f.ctx.Err() != nil {
			break
		}
		f.verify(r)
	}
}

// readAgentAnchor takes one bounded anchor snapshot for the whole load rather
// than scanning an ever-growing chain.log again for every run or cache hit.
func (f *facts) readAgentAnchor() {
	if f.anchorRead {
		return
	}
	f.anchorRead = true
	file, err := ledger.OpenAnchorReader(f.in.Anchor)
	if err != nil {
		f.anchorErr = err
		return
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		f.anchorErr = err
		return
	}
	if info.Size() > maxAgentAnchorBytes {
		f.anchorErr = errors.New("anchor exceeds the 4 MiB page budget; use tego events with --verify")
		return
	}
	data, err := io.ReadAll(io.LimitReader(file, info.Size()))
	if err != nil || int64(len(data)) != info.Size() {
		f.anchorErr = errors.New("anchor could not be read within the page budget")
		return
	}
	after, err := file.Stat()
	named, nerr := pathStamp(f.in.Anchor)
	if err != nil || nerr != nil || stamp(info) != stamp(after) || stamp(info) != named {
		f.anchorErr = errors.New("anchor changed during checking; refresh and check again")
		return
	}
	if err := f.ctx.Err(); err != nil {
		f.anchorErr = err
		return
	}
	ids := make([]string, 0, len(f.runs.all))
	for _, r := range f.runs.all {
		ids = append(ids, r.id)
	}
	f.anchorHeads = chaincheck.AnchorHeads(bytes.NewReader(data), ids)
}
