// SPDX-License-Identifier: AGPL-3.0-only

package ledger

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"runtime"
	"sync"
	"time"
)

// EarlyPass is a pass over a record that starts while the record is still written: at the end of the file it waits for
// more until WriterDone, so that when the run ends only its last lines are left to read (`tego run`'s end summary). The
// pass itself is the ordinary one (Lines and what reads through it, Bind and VerifyAlong with it): only where its bytes
// come from differs, so it gives what a pass over the finished record gives.
//
// What it read early proves nothing about the file later, so its result stands only for a record Unchanged vouches for:
// the pass keeps a digest of the bytes it read, and Unchanged reads the files again, raw, and compares.
//
// It reads what the Writer has written and shares no lock with it: a pass that is slow, stopped or never read costs the
// Writer nothing.
type EarlyPass struct {
	ctx     context.Context
	src     *Stream
	done    chan struct{}
	endOnce sync.Once
	// What the pass read, the pass's own until it ends.
	sum   hash.Hash
	size  int64
	whole bool // the pass found the end of the record after WriterDone
}

// earlyPassEvery is how long an EarlyPass waits at the end of the record before it looks for more. It looks in batches
// and is not woken for each line, which would cost a busy run a switch per line for an answer nobody waits for. Tests
// shorten it.
var earlyPassEvery = time.Second

// ReadEarly makes the next pass of Lines over r, and only that pass, an EarlyPass. ctx ends its wait: the pass then
// ends with ctx's error.
func (r *Reader) ReadEarly(ctx context.Context) *EarlyPass {
	p := &EarlyPass{ctx: ctx, src: r.src, done: make(chan struct{}), sum: sha256.New()}
	r.early = p
	return p
}

// passSource is what the pass starting now reads: the record as it is, or the EarlyPass ReadEarly attached, which it
// detaches.
func (r *Reader) passSource() io.ReaderAt {
	if p := r.early; p != nil {
		r.early = nil
		return p
	}
	return r.src
}

// WriterDone says the record will not grow any more: the pass reads what is left and ends.
func (p *EarlyPass) WriterDone() { p.endOnce.Do(func() { close(p.done) }) }

// ReadAt is the source of the pass, which reads it in order from 0. It returns the bytes there are, fewer than asked
// for without an error when the record holds no more yet, and io.EOF only once WriterDone was called before the read
// that found the end.
func (p *EarlyPass) ReadAt(b []byte, off int64) (int, error) {
	// One read is a buffer of lines, the longest this pass keeps a processor. On a machine with one, a refusal the
	// supervisor must answer goes first.
	runtime.Gosched()
	if off != p.size {
		return 0, fmt.Errorf("an early pass reads in order: offset %d after %d bytes", off, p.size)
	}
	for {
		last := false
		select {
		case <-p.done:
			last = true
		default:
		}
		n, err := p.src.ReadAt(b, off)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		if n > 0 {
			p.sum.Write(b[:n]) // a hash.Hash's Write never fails
			p.size += int64(n)
			return n, nil
		}
		if more, err := p.src.Refresh(); err != nil {
			return 0, err
		} else if more {
			continue // a split run's next segment
		}
		if last {
			p.whole = true
			return 0, io.EOF
		}
		select {
		case <-p.done:
		case <-time.After(earlyPassEvery):
		case <-p.ctx.Done():
			return 0, p.ctx.Err()
		}
	}
}

// Unchanged reports whether the record now opens is, byte for byte and in the same files, what the pass read: a raw read
// of the whole record and one digest. now is a Reader opened after the run ended, never the pass's own, so a file put
// in place of another under its name is seen. False says nothing about why: the caller reads the record as it is now.
// Call it when the pass has ended.
func (p *EarlyPass) Unchanged(ctx context.Context, now *Reader) bool {
	if !p.whole || now.refreshWhole() != nil || now.src.Layout() != p.src.Layout() {
		return false
	}
	was, err := p.src.Segments()
	if err != nil {
		return false
	}
	if is, err := now.src.Segments(); err != nil || len(is) != len(was) {
		return false
	}
	sum := sha256.New()
	buf := make([]byte, 1<<20)
	for off := int64(0); ctx.Err() == nil; {
		n, err := now.src.ReadAt(buf, off)
		sum.Write(buf[:n])
		off += int64(n)
		if errors.Is(err, io.EOF) {
			return off == p.size && [sha256.Size]byte(sum.Sum(nil)) == [sha256.Size]byte(p.sum.Sum(nil))
		}
		if err != nil || off > p.size {
			return false
		}
	}
	return false
}
