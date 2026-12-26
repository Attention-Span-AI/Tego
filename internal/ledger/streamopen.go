// SPDX-License-Identifier: AGPL-3.0-only

package ledger

// Stream is the record the Reader reads: its layout, and for a split run the segments it has read so far (after a pass
// over the lines, every segment the pass read). It is the Reader's own: a caller reads through it and never closes it,
// since the Reader's Close does.
func (r *Reader) Stream() *Stream { return r.src }

// CheckWhole is what the readers that hand out lines say of the record first: ErrNotWhole (which is also
// ErrCorruptLedger) for a split record whose names show that lines are not there (a segment missing, a segment without its
// final newline while another follows, CHAIN.md §1a), after the Reader has looked for the segments written since it
// opened. A record kept in one file is always whole. A caller that hands out the record's bytes, not its lines, asks it
// before it prints one.
func (r *Reader) CheckWhole() error { return r.refreshWhole() }
