// SPDX-License-Identifier: AGPL-3.0-only

package chaincheck

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The names of a segmented run directory (CHAIN.md §1a). A run that is split has no events.jsonl: its record is the
// files events.000000.jsonl, events.000001.jsonl, ... joined in name order.
const (
	// OneFileName is the name of the one-file layout's record, the only layout any run writes today.
	OneFileName = "events.jsonl"
	// SegmentDigits is the width of a segment's index: exactly six digits, so a name is never read two ways.
	SegmentDigits = 6
	// MaxSegments is how many segments a run directory may hold: the indexes 0 to 999999.
	MaxSegments = 1_000_000

	segmentPrefix = "events."
	segmentSuffix = ".jsonl"
)

// SegmentName is the name of segment i, "events.000000.jsonl" for 0. An index outside 0 to MaxSegments-1 has no name
// and gets "".
func SegmentName(i int) string {
	if i < 0 || i >= MaxSegments {
		return ""
	}
	s := strconv.Itoa(i)
	return segmentPrefix + strings.Repeat("0", SegmentDigits-len(s)) + s + segmentSuffix
}

// ParseSegmentName is the index a segment name carries: ok only for "events.", six ASCII digits and ".jsonl". Every
// other name, "events.1.jsonl" and "events.0000001.jsonl" included, is no segment.
func ParseSegmentName(name string) (index int, ok bool) {
	rest, found := strings.CutPrefix(name, segmentPrefix)
	if !found {
		return 0, false
	}
	digits, found := strings.CutSuffix(rest, segmentSuffix)
	if !found || len(digits) != SegmentDigits {
		return 0, false
	}
	for i := range len(digits) {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return n, true
}

// File is one segment of a run directory as Input.Files holds it.
type File struct {
	Name string
	Data []byte
	// NotRegular says the name is a link, a FIFO, a directory or any other file the writer did not make.
	NotRegular bool
}

// NameFact is what the naming rules read about one entry of a run directory: its name, its size, whether its last
// byte is a newline (read only when Size is above 0), and whether it is a regular file.
type NameFact struct {
	Name          string
	Size          int64
	EndsInNewline bool
	NotRegular    bool
}

// ErrNotRegular is a record file that is not the regular file the writer made.
var ErrNotRegular = errors.New("chaincheck: not a regular file")

// Naming is what CheckNames found about the segment names that only the bytes can place: where, in the joined
// bytes, a segment is missing and where a segment's last line runs into the next one. Walk.UseNaming gives it to the
// walk. The zero Naming finds nothing.
type Naming struct {
	hole     bool
	holeAt   int64
	holeMsg  string
	fused    bool
	fusedAt  int64
	fusedMsg string
}

// LayoutReplaced is the check of a run directory that holds events.jsonl beside segment files: a finding whatever the
// anchor says (ErrLedgerReplaced), for a ledger that is neither layout.
func LayoutReplaced(dirName string) (Report, error) {
	return Report{Run: dirName}, fmt.Errorf("%w: %w", ErrUnverified, coded(ErrLedgerReplaced,
		errors.New("the run directory holds events.jsonl and segment files (events.NNNNNN.jsonl): it is one layout or the other")))
}

// CheckNames applies the naming rules of CHAIN.md §1a to the entries of a run directory (any order; a name that is
// no record file is ignored). It is a function of names, sizes and last bytes alone.
//
//   - events.jsonl beside any segment is ErrLedgerReplaced (LayoutReplaced's error).
//   - A segment that is not a regular file is ErrNotRegular, which the caller treats as it treats an events.jsonl
//     that is not one.
//   - A missing index below the highest present one is chain-broken at the line the hole falls at, and a missing
//     000000 at line 0; an empty segment past a hole still counts. A non-last, non-empty segment that does not end in
//     a newline is line-malformed at the line that runs on into the next segment. Both are in the Naming returned,
//     which the walk reports when it reaches them: the bytes may fail earlier.
//   - Empty segments contribute nothing, and a segment after the one holding run_end needs no rule: its lines are
//     lines after run_end.
//
// No segment names at all is no finding: the one-file layout, or none.
func CheckNames(facts []NameFact) (Naming, error) {
	type seg struct {
		fact  NameFact
		index int
	}
	var segs []seg
	one := false
	for _, f := range facts {
		if f.Name == OneFileName {
			one = true
			continue
		}
		if i, ok := ParseSegmentName(f.Name); ok {
			segs = append(segs, seg{f, i})
		}
	}
	if len(segs) == 0 {
		return Naming{}, nil
	}
	if one {
		_, err := LayoutReplaced("")
		return Naming{}, err
	}
	sort.Slice(segs, func(a, b int) bool { return segs[a].index < segs[b].index })
	for _, s := range segs {
		if s.fact.NotRegular {
			return Naming{}, fmt.Errorf("%w: %s", ErrNotRegular, s.fact.Name)
		}
	}
	var n Naming
	lastNonEmpty := -1
	for i, s := range segs {
		if s.fact.Size > 0 {
			lastNonEmpty = i
		}
	}
	expect, offset := 0, int64(0)
	for i, s := range segs {
		if s.index != expect && !n.hole {
			n.hole, n.holeAt = true, offset
			if expect == 0 {
				n.holeMsg = fmt.Sprintf("the first segment, %s, is missing: the run directory starts at %s",
					SegmentName(0), s.fact.Name)
			} else {
				n.holeMsg = fmt.Sprintf("segment %s is missing: the run directory goes from %s to %s",
					SegmentName(expect), segs[i-1].fact.Name, s.fact.Name)
			}
		}
		expect = s.index + 1
		offset += s.fact.Size
		if s.fact.Size > 0 && i < lastNonEmpty && !s.fact.EndsInNewline && !n.fused {
			n.fused, n.fusedAt = true, offset
			n.fusedMsg = fmt.Sprintf("segment %s does not end in a newline, so its last line runs on into the next segment",
				s.fact.Name)
		}
	}
	return n, nil
}

// Hole is the finding that a segment is missing, for a reader that hands lines out without walking the chain: at is the
// byte offset of the first byte past the hole (the start of the segment that follows it), msg what is missing. ok is
// false when no segment is missing.
func (n Naming) Hole() (at int64, msg string, ok bool) { return n.holeAt, n.holeMsg, n.hole }

// Fused is the finding that a segment lacks its final newline while another follows, so its last line runs on into the
// next: at is the byte offset of the end of that segment, msg says which. ok is false when no segment does.
func (n Naming) Fused() (at int64, msg string, ok bool) { return n.fusedAt, n.fusedMsg, n.fused }

// line is Naming's finding for the line that starts at byte offset and holds length bytes before its newline, or nil.
// The line the segment's missing newline fuses is line-malformed; a line that starts at or past a hole is
// chain-broken, the hole standing between it and the line before.
func (n Naming) line(offset int64, length int) error {
	switch {
	case n.fused && offset < n.fusedAt && n.fusedAt <= offset+int64(length):
		return fmt.Errorf("%w: %w", ErrUnverified, fmt.Errorf("%w: %s", record.ErrMalformedLine, n.fusedMsg))
	case n.hole && offset >= n.holeAt:
		return n.holeErr()
	}
	return nil
}

// end is Naming's finding once every line was read: a hole no line reached, such as one only empty segments follow.
func (n Naming) end() error {
	if n.hole {
		return n.holeErr()
	}
	return nil
}

func (n Naming) holeErr() error {
	return fmt.Errorf("%w: %w", ErrUnverified, fmt.Errorf("%w: %s", record.ErrCorruptChain, n.holeMsg))
}

// Join is the bytes of the files in index order: what a writer that never split would have written. Names that are no
// segment are left out.
func Join(files []File) []byte {
	var (
		idx   []int
		total int
	)
	for i, f := range files {
		if _, ok := ParseSegmentName(f.Name); ok {
			idx = append(idx, i)
			total += len(f.Data)
		}
	}
	sort.Slice(idx, func(a, b int) bool {
		ia, _ := ParseSegmentName(files[idx[a]].Name)
		ib, _ := ParseSegmentName(files[idx[b]].Name)
		return ia < ib
	})
	out := make([]byte, 0, total)
	for _, i := range idx {
		out = append(out, files[i].Data...)
	}
	return out
}

// Facts is files' NameFacts, with one more entry for events.jsonl when oneFile says the run directory holds it.
func Facts(files []File, oneFile bool) []NameFact {
	out := make([]NameFact, 0, len(files)+1)
	for _, f := range files {
		fact := NameFact{Name: f.Name, Size: int64(len(f.Data)), NotRegular: f.NotRegular}
		if n := len(f.Data); n > 0 {
			fact.EndsInNewline = f.Data[n-1] == '\n'
		}
		out = append(out, fact)
	}
	if oneFile {
		out = append(out, NameFact{Name: OneFileName})
	}
	return out
}
