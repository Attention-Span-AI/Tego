// SPDX-License-Identifier: AGPL-3.0-only

package chaincheck

import (
	"bytes"
	"errors"
)

// Input is one chain check's facts, all of them bytes a caller already holds.
type Input struct {
	// Dir is the name of the run directory: the last component of the path that names it (RunDirPath).
	Dir string
	// Events is events.jsonl; NoEvents says the run directory holds none.
	Events   []byte
	NoEvents bool
	// Files are the segments of a split run's record (CHAIN.md §1a): events.NNNNNN.jsonl and their bytes, in any
	// order; a file of any other name is no part of the record. With segments the check is of the joined bytes plus
	// the naming rules; Events then counts only as the presence of events.jsonl beside them, which is no layout
	// (ErrLedgerReplaced). Without segments nothing changes.
	Files []File
	// AnchorGiven says chain.log is consulted; Anchor is its bytes, and NoAnchorFile says the anchor path names no
	// file, which anchors nothing.
	AnchorGiven  bool
	Anchor       []byte
	NoAnchorFile bool
	// Validate also holds each line to its schema at the run's revision, as `tego events --verify` does; without it
	// the check is integrity alone, the scope the Rust twin implements.
	Validate bool
}

// ErrNoLedger is Check's error for a run directory with no events.jsonl that nothing anchors: it says nothing about
// the record (Reason: cannot-check, "no-ledger").
var ErrNoLedger = errors.New("chaincheck: no events.jsonl")

// Check applies the chain and anchor rules over bytes held in memory (CHAIN.md). With Validate it also
// checks the schema at the run's revision, as internal/ledger's VerifyRunDir does. Without Validate its
// scope is integrity alone. Reason interprets the report and error without reading error messages.
func Check(in Input) (Report, error) {
	heads := func(run string) AnchorHead {
		if in.NoAnchorFile {
			return AnchorHead{}
		}
		return AnchorHeads(bytes.NewReader(in.Anchor), []string{run})[run]
	}
	events, naming := in.Events, Naming{}
	if hasSegments(in.Files) {
		var err error
		if naming, err = CheckNames(Facts(in.Files, !in.NoEvents)); err != nil {
			if errors.Is(err, ErrLedgerReplaced) {
				return LayoutReplaced(in.Dir)
			}
			var a AnchorHead
			if in.AnchorGiven {
				a = heads(in.Dir)
			}
			return MissingLedger(in.Dir, notRegularName(in.Files), a, in.AnchorGiven, true, err)
		}
		events = Join(in.Files)
	} else if in.NoEvents {
		var a AnchorHead
		if in.AnchorGiven {
			a = heads(in.Dir)
		}
		return MissingLedger(in.Dir, "events.jsonl", a, in.AnchorGiven, false, ErrNoLedger)
	}
	rescanned := false
	for {
		w := NewWalk(in.Dir, in.Validate)
		w.UseNaming(naming)
		for l, err := range ScanLines(bytes.NewReader(events)) {
			stop, err := w.Step(l, err)
			if err != nil {
				return w.Report(), err
			}
			if stop {
				break
			}
		}
		if err := w.Finish(); err != nil {
			return w.Report(), err
		}
		if !in.AnchorGiven {
			return w.Report(), nil
		}
		run, err := w.AnchorRun()
		if err != nil {
			return w.Report(), err
		}
		a := heads(run)
		next, err := w.Anchor(a, rescanned)
		switch {
		case err != nil:
			return w.Report(), err
		case next == AnchorRescan:
			rescanned = true
			continue
		case next == AnchorAwait:
			// No lock is held over bytes: the run is not closing, and the anchor reads as it did.
			err = w.AnchorAfterWait(a)
		}
		return w.Report(), err
	}
}

// notRegularName is the name of the first of files that is not a regular file, for the finding that names it.
func notRegularName(files []File) string {
	for _, f := range files {
		if f.NotRegular {
			return f.Name
		}
	}
	return ""
}

// hasSegments reports whether any of files is named as a segment (ParseSegmentName); a name of another shape is no
// part of the record, so a directory holding only those is the layout of an events.jsonl alone, or of none.
func hasSegments(files []File) bool {
	for _, f := range files {
		if _, ok := ParseSegmentName(f.Name); ok {
			return true
		}
	}
	return false
}
