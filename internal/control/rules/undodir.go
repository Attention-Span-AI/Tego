// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// undoComparison is what compareUndo found: the direction, whether the comparison was made (false: the direction is
// mixed because it could not be), and, when it was, the text the undo gives back and the digest of the inherited sources
// the two texts were compiled with, which the write checks again (verifySources).
type undoComparison struct {
	dir     rule.Direction
	made    bool
	back    []byte
	sources string
}

// compareUndo is the one decision of which way an undo moves what the next run may do: the compiled comparison of the
// text the contract holds now with the text the undo gives back (the entry's old text, the blob named by oldSum).
// It is "narrows" only when that comparison finds nothing the next run may do more; in every other case, and whenever
// the comparison cannot be made (a text that does not compile, a blob that cannot be read, no table to compare), it is
// not: "mixed", or "widens" where a family widens and none narrows. The journal's word for the entry is not an
// input. Revert's own gate asks this when it writes.
// A comparison that returns no family rows is not a comparison: the helper gives one row for every family, so an empty
// answer is not read as "nothing changed".
func (s *Service) compareUndo(ctx context.Context, cc CheckContext, now []byte, oldSum string) undoComparison {
	if s.testCompiler() || s.Machine == nil {
		return undoComparison{dir: rule.Mixed}
	}
	back, err := rulefile.Blob(s.Ledger, oldSum)
	if err != nil {
		return undoComparison{dir: rule.Mixed}
	}
	var cmp ChangePlan
	if _, err := s.compareSnapshots(ctx, cc, now, back, &cmp); err != nil || !cmp.compared {
		return undoComparison{dir: rule.Mixed}
	}
	dir, ok := undoWordOf(cmp.rows)
	return undoComparison{dir: dir, made: ok, back: back, sources: cmp.sources}
}

// undoWordOf is the direction the family rows of a comparison give an undo, and whether they are a comparison: a reply
// with no row at all (the helper gives one for every family) is none, and reads as mixed, never as "nothing changed".
func undoWordOf(rows []agentdiff.Result) (rule.Direction, bool) {
	if len(rows) == 0 {
		return rule.Mixed, false
	}
	d, _ := rule.CompiledDirection(rows)
	return rule.JournaledDirection(d, rows), true
}

// undoDirectionOf is compareUndo for the entry that wrote the text whose sha256 is newSum, which the contract holds
// while the entry is Current: the text is read from the journal's blob, checked against the sum.
func (s *Service) undoDirectionOf(ctx context.Context, cc CheckContext, newSum, oldSum string) undoComparison {
	text, err := rulefile.Blob(s.Ledger, newSum)
	if err != nil {
		return undoComparison{dir: rule.Mixed}
	}
	return s.compareUndo(ctx, cc, text, oldSum)
}

// undoShownFor is how long the dashboard keeps the direction it showed for an entry's Undo: the comparison compiles
// both texts, which a page that lists the entry should not pay for on every view of it.
const undoShownFor = time.Minute

// undoMemoMax bounds the memo; a full memo is dropped.
const undoMemoMax = 256

// undoMemo is a direction a comparison made, and when.
type undoMemo struct {
	word rule.Direction
	at   time.Time
}

// The display memo of undo directions. It lives in the Service a long-lived process holds (the dashboard's, which
// asks the history of a contract once for each page view; each request's helper is new and holds none), is keyed by the
// contract and the journal entry, and is read in one place: History, to tell the helper which words a page already has,
// and to show them. Neither Revert, whose gate compares the texts itself when it writes, nor anything the command line
// decides by, reads it: `tego rules undo` sends no acknowledgement for an undo it read as narrowing, so the service's own
// comparison decides there too.

func undoMemoKey(ref, id string) string { return ref + "\x00" + id }

// knownUndoWords is the words kept for the entries of contract ref that are still fresh, by entry id.
func (s *Service) knownUndoWords(ref string) map[string]string {
	now := time.Now()
	s.undoMu.Lock()
	defer s.undoMu.Unlock()
	var known map[string]string
	for k, m := range s.undoWord {
		if r, id, ok := strings.Cut(k, "\x00"); ok && r == ref && now.Sub(m.at) >= 0 && now.Sub(m.at) < undoShownFor {
			if known == nil {
				known = map[string]string{}
			}
			known[id] = string(m.word)
		}
	}
	return known
}

// forgetUndoWord drops the words kept for journal entry id, whatever contract the page asked for: the next view of it
// compares the two texts again. An undo refused for want of an acknowledgement means the page's word was not the
// service's.
func (s *Service) forgetUndoWord(id string) {
	s.undoMu.Lock()
	defer s.undoMu.Unlock()
	for k := range s.undoWord {
		if _, kid, ok := strings.Cut(k, "\x00"); ok && kid == id {
			delete(s.undoWord, k)
		}
	}
}

// rememberUndoWords keeps the words of entries a comparison made, unless a fresh one is kept already (its age is how
// long the word is shown).
func (s *Service) rememberUndoWords(ref string, es []HistoryEntry) {
	now := time.Now()
	s.undoMu.Lock()
	defer s.undoMu.Unlock()
	for _, h := range es {
		if !h.UndoCompared {
			continue
		}
		k := undoMemoKey(ref, h.ID)
		if m, ok := s.undoWord[k]; ok && now.Sub(m.at) >= 0 && now.Sub(m.at) < undoShownFor {
			continue
		}
		if s.undoWord == nil || len(s.undoWord) >= undoMemoMax {
			s.undoWord = map[string]undoMemo{}
		}
		s.undoWord[k] = undoMemo{rule.Direction(h.UndoWord), now}
	}
}
