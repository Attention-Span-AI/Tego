// SPDX-License-Identifier: AGPL-3.0-only

package ask

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// StandingAnswer is one answer the broker holds for its run: the entry the summary and the lists show, what kind of
// answer it is, and when it ends.
type StandingAnswer struct {
	Entry record.StandingEntry
	// Kind is askproto.StandingAnswer (a person's approval or refusal), StandingAlternate or StandingTimeout. Only the
	// first is ever passed on to a later run.
	Kind string
	// Until is when a carried answer ends; zero for one given in this run.
	Until time.Time
}

// Standing lists the answers that stand now, oldest first by the time their request was held, then by ask id.
func (b *Broker) Standing() []StandingAnswer {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.purgeLocked()
	out := make([]StandingAnswer, 0, len(b.standing))
	for k, s := range b.standing {
		if !s.forgetting { // a forget has begun: the answer is no longer one that stands
			out = append(out, standingAnswerOf(k, s))
		}
	}
	slices.SortFunc(out, func(a, c StandingAnswer) int {
		if d := a.Entry.At.Compare(c.Entry.At); d != 0 {
			return d
		}
		return strings.Compare(a.Entry.AskID, c.Entry.AskID)
	})
	return out
}

func standingAnswerOf(k standingKey, s standing) StandingAnswer {
	kind := askproto.StandingAnswer
	switch {
	case s.alternate != "":
		kind = askproto.StandingAlternate
	case s.timedOut():
		kind = askproto.StandingTimeout
	}
	return StandingAnswer{Kind: kind, Until: s.until, Entry: record.StandingEntry{AskID: s.askID, Run: s.run, At: s.at, Approved: s.approved,
		Op: k.op, Rule: k.rule, Target: k.target, Target2: k.target2, CoversCreate: s.covers}}
}

// forgetWait is how long a forget waits for the requests that already took an answer to finish before it gives up and leaves
// the answer standing; a variable so a test can wait a moment.
var forgetWait = 3 * time.Second

// ErrForgetBusy is a forget that gave up: a request that already took the answer has not finished, so no forget line was
// written and the answer stands. The person can ask again.
var ErrForgetBusy = fmt.Errorf("%w: a request that already took this answer has not finished, so it was not taken back and it still stands; try again in a moment", ErrUnavailable)

// forget takes back the standing answer of ask id, or every one when all, for the person who wrote the packet (by, as an
// answer's by is written). Only a person's own "always" answers are taken back: a timeout's refusal and a standing alternate
// file stand for their run, as the contract chose. Each answer is first marked, so no new request takes it; then the
// requests that already took it finish (their answer lines are written and their decisions handed back); only then is the
// forget written, as an event Emit must accept, and the answer removed. An event that cannot be written, or a use that
// does not finish within forgetWait, leaves the answer standing and ends the call with an error, and no forget line is
// written early. It reports how many were removed.
func (b *Broker) forget(by, id string, all bool) (int, error) {
	b.mu.Lock()
	b.purgeLocked()
	var targets []StandingAnswer
	for k, s := range b.standing {
		if a := standingAnswerOf(k, s); a.Kind == askproto.StandingAnswer && (all || s.askID == id) && !s.forgetting {
			targets = append(targets, a)
		}
	}
	closed := b.closed
	b.mu.Unlock()
	if closed {
		return 0, ErrUnavailable
	}
	if !all && len(targets) == 0 {
		return 0, askproto.ErrNotStanding
	}
	slices.SortFunc(targets, func(a, c StandingAnswer) int { return strings.Compare(a.Entry.AskID, c.Entry.AskID) })
	n := 0
	for _, t := range targets {
		e := t.Entry
		key := standingKey{e.Op, e.Rule, e.Target, e.Target2}
		if !b.setForgetting(key, e.AskID, true) {
			continue // replaced or forgotten meanwhile
		}
		if !b.waitForUses(key) {
			b.setForgetting(key, e.AskID, false)
			return n, ErrForgetBusy
		}
		if err := b.opts.Emit(Event{Kind: "forget", Forgotten: &e, By: by}); err != nil {
			b.setForgetting(key, e.AskID, false)
			return n, err
		}
		b.mu.Lock()
		if s, ok := b.standing[key]; ok && s.askID == e.AskID {
			_ = s.file.Close()
			delete(b.standing, key)
			n++
		}
		b.mu.Unlock()
	}
	return n, nil
}

// waitForUses waits until no request holds the standing answer under key between taking it and being handed its decision,
// at most forgetWait; it reports false when one still does, or the broker closed.
func (b *Broker) waitForUses(key standingKey) bool {
	timer := time.AfterFunc(forgetWait, func() {
		b.mu.Lock()
		b.usesDone.Broadcast()
		b.mu.Unlock()
	})
	defer timer.Stop()
	deadline := time.Now().Add(forgetWait)
	b.mu.Lock()
	defer b.mu.Unlock()
	for b.uses[key] > 0 && !b.closed && time.Now().Before(deadline) {
		b.usesDone.Wait()
	}
	return b.uses[key] == 0 && !b.closed
}

// setForgetting marks, or unmarks, the answer askID standing under key as being taken back. It reports false when no such
// answer stands (it was replaced by a person's new answer, or taken back already).
func (b *Broker) setForgetting(key standingKey, askID string, on bool) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	s, ok := b.standing[key]
	if !ok || s.askID != askID || (on && s.forgetting) {
		return false
	}
	s.forgetting = on
	b.standing[key] = s
	return true
}

// standingItems is the answers as the socket lists them, each cut as a listed request is, and at most as many as fit a
// reply; more reports how many were left out.
func standingItems(answers []StandingAnswer) (items []askproto.StandingItem, more int) {
	size := 0
	for i, a := range answers {
		it := askproto.StandingItem{AskID: a.Entry.AskID, Kind: a.Kind, Approved: a.Entry.Approved, Op: a.Entry.Op, Rule: a.Entry.Rule,
			Target: a.Entry.Target, Target2: a.Entry.Target2, CoversCreate: a.Entry.CoversCreate, Run: a.Entry.Run, At: a.Entry.At, Until: a.Until}
		var cut1, cut2 bool
		it.Target, cut1 = askproto.Cut(it.Target, askproto.MaxSummaryTarget)
		it.Target2, cut2 = askproto.Cut(it.Target2, askproto.MaxSummaryTarget)
		it.TargetTruncated = cut1 || cut2
		it.Rule, it.RuleTruncated = askproto.Cut(it.Rule, askproto.MaxSummaryRule)
		// An item is at most its text and about 250 bytes of names and stamps; the reply keeps 8 KiB of room.
		size += len(it.AskID) + len(it.Rule) + len(it.Target) + len(it.Target2) + len(it.Op) + len(it.Run) + 250
		if size > askproto.MaxResponse-8<<10 {
			return items, len(answers) - i
		}
		items = append(items, it)
	}
	return items, 0
}

// byOf is the person's by for a forget: their uid and pid, and where they answered when it was not a terminal.
func byOf(p Peer) string {
	by := fmt.Sprintf("uid:%d pid:%d", p.UID, p.PID)
	if askproto.ValidVia(p.Via) && p.Via != "" {
		by += " " + p.Via
	}
	return by
}
