// SPDX-License-Identifier: AGPL-3.0-only

package web

import "strings"

// waitingState derives every representation of the actionable waiting count.
// A read failure can hide more requests, but cannot erase requests already known.
type waitingState struct {
	Short    string `json:"short"`
	Count    string `json:"count"`
	Sentence string `json:"sentence"`
	Headline string `json:"headline"`
	Reason   string `json:"reason,omitempty"`
	Show     bool   `json:"show"`
}

func waitingOf(n int, source countScope) waitingState {
	w := waitingState{Short: countWord(n), Count: countWord(n), Show: n > 0}
	if source.Error != "" {
		w.Reason = source.Error
	} else {
		w.Reason = source.Reason
	}
	switch {
	case source.incomplete() && n == 0:
		w.Short = "?"
		w.Count = "could not tell whether a request is waiting"
		w.Headline = w.Count
		w.Sentence = w.Count + ": " + w.Reason
		w.Show = true
	case source.incomplete():
		w.Short += "+"
		w.Count = "at least " + w.Count
		w.Headline = w.Count + " waiting"
		w.Sentence = w.Headline + ": " + w.Reason
	case n == 0:
		w.Headline = "Nothing waiting"
		w.Sentence = w.Headline
	default:
		w.Sentence = w.Count + " waiting"
		if n == 1 {
			w.Headline = "1 request needs you"
		} else {
			w.Headline = w.Count + " requests need you"
		}
	}
	return w
}

func (c chrome) Waiting() waitingState { return waitingOf(c.Pending, c.GlobalNumbers.Queue) }

func (c chrome) WaitingIncomplete() bool { return c.GlobalNumbers.Queue.incomplete() }

// PhoneSentence keeps the same known count and uncertainty, with a short reason.
// The complete diagnostic remains available in the recovery disclosure.
func (w waitingState) PhoneSentence() string {
	if w.Reason == "" {
		return w.Sentence
	}
	return strings.Replace(w.Sentence, w.Reason, w.PhoneReason(), 1)
}

func (w waitingState) PhoneReason() string {
	reason := w.Reason
	switch {
	case strings.Contains(reason, "record folder changed"):
		return "the record folder changed"
	case strings.Contains(reason, "live index"):
		return "the live index could not be read"
	case strings.Contains(reason, "ledger root"):
		return "the record folder could not be read"
	case strings.HasPrefix(reason, "read run "):
		return "a run record could not be read"
	case strings.Contains(reason, "could not be read"), strings.Contains(reason, "read ledger"), strings.Contains(reason, "read record"):
		return "some records could not be read"
	}
	return reason
}

// PhoneWaiting uses global chrome on full pages. A directly rendered fragment
// carries its explicit attention source in Data instead.
func (p page) PhoneWaiting() waitingState {
	if p.globalNumbersSet {
		return p.Waiting()
	}
	switch d := p.Data.(type) {
	case overviewData:
		return waitingOf(len(d.Pending), d.AttentionSource.waitingScope())
	case approvalsData:
		return d.Waiting()
	case runData:
		n := 0
		if d.Run != nil && d.Run.Live {
			n = len(d.Run.Pending)
		}
		return waitingOf(n, d.AttentionSource.waitingScope())
	}
	return p.Waiting()
}

// PhoneWaitingInContent avoids repeating a page's waiting explanation in chrome.
func (p page) PhoneWaitingInContent() bool {
	switch d := p.Data.(type) {
	case runData:
		return d.AttentionSource.PendingReason != ""
	case overviewData, approvalsData:
		return true
	}
	return false
}

// WaitingShownAbove reports whether the banner at the top of the page already shows what waits, so the page says how
// many requests need the person once, in its heading, and no line under it repeats that with a link of its own. On the
// Overview the banner lists the first requests and links to all of them. On a run's page it is the run's one request:
// a run with several waiting keeps its own line. So does a page whose list may be incomplete.
func (p page) WaitingShownAbove() bool {
	if p.Nav == "approvals" || len(p.Asks) == 0 {
		return false
	}
	switch d := p.Data.(type) {
	case overviewData:
		return len(d.Pending) > 0 && d.AttentionSource.PendingReason == ""
	case runData:
		if d.Run == nil || !d.Run.Live || len(d.Run.Pending) != 1 || d.AttentionSource.PendingReason != "" {
			return false
		}
		return p.Asks[0].Run == d.Run.Pending[0].Run && p.Asks[0].AskID == d.Run.Pending[0].AskID
	}
	return false
}

// RunAttention is the run page's attention without the request the banner above already offers: a run with one waiting
// request that is the banner's has no "1 request needs you" card of its own, since the banner is that request.
func (p page) RunAttention() attentionState {
	d, ok := p.Data.(runData)
	if !ok {
		return attentionState{}
	}
	a := d.Attention()
	if !p.WaitingShownAbove() {
		return a
	}
	items := a.Items[:0:0]
	for _, it := range a.Items {
		if it.Kind != "waiting" {
			items = append(items, it)
		}
	}
	a.Items, a.Headline = items, "Nothing needs you"
	if len(items) > 0 {
		a.Headline = items[0].Headline
	}
	return a
}
