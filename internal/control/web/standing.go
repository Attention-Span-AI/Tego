// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// standingOf and forgetStanding are runact's, as variables so a test stands in a run's broker.
var (
	standingOf     = runact.Standing
	forgetStanding = runact.Forget
)

// standingWait bounds the look at one run's broker when the Approvals page is made, so a broker that does not answer cannot
// hold the page.
const standingWait = 2 * time.Second * raceScale

// standingRun is one live run's standing answers as the Approvals page lists them.
type standingRun struct {
	Run, Agent string
	Rows       []standingRow
	More       int
}

// standingRow is one standing answer: what it does and to what, where it came from and until when.
type standingRow struct {
	AskID, Op, What, Given string
	Allowed, CoversCreate  bool
}

// standingRuns is the live runs of snap whose contract keeps answers across restarts, with the answers each holds. A run
// that cannot be asked, or holds none, is left out: the page lists what it can read and says nothing of the rest.
func (s *Server) standingRuns(ctx context.Context, snap *ledgerview.Snapshot) []standingRun {
	var out []standingRun
	for _, r := range snap.Runs {
		if !r.Live || r.AskRemember <= 0 || r.LocalApprovalAuthority != nil {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, standingWait)
		items, more, err := standingOf(cctx, s.cfg.Ledger, r.ID)
		cancel()
		if err != nil || len(items) == 0 {
			continue
		}
		if rows := standingRowsOf(items); len(rows) > 0 {
			out = append(out, standingRun{Run: r.ID, Agent: r.Agent, More: more, Rows: rows})
		}
	}
	return out
}

// standingRowsOf is the rows of a person's answers among items: an alternate file and a timeout's refusal stand for their
// run only and nobody gave them as an answer to keep, so they are not listed here (tego ask standing lists them).
func standingRowsOf(items []askproto.StandingItem) []standingRow {
	var rows []standingRow
	for _, it := range items {
		if it.Kind != askproto.StandingAnswer {
			continue
		}
		what := askNoun(it.Op, it.Rule, "") + " " + cutMiddle(tilde(record.Printable(record.AskTargetWords(it.Rule, it.Target))), noticeMax)
		given := "given in this run"
		if !it.Until.IsZero() {
			given = "given in " + it.Run + " on " + it.At.Local().Format("2 Jan 15:04") + ", kept until " + it.Until.Local().Format("2 Jan 15:04")
		}
		rows = append(rows, standingRow{AskID: it.AskID, Op: it.Op, What: what, Given: given, Allowed: it.Approved, CoversCreate: it.CoversCreate})
	}
	return rows
}

// forgetPost is POST /approvals/forget (run, and ask, or all=yes): `tego ask forget <run> <ask_id>` and `tego ask forget <run> --all`.
// It returns to the page the form was on with one line saying what was taken back.
func (s *Server) forgetPost(w http.ResponseWriter, r *http.Request) {
	run, id, all := r.PostForm.Get("run"), r.PostForm.Get("ask"), r.PostForm.Get("all") == "yes"
	back := backTo(r, "/approvals")
	if all == (id != "") {
		s.redirectBack(w, r, back, flash{Text: "Not done: name one answer, or all of the run's."})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), answerTimeout)
	defer cancel()
	ctx = askclient.WithVia(ctx, s.answerVia(r))
	got, err := forgetStanding(ctx, s.cfg.Ledger, run, id)
	switch {
	case err == nil && id != "":
		s.redirectBack(w, r, back, flash{OK: true, Text: "Forgot that answer. The next request for it waits for you again."})
	case err == nil:
		s.redirectBack(w, r, back, flash{OK: true, Text: "Forgot " + plural4(got.N, "answer", "answers") + ". Each next request for them waits for you again."})
	case errors.Is(err, askproto.ErrNotStanding):
		s.redirectBack(w, r, back, flash{Text: "Not done: that answer does not stand any more (it was forgotten or has run out). Refresh the page."})
	case askclient.GaveUp(err):
		s.redirectBack(w, r, back, flash{Text: "No reply in time. The answer may still be taken back: refresh this page to see what stands."})
	default:
		s.redirectBack(w, r, back, flash{Text: "Not done: " + strings.TrimPrefix(answerErr(err), "this answer cannot be kept.") + " The answers stand."})
	}
}
