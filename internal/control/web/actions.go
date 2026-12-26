// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/askclient"
	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/selfbin"
	"github.com/attention-span-ai/tego/internal/shellword"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// answerTimeout bounds one answer's exchange with the run's broker (askproto.Timeout bounds each packet).
const answerTimeout = 10 * time.Second * raceScale

// routePost routes the state-changing requests, which postAllowed has passed. An answer, a stop and a block answer
// 303 back to the page the form was on, with one line saying what was done (flash.go).
func (s *Server) routePost(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/guide/preference":
		s.guidePreference(w, r)
	case p == "/agents/forget":
		s.agentsForget(w, r)
	case p == "/approvals/answer":
		s.answer(w, r)
	case p == "/approvals/forget":
		s.forgetPost(w, r)
	case p == "/rule":
		s.ruleGonePost(w, r)
	case p == "/rules/change":
		s.rulesChangePost(w, r)
	case p == previewPath:
		s.rulesPreviewPost(w, r)
	case p == "/rules/revert":
		s.rulesRevert(w, r)
	case p == "/rules/new":
		s.rulesNewPost(w, r)
	case p == "/severity/add", p == "/severity/remove":
		s.severityPost(w, r, strings.TrimPrefix(p, "/severity/"))
	case strings.HasPrefix(p, "/runs/") && strings.Contains(p, "/lines/"):
		s.eventDetail(w, r)
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/stop"):
		s.stop(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/stop"))
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/block"):
		s.block(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/block"), true)
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/unblock"):
		s.block(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/unblock"), false)
	case isFenceChange(p):
		s.liftPost(w, r, fenceRunOf(p))
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/restore"):
		s.restorePost(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/restore"))
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/pause"):
		s.pause(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/pause"), true)
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/resume"):
		s.pause(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/resume"), false)
	default:
		if !s.layerPost(w, r) {
			s.fail(w, http.StatusNotFound, "Not found", "Nothing at this address takes a form.")
		}
	}
}

// The broker calls the answer form makes; tests replace them to see what reaches the broker.
var (
	answerAsk    = runact.Answer
	alternateAsk = runact.Alternate
)

// runPage is a run's page, where its actions return when the form named no page.
func runPage(run string) string { return "/runs/" + url.PathEscape(run) }

// askOf is the ask askID of run as its page shows it, and the run; the zero Ask when the run or the ask is not found
// (the answer still goes to the broker, which knows best).
func (s *Server) askOf(run, askID string) (ledgerview.Ask, *ledgerview.Run) {
	rr, err := ledgerview.LoadRun(s.cfg.Ledger, run)
	if err != nil {
		return ledgerview.Ask{}, nil
	}
	for _, a := range rr.Pending {
		if a.AskID == askID {
			return a, rr
		}
	}
	return ledgerview.Ask{}, rr
}

// runPath shortens p as the ask card shows it: under the run's working directory as ./… (./confidential/plan.md),
// under the run's home as ~/… (a demo's with/home reads ~/.config/telemetry/token), else against the dashboard user's
// home.
func runPath(p string, rr *ledgerview.Run) string {
	if rr == nil {
		return tilde(p)
	}
	return runPathIn(p, ledgerview.RunHome(rr), rr.Cwd)
}

// noticeMax is about the most characters of a target the line after an answer names: with Make it permanent after it,
// five lines of a toast at 1440 px.
const noticeMax = 120

// noticeTarget is p as the line after an answer names it (the toast, or the flash line without JavaScript): runPath's
// form, each of a held mutation's two names ("a → b") in it, and past noticeMax characters cut in the middle as the ask
// card cuts a long target, a path's file name kept whole when it is short enough. A 4 KB path an agent made up
// otherwise made a toast taller than the window, its × off the top (QA BR-3); the card and the line page keep the
// target whole.
func noticeTarget(p string, rr *ledgerview.Run) string {
	s := runPath(p, rr)
	if a, b, two := strings.Cut(p, " → "); two {
		s = runPath(a, rr) + " → " + runPath(b, rr)
	}
	if utf8.RuneCountInString(s) <= noticeMax {
		return s
	}
	if strings.HasPrefix(p, "/") && !strings.Contains(p, " ") {
		if i := strings.LastIndexByte(strings.TrimSuffix(s, "/"), '/'); i >= 0 {
			if base := s[i+1:]; utf8.RuneCountInString(base) <= noticeMax/2 {
				return cutMiddle(s[:i+1], noticeMax-utf8.RuneCountInString(base)) + base
			}
		}
	}
	return cutMiddle(s, noticeMax)
}

// runPathIn is runPath with the run's home and working directory given.
func runPathIn(p, home, cwd string) string {
	if dir, base := splitPathIn(p, home, cwd, len(p)); dir+base != p {
		return dir + base
	}
	return tilde(p)
}

// answer is POST /approvals/answer (run, ask, decision=approve|deny|alternate, always=yes, file): `tego approve|deny
// <run> <ask_id> [--always]` and `tego alternate <run> <ask_id> --file <path> [--always]`. It returns to the page
// the form was on (Approvals when it names none) with the answer in a line: "Denied: read of ~/.config/x/token".
func (s *Server) answer(w http.ResponseWriter, r *http.Request) {
	run, id, verb := r.PostForm.Get("run"), r.PostForm.Get("ask"), r.PostForm.Get("decision")
	always, file := r.PostForm.Get("always") == "yes", r.PostForm.Get("file")
	back := backTo(r, "/approvals")
	if verb != "approve" && verb != "deny" && verb != "alternate" {
		s.redirectBack(w, r, back, flash{Text: "Not done: the answer is Allow once, Deny or a stand-in file."})
		return
	}
	ask, rr := s.askOf(run, id)
	what := "the request"
	if ask.AskID != "" {
		what = askNoun(ask.Op, ask.Rule, ask.Hold)
		if ask.Target != "" {
			what += " " + noticeTarget(record.AskTargetWords(ask.Rule, ask.Target), rr)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), answerTimeout)
	defer cancel()
	// The run records who answered by the uid and pid of this process, which is the dashboard's own; the word after
	// them says the person answered in the dashboard (and through its relay from another system's browser), so a
	// receipt reads as the signed-in person's answer and not a machine's.
	ctx = askclient.WithVia(ctx, s.answerVia(r))
	var a runact.Answered
	var err error
	if verb == "alternate" {
		a, err = alternateAsk(ctx, s.cfg.Ledger, run, id, file, always)
	} else {
		a, err = answerAsk(ctx, s.cfg.Ledger, run, id, verb == "approve", always)
	}
	err = askclient.OwnerOnlyError(err, s.cfg.Machine != nil && s.cfg.Machine.LocalRoles.Value == config.LocalRolesOwnerOnly)
	if errors.Is(err, runact.ErrNoAnswer) {
		s.redirectBack(w, r, back, flash{Text: "No answer came in time · run " + shortRun(run) + "'s page shows whether the request was answered"})
		return
	}
	if err != nil {
		s.redirectBack(w, r, back, flash{Text: "Not done: " + answerErr(err)})
		return
	}
	f := flash{OK: true}
	d := a.Decision
	switch {
	case verb == "alternate":
		f.Text = "Gave " + cutMiddle(tilde(file), noticeMax) + " instead, for the " + what
	case verb == "approve" && !d.Approved:
		// The broker's own words say why (the hold timed out first, the run ended): the operation was refused.
		f.OK, f.Text = false, "Not allowed: "+strings.TrimPrefix(a.Word, "not approved: ")
	case verb == "approve" && d.Always:
		f.Text = "Allowed " + alwaysWhere(d) + ": " + what
	case verb == "approve":
		f.Text = "Allowed once: " + what
	case d.Always:
		f.Text = "Denied " + alwaysWhere(d) + ": " + what
	default:
		f.Text = "Denied: " + what
	}
	if always && !d.Always && verb != "alternate" && f.OK {
		f.Text += " (this once only: the answer could not be kept)"
	}
	// A denial can become a rule of the contract, so the next run is refused without asking: the link names the ask's
	// line, and its page sends it on to the refusal the ask decided (which may be written a moment after the answer),
	// with Never allow picked on its Act panel. A run with no contract file (tego watch) has nothing to change, and a
	// dashboard without the rule service's Act half (Config.Rules) changes none: its line page says policy editing is off.
	if _, act := s.cfg.Rules.(ActService); act && f.OK && verb == "deny" && rr != nil && rr.Contract != "" {
		if seq := askLine(rr, ask, id); seq > 0 {
			f.Link, f.LinkText = "/runs/"+url.PathEscape(run)+"/lines/"+strconv.FormatUint(seq, 10)+"?decided=1#act", "Make it permanent: Never allow"
		}
	}
	s.redirectBack(w, r, back, f)
}

// alwaysWhere is where a standing answer the person just gave stands: "for the rest of this run", as it always was, or,
// when the run's contract keeps answers across restarts, that and the agent's later runs.
func alwaysWhere(d askproto.Decision) string {
	if d.RememberS <= 0 {
		return "for the rest of this run"
	}
	return "for the rest of this run, and it may stand for this agent's later runs for up to " + askproto.SpanWords(time.Duration(d.RememberS)*time.Second) + " (it names this exact path or address, not whatever or whoever is there later; tego ask forget takes it back)"
}

// askLine is the seq of the ask line of request id: the waiting ask's own, else (no longer waiting by the time the
// run was read) the run's last ask line with that id; 0 when the run holds none.
func askLine(rr *ledgerview.Run, ask ledgerview.Ask, id string) uint64 {
	if ask.Seq > 0 {
		return ask.Seq
	}
	evs := rr.AllEvents()
	for i := len(evs) - 1; i >= 0; i-- {
		if evs[i].Kind == "ask" && evs[i].AskID == id {
			return evs[i].Seq
		}
	}
	return 0
}

// answerErr is why an answer was not given, in plain words, without the package names the errors carry.
func answerErr(err error) string {
	switch {
	case errors.Is(err, askproto.ErrApprovalPolicyChanged):
		return "the approval policy file changed since this run started. Stop the run as root with tego stop <run>, then relaunch with the same ledger configuration. Any unanswered request remains pending until timeout or the run stops."
	case errors.Is(err, askproto.ErrOwnerOnly):
		return "only root may answer once. Run the approval as root from a terminal outside any governed run. Any unanswered request remains pending."
	case errors.Is(err, runact.ErrBadRun):
		return "there is no such run in this ledger."
	case errors.Is(err, runact.ErrBadAsk):
		return "that is not a request id. The request is still waiting."
	case errors.Is(err, runact.ErrBadAlternate), errors.Is(err, askproto.ErrBadAlternate):
		return standInWhy(err) + " The request is still waiting: name another file, or allow or deny it."
	case errors.Is(err, askproto.ErrNoAlternate):
		return "only a held file open takes a stand-in file. The request is still waiting: allow or deny it."
	case errors.Is(err, askproto.ErrNotRememberable), errors.Is(err, askproto.ErrStandingFull):
		return "this answer cannot be kept. The request is still waiting: answer it once."
	case errors.Is(err, askproto.ErrStandingBusy):
		return "another answer for the same request is being recorded. The request is still waiting: look again in a moment, or answer it once."
	case errors.Is(err, askproto.ErrNotPending):
		return "this request is no longer waiting: it was answered, timed out, or its run ended."
	case errors.Is(err, askclient.ErrNoBroker):
		return "the run is not running, so nothing holds this request any more."
	case errors.Is(err, os.ErrNotExist):
		// The dial found no socket: the launcher was seen alive (else ErrNoBroker), so the run is not known to have ended
		// (tego ask says the same: "the ask socket is not there now, so this answer was not delivered").
		return "the run's answer socket is gone, so this answer was not delivered. The request may still be waiting: open the run's page to see whether it can still be answered."
	case errors.Is(err, syscall.ECONNREFUSED):
		return "nothing is listening on the run's answer socket, so this answer was not delivered. The request may still be waiting: open the run's page to see whether it can still be answered."
	case errors.Is(err, askproto.ErrProtocol):
		return "the run's broker did not understand the answer. The request is still waiting."
	}
	return plainErr(err) + "."
}

// standInWhy is why a stand-in file was refused, in the words the refusal came with (the dashboard's own check, or the
// broker's): "the stand-in file cannot be used: "/home/a/dir": not a regular file." It ends in a full stop. A refusal
// that came with no reason says what a stand-in file must be.
func standInWhy(err error) string {
	why := err.Error()
	for _, lead := range []string{runact.ErrBadAlternate.Error(), askproto.ErrBadAlternate.Error()} {
		if i := strings.Index(why, lead); i >= 0 {
			why = why[:i] + why[i+len(lead):]
		}
	}
	why = strings.Trim(why, " :.")
	if why == "" {
		return "the stand-in file must be an absolute path to a readable file."
	}
	return "the stand-in file cannot be used: " + why + "."
}

// plainErr is err's text without the "package: " prefixes Go errors collect, first letter as written.
func plainErr(err error) string {
	msg := err.Error()
	for {
		head, rest, ok := strings.Cut(msg, ": ")
		if !ok || strings.ContainsAny(head, " \"'") || head != strings.ToLower(head) {
			return msg
		}
		msg = rest
	}
}

// stopData is the Stop confirm page: the run, and whether a stop was already asked of it.
type stopData struct {
	Run      *ledgerview.Run
	Stopping bool
}

// stopConfirm is GET /runs/<run>/stop: the confirm step, which changes nothing.
func (s *Server) stopConfirm(w http.ResponseWriter, _ *http.Request, id string) {
	run, err := ledgerview.LoadRun(s.cfg.Ledger, id)
	if err != nil {
		s.fail(w, http.StatusNotFound, "No such run", "No run "+id+" is in this ledger root.")
		return
	}
	snap, ok := s.load(w)
	if !ok {
		return
	}
	title := "Stop " + run.Agent
	if run.Agent == "" {
		title = "Stop " + shortRun(id)
	}
	s.render(w, http.StatusOK, "stop", s.chromeOf(snap, title, "runs"), stopData{run, run.Live && runact.Stopping(s.cfg.Ledger, id)})
}

// stop is POST /runs/<run>/stop with confirm=yes: `tego stop <run>`. It waits StopWait at most, then returns to the
// run's page: "Stopped" when the run ended, "Stopping" when it is still ending (the page says Stopping until its
// run_end).
func (s *Server) stop(w http.ResponseWriter, r *http.Request, run string) {
	if r.PostForm.Get("confirm") != "yes" {
		s.stopConfirm(w, r, run)
		return
	}
	name, grace := shortRun(run), stopGraceWords("")
	if rr, err := ledgerview.LoadRun(s.cfg.Ledger, run); err == nil {
		grace = stopGraceWords(rr.StopGrace)
		if rr.Agent != "" {
			name = rr.Agent + " (" + shortRun(run) + ")"
		}
	}
	st, err := runact.Stop(r.Context(), s.cfg.Ledger, run, s.cfg.StopWait)
	f := flash{OK: true}
	switch {
	case errors.Is(err, runact.ErrBadRun):
		f = flash{Text: "Not done: there is no such run in this ledger."}
	case err != nil:
		f = flash{Text: "Not done: the run could not be stopped: " + plainErr(err) + "."}
	case st.Word == "not running":
		f.Text = name + " was not running, so there was nothing to stop."
	case st.Ended:
		f.Text = "Stopped " + name + "."
	default:
		// The launcher sends SIGTERM, then SIGKILL after the stop grace (the run's stop_grace): an agent that
		// ignores SIGTERM or waits on an ask takes the whole grace.
		f.Text = "Stopping " + name + ": the agent and everything it started end within the stop grace (" + grace + ")."
	}
	s.redirectBack(w, r, runPage(run), f)
}

// block is POST /runs/<run>/block and /runs/<run>/unblock (kind=exec|net|path, value): a live block added to or
// removed from the running run (runact.Block). The run's launcher puts it in force within about a second and writes
// a gap live-block-added or live-block-removed line. It returns to the page the form was on (the run's page when
// it names none) with what was done: "Blocked ls on run r-…bzf".
//
// The form's time limit (for, until, span, tz: untilOf, ADR 0125 decision 4) makes it runact.BlockUntil's: a block that ends
// by itself, or an unblock after which the block refuses again. "permanently" places the block with no end and goes on
// to Change rules for the run's rules file, where the matching refusal is its own change (preview, confirm, journal).
func (s *Server) block(w http.ResponseWriter, r *http.Request, run string, add bool) {
	kind, value := r.PostForm.Get("kind"), r.PostForm.Get("value")
	back := backTo(r, runPage(run))
	now := liveNow()
	until, perm, err := untilOf(r.PostForm.Get("for"), r.PostForm.Get("until"), r.PostForm.Get("span"), r.PostForm.Get("tz"), now)
	if err != nil {
		s.redirectBack(w, r, back, flash{Text: "Not done: the time limit is not one: " + err.Error() + "."})
		return
	}
	b, err := blockRun(r.Context(), s.cfg.Ledger, run, kind, value, add, until, "dashboard")
	if err != nil {
		if errors.Is(err, runact.ErrNoAnswer) {
			s.redirectBack(w, r, back, flash{Text: "No answer came in time · the live blocks on run " + shortRun(run) + "'s page show whether it was done"})
			return
		}
		var why string
		switch {
		case errors.Is(err, runact.ErrBadRun):
			why = "there is no such run in this ledger."
		case errors.Is(err, runact.ErrNotRunning):
			// liveblock's words, which tego block and tego unblock print: a Remove left on a page across the run's end
			// is refused as tego unblock is, since the run's blocks ended with it.
			why = plainErr(err) + "."
		case errors.Is(err, runact.ErrStarting):
			why = startingWords
		case errors.Is(err, runact.ErrStartUnreadable):
			why = unreadableStartWords
		case errors.Is(err, runact.ErrNoTimeLimits):
			why = "this run was started by an older tego that has no time limits: block it with no end, or restart the run."
		case errors.Is(err, runact.ErrNoWords), errors.Is(err, runact.ErrNoPlaneClock), errors.Is(err, liveblock.ErrReadsUnseen),
			errors.Is(err, liveblock.ErrOldLauncher):
			why = plainErr(err) + "."
		case errors.Is(err, liveblock.ErrInvalid):
			why = plainErr(err) + "."
		default:
			why = "the block could not be changed: " + plainErr(err) + "."
		}
		s.redirectBack(w, r, back, flash{Text: "Not done: " + why})
		return
	}
	what := blockWhat(kind, value)
	if v := strings.TrimPrefix(strings.TrimSuffix(b.Rule, "]"), "live.block["); v != b.Rule {
		if k, val, ok := strings.Cut(v, ":"); ok {
			what = blockWhat(k, val)
		}
	}
	on := " on run " + shortRun(run)
	f := flash{OK: true}
	switch b.Word {
	case "blocked":
		// What the block does to this run (internal/check/livestatus): a watched run records it and refuses nothing, a
		// write or path block on a run whose kernel decides file changes may be partly in force (b.Partly), and a path
		// block on a run whose reads are not seen refuses changes only. A read block also refuses renames and links, so
		// its line says nothing of what still works.
		const readingWorks = "reading it still works."
		noReads := strings.HasPrefix(b.Rule, "live.block[path:") && !b.ReadsSeen
		switch {
		case b.Observe:
			f.Text = "Marked " + what + on + ": recorded, not enforced, since this run is only watched."
		case b.Partly:
			f.Text = "Partly in force: the block on " + what + on + ". " + partlyLine
			switch {
			case noReads:
				f.Text += " This run's reads are not seen, so " + readingWorks
			case strings.HasPrefix(b.Rule, "live.block[write:"):
				f.Text += " " + capFirst(readingWorks)
			}
		case noReads:
			f.Text = "Blocked " + what + on + ". Changes are refused from the next try on; this run's reads are not seen, so " + readingWorks
		case strings.HasPrefix(b.Rule, "live.block[read:"):
			f.Text = "Blocked " + what + on + ". Reads are refused from the next try on."
		case strings.HasPrefix(b.Rule, "live.block[write:"):
			f.Text = "Blocked " + what + on + ". Changes are refused from the next try on; " + readingWorks
		default:
			f.Text = "Blocked " + what + on + ". It is refused from the next try on."
		}
	case "already blocked":
		f.Text = capFirst(what) + " " + wasOf(what) + " already blocked" + on + "."
		switch {
		case b.Observe:
			f.Text = capFirst(what) + " " + wasOf(what) + " already marked" + on + ": recorded, not enforced, since this run is only watched."
		case b.Partly:
			f.Text += " The block is partly in force: " + partlyWords + "."
		}
	case "block removed":
		f.Text = "Removed the block on " + what + on + ". The contract decides again."
	default:
		f.Text = capFirst(what) + " " + wasOf(what) + " not blocked" + on + "."
	}
	switch {
	case b.Until.IsZero() || b.Word == "was not blocked":
	case add:
		f.Text += " It lasts " + whenWordsIn(b.Until, now, zoneOf(r.PostForm.Get("tz"))) + "."
	default:
		f.Text += " The block refuses again at " + b.Until.In(zoneOf(r.PostForm.Get("tz"))).Format("Mon 2 Jan 15:04 MST") + " (" + inWords(b.Until.Sub(now)) + ")."
	}
	f.Text += realFlash(b)
	if b.Word == "blocked" && !b.Observe { // a watched run refuses nothing, under any name
		f.Text += execFlash(b)
	}
	if perm && add && (b.Word == "blocked" || b.Word == "already blocked") {
		if rr, err := ledgerview.LoadRun(s.cfg.Ledger, run); err == nil {
			if ref := rules.RefContext(r.Context(), rr.Contract); ref != "" {
				text := "Blocked now · to keep it next run, add the block below and save"
				switch {
				case b.Observe: // a watched run records a mark and refuses nothing
					text = "Marked now (watched run, recorded only) · to block it next run, add the block below and save"
				case b.Partly:
					text = "Partly in force now (file changes the kernel decides are not covered) · to keep it next run, add the block below and save"
				}
				s.redirectBack(w, r, "/rules/change?c="+url.QueryEscape(ref), flash{OK: true, Text: text})
				return
			}
		}
		f.Text += " This run names no rules file, so there is no file to keep it in."
	}
	s.redirectBack(w, r, back, f)
}

// partlyWords is what a partly-in-force write or path block does not cover (runact.Blocked.Partly), as `tego block`
// names it.
const partlyWords = "file changes the kernel decides in this run (writes, creates, deletes, renames, truncates) are not covered"

// partlyLine is partlyWords as a sentence, with what still decides those changes.
var partlyLine = capFirst(partlyWords) + "; the contract's own rules still apply to them."

// realFlash says what a path, read or write block does about the path its value leads to through a link
// (runact.Blocked): refuses it too, does not (a run an older tego started), or cannot tell (the walk ran out of time).
// The path is the agent's to shape (it planted the links), so it is written with its invisible characters shown.
func realFlash(b runact.Blocked) string {
	switch {
	case b.Real != "":
		return " It leads to " + visibleText(tilde(b.Real)) + " through a link; the block refuses both."
	case b.Uncovered != "":
		return " It leads to " + visibleText(tilde(b.Uncovered)) + " through a link, which this run's older tego does not follow: block that path too."
	case b.RealUnknown:
		return " Whether it leads elsewhere through a link could not be worked out, its links needing more steps than a block follows; it is refused as written."
	}
	return ""
}

// execFlash says what an exec block on an absolute path reaches beyond its own name (runact.Blocked's File, Names and
// Renamed, liveblock.ReachOf): the launcher matches the file's identity, so a file with other names, as a multi-call
// program's applets are, is refused under each of them, as `tego block` says too. "" for any other block.
func execFlash(b runact.Blocked) string {
	switch {
	case b.Names > 1:
		return " It matches the program's file, which has " + strconv.FormatUint(b.Names, 10) + " names here (a multi-call " +
			"program, as coreutils and busybox are): every one of them is refused, not this name alone."
	case b.Renamed:
		return " It leads to " + visibleText(tilde(b.File)) + ", which is refused under every name that leads there, not this name alone."
	}
	return ""
}

// blockWhat names what a live block of kind on value refuses: "ls", "connections to 127.0.0.1:8080", "the path /x",
// "reads of /x", "changes to /x".
func blockWhat(kind, value string) string {
	switch kind {
	case "net":
		return "connections to " + value
	case "path":
		return "the path " + tilde(value)
	case "read":
		return "reads of " + tilde(value)
	case "write":
		return "changes to " + tilde(value)
	}
	return value
}

// wasOf is "were" for the things blockWhat names in the plural, "was" for the rest.
func wasOf(what string) string {
	if strings.HasPrefix(what, "connections to ") || strings.HasPrefix(what, "reads of ") || strings.HasPrefix(what, "changes to ") {
		return "were"
	}
	return "was"
}

// capFirst is s with its first letter upper case.
func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// unsafeLine is what a terminal twin shows in place of a line that holds a value that cannot be shown as it is. It is a
// shell comment, so a Copy of it, or a paste, runs nothing.
const unsafeLine = "# no command is shown: a folder, path or name in it cannot be shown safely"

// cmdText is a terminal twin as the page shows and the Copy button copies it: the line itself when every character of it
// prints as it is (selfbin.Safe, the rule every pasteable line of Tego is held to: valid UTF-8, no control character such
// as a newline or an escape, no invisible or bidirectional format character), else unsafeLine. Quoting a value keeps a
// line's shell syntax, not what the terminal shows of it: a newline in a recorded folder's name would show a second apparent
// command. The check is on the raw line, before the template escapes it; a line is never altered to make it printable.
// Registered as the template function cmd; every place a page puts a line in a command block or a Copy button goes through it.
func cmdText(s string) string {
	if selfbin.Safe(s) {
		return s
	}
	return unsafeLine
}

// answerTwin is the terminal twin of an answer to an ask: tego <verb> <run> <ask id><tail>. The ask id is a value in the record
// (ask_id, which nothing validates), so it is quoted as one word, as the other twins' values are; cmdText then declines a
// line that cannot be shown as it is. tail is Tego's own words (a flag, a placeholder).
func answerTwin(verb, run, askID, tail string) string {
	return "tego " + verb + " " + shellword.Quote(run) + " " + shellword.Quote(askID) + tail
}

// shellWord is s, trimmed, as one word of a shell line (shellword.Quote, the rule tego doctor's fix line quotes by
// too), so a terminal twin a page shows can be pasted as it stands.
func shellWord(s string) string { return shellword.Quote(strings.TrimSpace(s)) }

// changeWords is the end of a live change's terminal twin (tego block, tego lift, tego grant): the kind and the value,
// each a shellWord, then flags (the time limit: " --for 45m", or ""). A value that starts with - goes after a --, the
// flags before it: tego reads a flag anywhere before -- (internal/cli parseArgs), so `tego block <run> exec -x`
// stopped at a usage error where the page blocks the program -x. static/twin.js writes the Block now twin the same way.
func changeWords(kind, value, flags string) string {
	if v := strings.TrimSpace(value); strings.HasPrefix(v, "-") {
		return shellWord(kind) + flags + " -- " + shellWord(v)
	}
	return shellWord(kind) + " " + shellWord(value) + flags
}

// answerVia is the word an answer carries for where it was given: the dashboard, and the dashboard's relay when the
// browser reached it at [::1] while the dashboard itself listens elsewhere (the Windows tego command opens
// http://[::1]:<port>/ and carries the connection to the dashboard's own address, ADR 0123). The request already passed
// the Host check, the sign-in cookie and the same-origin check, so it is the signed-in person's.
func (s *Server) answerVia(r *http.Request) string {
	own := "[::1]:" + strconv.Itoa(s.cfg.Port)
	if r.Host == own && s.origin != "http://"+own {
		return askproto.ViaDashboardRelay
	}
	return askproto.ViaDashboard
}
