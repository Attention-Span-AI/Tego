// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// receiptClock is the zone the terminal layout prints times in: the reader's own, as the dashboard and tego events
// show them, so a receipt read beside either agrees with it. Tests set it to time.UTC. The JSON keeps the ledger's
// RFC 3339 UTC.
var receiptClock = func() *time.Location { return time.Local }

// timesIn is the suffix a heading over a list of times carries: the zone those times are printed in, the one their
// first time falls in, since a zone's name belongs to an instant (a receipt read after a daylight-saving change said
// EST over the EDT times of a run from before it).
func timesIn(first time.Time, loc *time.Location) string {
	zone, _ := first.In(loc).Zone()
	return " (times in " + zone + ")"
}

// timeIn is the listed time ts under a heading timesIn(first) made, naming its own zone when a run crossed a
// daylight-saving change and ts is on the other side of it.
func timeIn(ts, first time.Time, loc *time.Location) string {
	local := ts.In(loc)
	zone, _ := local.Zone()
	if head, _ := first.In(loc).Zone(); zone != head {
		return local.Format("15:04:05") + " " + zone
	}
	return local.Format("15:04:05")
}

// maxListed is how many paths, refusals and asks the terminal layout lists before "and N more".
const maxListed = 10

// JSON writes the receipt as one indented JSON object (the byte-exact form; strings are not escaped for a
// terminal).
func (rc *Receipt) JSON(w io.Writer) error {
	b, err := json.MarshalIndent(rc, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Text writes the receipt's full terminal layout: plain sentences, one section per V1 field, empty ones included. Every
// string that came from the ledger goes through record.Printable.
func (rc *Receipt) Text(w io.Writer) error { return rc.text(w, false) }

// Short writes the layout `tego receipt` prints by default: Text with a summary on top, and the sections that say
// nothing happened (no connection, nothing asked, a stall that never came, the tests and the model calls that this run
// did not record) folded into that summary and one line, "Not recorded for this run". Every fact of a section it folds
// is said there; `tego receipt --verbose` is Text.
func (rc *Receipt) Short(w io.Writer) error { return rc.text(w, true) }

// text writes the sections in order; short folds the ones that say nothing happened into the summary.
func (rc *Receipt) text(w io.Writer, short bool) error {
	var b strings.Builder
	rc.headerText(&b)
	b.WriteString(rc.BaselineText())
	if short {
		rc.summaryText(&b)
	}
	rc.timeTakenText(&b)
	rc.filesText(&b, short)
	rc.activityText(&b, short)
	rc.refusalsText(&b, short)
	rc.refusalsOverTimeText(&b, short)
	rc.stallText(&b, short)
	foldTests := short && !rc.Tests.Recorded
	if !foldTests {
		b.WriteString("\nTests result\n")
		fmt.Fprintf(&b, "  %s.\n", capital(rc.Tests.Note))
	}
	rc.asksText(&b, short)
	foldTokens := short && !rc.Tokens.Recorded && rc.Tokens.CostText == ""
	if foldTests || foldTokens {
		fmt.Fprintf(&b, "\nNot recorded for this run: %s.\n", rc.notRecordedWords(foldTests, foldTokens))
	}
	rc.tokensText(&b, foldTokens)
	rc.coverageText(&b)
	for _, n := range rc.Notes {
		fmt.Fprintf(&b, "\nNote: %s.\n", record.Printable(n))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// headerText is the run, its command and outcome, and the home-folder note.
func (rc *Receipt) headerText(b *strings.Builder) {
	p := record.Printable
	agent := rc.Agent
	if agent == "" {
		agent = "an agent"
	}
	fmt.Fprintf(b, "Receipt for run %s (%s)\n", p(rc.Run), p(agent))
	if len(rc.Command) > 0 {
		fmt.Fprintf(b, "  Command: %s\n", p(cut(strings.Join(rc.Command, " "), 100)))
	}
	fmt.Fprintf(b, "  Outcome: %s\n", rc.Outcome())
	if rc.EnvDropped > 0 {
		fmt.Fprintf(b, "  Not passed to the agent: %d %s of the shell that look like credentials (the record's run_start names them).\n",
			rc.EnvDropped, plural(rc.EnvDropped, "variable", "variables"))
	}
	if rc.home == "" && rc.sayNoHome {
		b.WriteString("  Home folder: this run's record does not name one, so a path under a home folder prints whole, never as ~.\n")
	}
}

func (rc *Receipt) timeTakenText(b *strings.Builder) {
	b.WriteString("\nTime taken\n")
	fmt.Fprintf(b, "  %s", Duration(rc.Time.Seconds))
	if rc.Time.SoFar {
		b.WriteString(" so far")
	}
	if rc.Time.Note != "" {
		fmt.Fprintf(b, " (%s)", rc.Time.Note)
	}
	b.WriteString(".\n")
}

// filesText is "Files written", never "files changed": an allowed write-open is no proof that a byte changed.
func (rc *Receipt) filesText(b *strings.Builder, short bool) {
	b.WriteString("\nFiles written\n")
	f := rc.Files
	if !f.Recorded {
		fmt.Fprintf(b, "  %s.\n", capital(f.Note))
		return
	}
	fmt.Fprintf(b, "  %s written, %s created, %s deleted, %s renamed.\n",
		rc.countWords(len(f.Written)), rc.countWords(len(f.Created)), rc.countWords(len(f.Deleted)), rc.countWords(len(f.Renamed)))
	if short {
		rc.foldedPaths(b)
	} else {
		rc.listPaths(b, "Wrote", f.Written)
		rc.listPaths(b, "Created", f.Created)
		rc.listPaths(b, "Deleted", f.Deleted)
		rc.listRenames(b, f.Renamed)
	}
	if f.Truncated {
		fmt.Fprintf(b, "  The lists stop at %d paths each.\n", MaxPaths)
	}
	if f.Note != "" {
		fmt.Fprintf(b, "  %s.\n", capital(f.Note))
	}
}

func (rc *Receipt) listRenames(b *strings.Builder, renames []Rename) {
	for i, r := range renames {
		if i == maxListed {
			fmt.Fprintf(b, "    and %d more renames\n", len(renames)-maxListed)
			return
		}
		fmt.Fprintf(b, "    Renamed %s to %s\n", record.Printable(cutMiddle(rc.shortPath(r.From), 60)), record.Printable(cutMiddle(rc.shortPath(r.To), 60)))
	}
}

// refusalsText is "Refused actions": the count, the groups, the same-file notes, the first ten lines, and what each
// says to learn, then the name blocks and lift notes. The short layout lists equal refusals once (refusalLines).
func (rc *Receipt) refusalsText(b *strings.Builder, short bool) {
	p := record.Printable
	loc := receiptClock()
	rf := rc.Refusals
	if len(rf.List) > 0 {
		b.WriteString("\nRefused actions" + timesIn(rf.List[0].TS, loc) + "\n")
	} else {
		b.WriteString("\nRefused actions\n")
	}
	if rf.Total == 0 {
		fmt.Fprintf(b, "  %s\n", rc.RefusedWords())
	} else {
		tried := rf.Total - rc.lookupAttempts
		fmt.Fprintf(b, "  Tego refused %d %s%s.\n", tried, plural(tried, "action", "actions"), rc.LookupAttemptsAfter())
		if w := rc.RefusedWords(); w != "" {
			fmt.Fprintf(b, "  %s\n", w)
		}
		for _, g := range rc.RefusalGroups() {
			fmt.Fprintf(b, "    %4d  %s (%s)\n", g.Count, p(g.Words), p(g.Reason))
		}
		for _, s := range rc.SameFile() {
			fmt.Fprintf(b, "    %s: refused, %s (%d %s)\n", p(rc.shortPath(s.Path)), p(s.Note), s.Count, plural(s.Count, "time", "times"))
		}
		lines := rc.refusalLines(short)
		left, folded := rf.Total, false
		for i, l := range lines {
			if i == maxListed {
				break
			}
			r := l.Refusal
			left -= l.count
			times := ""
			if l.count > 1 {
				folded = true
				more := ""
				if rf.ListTruncated {
					more = " or more"
				}
				times = fmt.Sprintf(", %d times%s, last %s", l.count, more, timeIn(l.last, rf.List[0].TS, loc))
			}
			fmt.Fprintf(b, "    %s  %s %s%s  %s (%s)%s\n", timeIn(r.TS, rf.List[0].TS, loc), p(record.RefusedOpWord(r.Op, r.Rule)), p(cutMiddle(rc.shortTarget(r.Target), 70)),
				TriedWords(r), p(rc.refusalWords(r)), p(r.Reason), times)
			if words := rc.SocketWords(r); words != "" {
				fmt.Fprintf(b, "      %s\n", p(words))
			}
			if words := rc.LearnWords(r); words != "" {
				fmt.Fprintf(b, "      %s\n", p(words))
			}
		}
		switch {
		case len(lines) > maxListed, short && rf.ListTruncated:
			fmt.Fprintf(b, "    and %d more; tego events %s --verdict refused lists them all\n", left, p(rc.Run))
		case folded:
			fmt.Fprintf(b, "    tego events %s --verdict refused lists them all\n", p(rc.Run))
		}
	}
	for _, n := range rc.NameBlocks() {
		fmt.Fprintf(b, "  %s\n", p(n.words()))
	}
	for _, l := range rc.LiftNotes() {
		fmt.Fprintf(b, "  %s\n", p(l.words()))
	}
}

// refusalsOverTimeText is skipped by the short layout for a refusal count of 0 or 1, which has no shape over time.
func (rc *Receipt) refusalsOverTimeText(b *strings.Builder, short bool) {
	rf := rc.Refusals
	if short && rf.Total <= 1 {
		return
	}
	b.WriteString("\nRefusals over time\n")
	if rf.Total == 0 {
		fmt.Fprintf(b, "  %s\n", NoneOverTime)
	} else {
		fmt.Fprintf(b, "  Per minute from the start: %s\n", overTime(rc.OverTime.Counts))
	}
}

// stallText is skipped by the short layout when the stall never came.
func (rc *Receipt) stallText(b *strings.Builder, short bool) {
	st := rc.Stall
	if short && st.Windows == 0 && !st.EndedByStall {
		return
	}
	b.WriteString("\nStall minutes\n")
	if st.Windows == 0 {
		fmt.Fprintf(b, "  No quiet stretch of %s or more.\n", Duration(st.ThresholdSeconds))
	} else {
		fmt.Fprintf(b, "  %s minutes quiet, in %d %s of %s or more.\n", strconv.FormatFloat(st.Minutes, 'f', -1, 64), st.Windows,
			plural(st.Windows, "stretch", "stretches"), Duration(st.ThresholdSeconds))
	}
	if st.EndedByStall {
		b.WriteString("  The stall limit ended the run.\n")
	}
	if st.Note != "" {
		fmt.Fprintf(b, "  Partial: %s.\n", st.Note)
	}
}

// asksText is "Times it asked you", and the root-only approval authority notice before it. A run that never asked is
// said in the summary of the short layout ("Asked you 0 times"), not in a section.
func (rc *Receipt) asksText(b *strings.Builder, short bool) {
	p := record.Printable
	loc := receiptClock()
	if rc.LocalApprovalAuthority != nil {
		b.WriteString("\nLocal approval authority: root-only\n  Only root may answer once; run the approval as root from a terminal outside any governed run.\n")
	}
	a := rc.Asks
	if a.Asked == 0 && short {
		return
	}
	if len(a.List) > 0 {
		b.WriteString("\nTimes it asked you" + timesIn(a.List[0].TS, loc) + "\n")
	} else {
		b.WriteString("\nTimes it asked you\n")
	}
	if a.Asked == 0 {
		b.WriteString("  It never asked.\n")
		return
	}
	fmt.Fprintf(b, "  It asked %d %s: %d approved, %d denied, %d timed out, %d answered with another file, %d not answered.\n",
		a.Asked, plural(a.Asked, "time", "times"), a.Approved, a.Denied, a.TimedOut, a.Alternates, a.Unanswered)
	if n := a.Standing(); n > 0 {
		fmt.Fprintf(b, "  %d of them took an answer given for always, so nobody was asked again.\n", n)
	}
	if rc.LocalApprovalAuthority != nil {
		b.WriteString("  These are recorded answers. Approval does not establish delivery or operation completion; read the action and refusal lines for the effect.\n")
	}
	for i, q := range a.List {
		if i == maxListed {
			fmt.Fprintf(b, "    and %d more\n", len(a.List)-maxListed)
			break
		}
		ans := q.Answer
		if ans == "" {
			ans = "not answered"
		} else if ans == "approved" && q.Actor != nil {
			ans = "approval recorded; operation completion is separate"
		}
		fmt.Fprintf(b, "    %s  %s %s  %s", timeIn(q.TS, a.List[0].TS, loc), p(q.Op), p(cutMiddle(rc.shortTarget(record.AskTargetWords(q.Rule, q.Target)), 60)), ans)
		if rc.LocalApprovalAuthority != nil {
			fmt.Fprintf(b, "  %s", p(ApprovalIdentity(q.AnswerAuthority)))
		} else if q.By != "" {
			fmt.Fprintf(b, " by %s after %ss", p(askproto.ByWords(q.By)), strconv.FormatFloat(q.AfterS, 'f', 1, 64))
		}
		b.WriteString("\n")
		if words := record.CoversCreateWords(q.Op, q.CoversCreate && q.Answer == "approved"); words != "" {
			fmt.Fprintf(b, "      %s\n", words)
		}
	}
}

// tokensText is "Tokens and model calls" and the cost line; folded, the short layout says neither.
func (rc *Receipt) tokensText(b *strings.Builder, folded bool) {
	t := rc.Tokens
	switch {
	case folded:
	case !t.Recorded:
		b.WriteString("\nTokens and model calls\n")
		fmt.Fprintf(b, "  %s.\n", capital(t.Note))
	default:
		b.WriteString("\nTokens and model calls\n")
		fmt.Fprintf(b, "  %d model %s; tokens: %d in, %d out, %d cache read, %d cache write.\n", t.ModelCalls,
			plural(t.ModelCalls, "call", "calls"), t.In, t.Out, t.CacheRead, t.CacheWrite)
		if t.Note != "" {
			fmt.Fprintf(b, "  %s.\n", capital(t.Note))
		}
	}
	switch {
	case t.CostText == "":
	case t.Unpriced == t.Metered:
		fmt.Fprintf(b, "  Cost: not estimated; no price covered the %d metered %s.\n", t.Metered, plural(t.Metered, "response", "responses"))
	default:
		fmt.Fprintf(b, "  Cost: %s.\n", t.CostText)
	}
}

// coverageText says whether every field was read off a ledger that records it, and what was not.
func (rc *Receipt) coverageText(b *strings.Builder) {
	p := record.Printable
	b.WriteString("\nCoverage\n")
	if rc.Coverage.Complete {
		b.WriteString("  Complete: every field above was read off a ledger that records it.\n")
	} else {
		// A gap whose note its own section already printed is not repeated here (the tokens note was said twice); the
		// JSON's coverage still lists every gap.
		said := map[string]bool{"files": !rc.Files.Recorded || rc.Files.Note != "", "tokens": !rc.Tokens.Recorded || rc.Tokens.Note != "", "stall": rc.Stall.Note != ""}
		left := 0
		for _, g := range rc.Coverage.Gaps {
			if said[g.Field] && g.Why != "" && !strings.HasPrefix(g.Why, "each list stops") {
				continue
			}
			if g.DeclaredTierLimit() {
				// What the tier does by design, in its own words: no level, since nothing of this run was lost.
				fmt.Fprintf(b, "  %s: %s.\n", g.Field, p(g.Why))
				left++
				continue
			}
			why := p(g.Why)
			if kinds := rc.GapKinds[g.Code]; kinds != "" {
				why += ": " + p(kinds)
			}
			fmt.Fprintf(b, "  %s (%s): %s.\n", g.Field, g.EffectiveLevel(), why)
			left++
		}
		if left == 0 {
			b.WriteString("  Partial: the notes in the sections above say what this run's record could not cover.\n")
		}
	}
	if fr := rc.Coverage.FrozenText(); fr != "" {
		fmt.Fprintf(b, "  %s\n", fr)
	}
}

// TimeText is the time taken in words, "so far" for a live run.
func (rc *Receipt) TimeText() string {
	s := Duration(rc.Time.Seconds)
	if rc.Time.SoFar {
		s += " so far"
	}
	if rc.Time.Note != "" {
		s += " (" + rc.Time.Note + ")"
	}
	return s
}

// StallText is the stall minutes in words.
func (rc *Receipt) StallText() string {
	st := rc.Stall
	if st.Windows == 0 {
		return "No quiet stretch of " + Duration(st.ThresholdSeconds) + " or more"
	}
	return fmt.Sprintf("%s minutes quiet, in %d %s of %s or more", strconv.FormatFloat(st.Minutes, 'f', -1, 64), st.Windows,
		plural(st.Windows, "stretch", "stretches"), Duration(st.ThresholdSeconds))
}

// OverTimeText is the refusals per minute, at most 12 numbers.
func (rc *Receipt) OverTimeText() string { return overTime(rc.OverTime.Counts) }

// Outcome is the run's end in a few words.
func (rc *Receipt) Outcome() string {
	switch {
	case !rc.Ended && rc.Time.Note == "":
		return "still running"
	case !rc.Ended:
		return "no end recorded (the run was lost or is still running)"
	case rc.ExitCode != nil:
		return "exited with code " + strconv.Itoa(*rc.ExitCode)
	case rc.EndReason == record.RunEndSignal && rc.Escalated:
		return "ended by signal " + strconv.Itoa(rc.Signal) + ", then killed by Tego"
	case rc.EndReason == record.RunEndSignal:
		return "ended by signal " + strconv.Itoa(rc.Signal)
	case rc.EndReason == record.RunEndExecFailed:
		return "the command could not be started"
	case rc.EndReason == record.RunEndLimit:
		return "stopped by a limit in its contract"
	case rc.EndReason == record.RunEndStopped:
		return "stopped by a person"
	case rc.EndReason == record.RunEndOOM:
		return "killed: out of memory"
	case rc.EndReason == record.RunEndPids:
		return "stopped: too many processes"
	}
	return "ended: " + record.Printable(rc.EndReason)
}

// ruleText names the rule that refused an action in words: the default deny, which the ledger records as rule
// "unmatched", reads "no rule allows it", as the agent's own sentence does (reason.Text); the ledger value is unchanged.
func ruleText(r string) string {
	switch r {
	case "":
		return "no rule named"
	case "unmatched":
		return "no rule allows it"
	}
	return r
}

func (rc *Receipt) listPaths(b *strings.Builder, verb string, paths []string) {
	for i, s := range paths {
		if i == maxListed {
			fmt.Fprintf(b, "    and %d more\n", len(paths)-maxListed)
			return
		}
		fmt.Fprintf(b, "    %s %s\n", verb, record.Printable(cutMiddle(rc.shortPath(s), 90)))
	}
}

// The words of tego's built-in refusal of setsockopt(TCP_ULP) (builtInULP): kernel TLS, which OpenSSL tries and falls
// back from (once per HTTPS run of Python on Ubuntu 24.04), and any other name, which is not called kernel TLS (smc
// turns a TCP socket into another family). Each has a long form for the receipt and a short kind for tego run's summary
// and the dashboard. The words say what a TLS library does, not what this caller did: the record holds the name the
// supervisor read after its decision, which the agent can change, and the root tiers' line may be an io_uring call.
const (
	ulpTLSKind  = "built in: kernel TLS"
	ulpTLSWords = `built in, no rule allows it: kernel TLS (TCP_ULP "tls") is refused under a net: section, and a ` +
		`TLS library such as OpenSSL falls back to its own TLS`
	ulpOtherKind  = "built in: TCP upper-layer protocol"
	ulpOtherWords = "built in, no rule allows it: every TCP upper-layer protocol is refused under a net: section, " +
		"since one can turn an allowed socket into another kind"
)

// builtInULP reports whether a refusal is tego's built-in refusal of setsockopt(TCP_ULP), and whether it names kernel
// TLS. Under a net: section tego refuses every upper-layer protocol whatever the contract says (ADR 0018 (7)), and both
// writers, the supervisor and the root tiers' cgroup/setsockopt, spell it alike (record.SocketOption): op setsockopt,
// target TCP_ULP, rule unmatched, reason net-not-allowed. The record's rule is the default deny's, so "no rule
// allows it" alone would read as if one could. The record is unchanged: this is for the words only.
func builtInULP(op, target, rule, reason string) (tls, ok bool) {
	if op != "setsockopt" || rule != "unmatched" || reason != string(record.ReasonNetNotAllowed) {
		return false, false
	}
	name, ok := strings.CutPrefix(target, "TCP_ULP ")
	if !ok && target != "TCP_ULP" {
		return false, false
	}
	return name == `"tls"`, true
}

// BuiltInKind is a listed refusal's built-in kind ("built in: kernel TLS", BuiltInRefusal), or "" for any other
// refusal: the dashboard's Receipt tab names it so, as tego run's summary does.
func (rc *Receipt) BuiltInKind(r Refusal) string {
	return BuiltInRefusal(r.Op, r.Target, r.Rule, r.Reason)
}

// BuiltInRefusal is one refused line's built-in kind (builtInULP: "built in: kernel TLS", or "built in: TCP
// upper-layer protocol" for another name), or "" for any other line. It is the one rule every page that names a single
// line's rule reads (the dashboard's Logs, a run's timeline and Refusals tab, Detections), so none of them calls tego's
// built-in refusal "Not in contract" while the receipt calls it built in. op and target are the line's as the receipt
// and the dashboard read them: op setsockopt, target the record's TCP_ULP words.
func BuiltInRefusal(op, target, rule, reason string) string {
	if tls, ok := builtInULP(op, target, rule, reason); ok && tls {
		return ulpTLSKind
	} else if ok {
		return ulpOtherKind
	}
	return ""
}

// BuiltInWords is one refused line's built-in refusal in the receipt's own words (builtInULP: "built in, no rule allows
// it: kernel TLS (TCP_ULP "tls") is refused under a net: section, ..."), or "" for any other line: the sentence tego
// receipt prints for it, which the dashboard's Logs row says under the line in place of the default deny's reason
// ("not on the allowed hosts"), so the two never word one refusal two ways.
func BuiltInWords(op, target, rule, reason string) string {
	if tls, ok := builtInULP(op, target, rule, reason); ok && tls {
		return ulpTLSWords
	} else if ok {
		return ulpOtherWords
	}
	return ""
}

// NoneOverTime is the refusals-over-time part of a receipt that counts no refusal, on `tego receipt` and the
// dashboard's Receipt tab alike: there is nothing to draw, and RefusedWords says what that count leaves out.
const NoneOverTime = "None to show."

// RefusedWords is what a receipt says beside its refusal count, the same sentence on `tego receipt` and the
// dashboard's Receipt tab. With no refusal: "Nothing was refused.", or, when a read this run refused leaves no line
// (RefusedReadsUnrecorded), that no recorded action was refused and why. With refusals: that a refused read is not
// counted, when it leaves no line, else "".
func (rc *Receipt) RefusedWords() string {
	w := RefusedSentence(rc.Refusals.Total, rc.RefusedReadsUnrecorded())
	if rc.ExecsDecisionLost == 0 {
		return w
	}
	if rc.Refusals.Total == 0 && w == "Nothing was refused." {
		// An exec that failed with permission denied and lost its decision record may have been refused by Tego: the
		// sentence does not say nothing was.
		w = "No refusal was recorded."
	}
	return strings.TrimSpace(w + " " + rc.DecisionLostWords())
}

// DecisionLostWords is what a receipt says of the execs that failed with permission denied and whose decision record the
// run lost (ExecsDecisionLost): that they are counted as neither refused nor run, and why, on `tego receipt` and the
// dashboard's Receipt tab alike. "" when there is none.
func (rc *Receipt) DecisionLostWords() string {
	n := rc.ExecsDecisionLost
	if n == 0 {
		return ""
	}
	if rc.startMinor < record.MinorAttemptMarks {
		// Revision 41 (v0.2.0-rc.1 and rc.2): the mark named the run's losses, so after one loss every later start that
		// failed with permission denied carries it, whatever the cause.
		return fmt.Sprintf("%d %s failed with permission denied and no record of what decided %s was read, while this run lost "+
			"records (see its gaps). The build that recorded this run marked every such start after its first loss, whatever the "+
			"cause, so the figure may include starts that another security module or a file's mode refused. Tego cannot say "+
			"whether its own rules or another security module refused %s, so %s counted as neither a refusal nor a program "+
			"that ran.", n, plural(n, "exec", "execs"), plural(n, "it", "them"), plural(n, "it", "them"),
			plural(n, "it is", "they are"))
	}
	return fmt.Sprintf("%d %s failed with permission denied and no record of what decided %s was read, while this run lost "+
		"records that may have held it (see its gaps). Tego cannot say whether its own rules or another security module refused %s, so %s counted "+
		"as neither a refusal nor a program that ran.", n, plural(n, "exec", "execs"), plural(n, "it", "them"),
		plural(n, "it", "them"), plural(n, "it is", "they are"))
}

// RefusedSentence is RefusedWords for a run that refused total lines and whose refused reads leave no line when
// readsUnrecorded (ReadsUnrecordedBy): the one rule for these words, which the dashboard's Refusals tab reads too for a
// run it has not built a receipt of.
func RefusedSentence(total int, readsUnrecorded bool) string {
	switch {
	case total == 0 && readsUnrecorded:
		return "No recorded action was refused; this run does not record refused reads (see Sensitive files read)."
	case total == 0:
		return "Nothing was refused."
	case readsUnrecorded:
		return "This run does not record refused reads, so a read it refused is not counted (see Sensitive files read)."
	}
	return ""
}

// RefusedSentenceRuns is RefusedSentence for a page that adds up several runs (Detections, Refusals by hour, the
// Overview): unrecorded of them are runs whose refused reads leave no line (ReadsUnrecordedBy). It says what a run's own
// page and receipt say, with "one run" or "some runs" for "this run", so no page of every run says "Nothing refused"
// where a refused read is missing (TestRefusedSentenceRunsIsRefusedSentenceForSeveralRuns holds the two together);
// "" with refusals and no such run.
func RefusedSentenceRuns(total, unrecorded int) string {
	switch {
	case unrecorded <= 0:
		return RefusedSentence(total, false)
	case total == 0 && unrecorded == 1:
		return "No recorded action was refused; one run does not record refused reads (see Sensitive files read)."
	case total == 0:
		return "No recorded action was refused; some runs do not record refused reads (see Sensitive files read)."
	case unrecorded == 1:
		return "One run does not record refused reads, so a read it refused is not counted (see Sensitive files read)."
	}
	return "Some runs do not record refused reads, so a read they refused is not counted (see Sensitive files read)."
}

// routineWords are the routine calls a receipt counts apart from its places, in words: the system lookups any
// program makes, and the socket calls that name no place. Neither is a place the run connected to.
func (rc *Receipt) routineWords() []string {
	var routine []string
	if rc.SystemLookups > 0 {
		routine = append(routine, fmt.Sprintf("%d %s (the name and user lookups any program makes)", rc.SystemLookups,
			plural(rc.SystemLookups, "routine system lookup", "routine system lookups")))
	}
	if rc.RoutineSockets > 0 {
		routine = append(routine, fmt.Sprintf("%d %s (disconnects with AF_UNSPEC, the kernel's netlink socket, address lookups that cannot send)", rc.RoutineSockets,
			plural(rc.RoutineSockets, "routine socket call that names no place", "routine socket calls that name no place")))
	}
	return routine
}

// NoConnectionWords is the Connections part of a receipt that lists no place, the same sentence on `tego receipt` and
// the dashboard's Receipt tab: "None recorded.", or "None, besides" the routine calls it counted apart. It is "" when
// the receipt lists a place (RoutineAlsoWords then says the routine calls).
func (rc *Receipt) NoConnectionWords() string {
	if len(rc.Connections) > 0 {
		return ""
	}
	if routine := rc.routineWords(); len(routine) > 0 {
		return "None, besides " + strings.Join(routine, " and ") + "."
	}
	return "None recorded."
}

// RoutineAlsoWords are the lines under a receipt's places, one per routine count: "Also 3 routine system lookups (...),
// not counted above." None when the receipt lists no place (NoConnectionWords then names them).
func (rc *Receipt) RoutineAlsoWords() []string {
	if len(rc.Connections) == 0 {
		return nil
	}
	var also []string
	for _, r := range rc.routineWords() {
		also = append(also, "Also "+r+", not counted above.")
	}
	return also
}

// TriedWords is " (tried N places)" after the program a refusal names when that refusal stands for a whole program search
// (Refusal.Tried), and "" for every other: the one place the words are made, so every layout says the same.
func TriedWords(r Refusal) string {
	if r.Tried < 2 {
		return ""
	}
	return fmt.Sprintf(" (tried %d places)", r.Tried)
}

// refusalWords is a listed refusal's rule in words (RuleWords), or a built-in TCP_ULP refusal's (builtInULP).
func (rc *Receipt) refusalWords(r Refusal) string {
	if w := BuiltInWords(r.Op, r.Target, r.Rule, r.Reason); w != "" {
		return w
	}
	return rc.RuleWords(r.Rule)
}

// RefusalGroup is one line of the refusals by rule as a person reads them: Refusals.ByRule, but with tego's built-in
// TCP_ULP refusals (builtInULP) apart from the default deny that the record names them by. Words is the receipt's
// (RuleWords, or the built-in's sentence) and Kind the short form tego run's summary prints (the rule's name without
// its entry, or the built-in's few words). Rule is the rule the record names (unmatched for a built-in one), and
// BuiltIn says the group is a built-in TCP_ULP refusal, which the dashboard names by its Kind.
type RefusalGroup struct {
	Kind, Words, Rule, Reason string
	Count                     int
	BuiltIn                   bool
}

// RefusalGroups is Refusals.ByRule in words, most first: the counts sum to Refusals.Total as ByRule's do, and only the
// default deny's net-not-allowed line is split, its built-in TCP_ULP refusals named apart.
func (rc *Receipt) RefusalGroups() []RefusalGroup {
	var gs []RefusalGroup
	for _, r := range rc.Refusals.ByRule {
		n := r.Count
		if r.Rule == "unmatched" && r.Reason == string(record.ReasonNetNotAllowed) {
			for _, u := range []struct {
				kind, words string
				n           int
			}{{ulpTLSKind, ulpTLSWords, rc.ulpTLS}, {ulpOtherKind, ulpOtherWords, rc.ulpOther}} {
				if u.n = min(u.n, n); u.n > 0 {
					gs = append(gs, RefusalGroup{Kind: u.kind, Words: u.words, Rule: r.Rule, Reason: r.Reason, Count: u.n, BuiltIn: true})
					n -= u.n
				}
			}
		}
		if n > 0 {
			words := rc.RuleWords(r.Rule)
			kind, _, _ := strings.Cut(words, "[")
			gs = append(gs, RefusalGroup{Kind: kind, Words: words, Rule: r.Rule, Reason: r.Reason, Count: n})
		}
	}
	sort.SliceStable(gs, func(i, j int) bool { return gs[i].Count > gs[j].Count })
	return gs
}

// RuleWords is a refusing rule as the receipt names it (ruleText), with a path inside its brackets shortened as
// ShortPath does: "no rule allows it", "fs.deny_read[~/.ssh/]". tego run's end summary uses it.
func (rc *Receipt) RuleWords(r string) string {
	name, rest, ok := strings.Cut(r, "[")
	entry, ok2 := strings.CutSuffix(rest, "]")
	if !ok || !ok2 || !strings.HasPrefix(entry, "/") {
		return ruleText(r)
	}
	slash := strings.HasSuffix(entry, "/") && len(entry) > 1
	short := rc.shortPath(strings.TrimSuffix(entry, "/"))
	if slash {
		short += "/"
	}
	return name + "[" + short + "]"
}

// ShortPath is p as the text layout prints it (shortPath).
func (rc *Receipt) ShortPath(p string) string { return rc.shortPath(p) }

// shortPath is p as a person reads it: relative to the run's working folder when under it, ~/... under Options.Home,
// else whole. A path that only shares a prefix with the folder (/p/proj-old under /p/proj) stays whole.
func (rc *Receipt) shortPath(p string) string {
	if rel, ok := under(p, rc.Cwd); ok {
		if rel == "" {
			return "."
		}
		return rel
	}
	if rel, ok := under(p, rc.home); ok {
		if rel == "" {
			return "~"
		}
		return "~/" + rel
	}
	return p
}

// shortTarget is shortPath over a refusal's or an ask's target: a path, "from -> to" for a rename, or a
// destination (left as it is, since it is not under a folder).
func (rc *Receipt) shortTarget(s string) string {
	if from, to, ok := strings.Cut(s, " -> "); ok {
		return rc.shortPath(from) + " -> " + rc.shortPath(to)
	}
	return rc.shortPath(s)
}

// under reports whether p is dir or inside it, and the rest of p below dir.
func under(p, dir string) (string, bool) {
	dir = strings.TrimRight(dir, "/")
	if dir == "" || !strings.HasPrefix(p, "/") {
		return "", false
	}
	if p == dir {
		return "", true
	}
	rest, ok := strings.CutPrefix(p, dir+"/")
	return rest, ok
}

// activityText writes the Connections, Programs run and Sensitive files read sections.
func (rc *Receipt) activityText(b *strings.Builder, short bool) {
	p := record.Printable
	// The routine counts are neither a place the run connected to; the dashboard's Receipt tab prints the same words.
	none := rc.NoConnectionWords()
	if !short || none == "" || rc.ConnectionsNote != "" {
		b.WriteString("\nConnections\n")
	}
	if none != "" {
		if !short || rc.ConnectionsNote != "" {
			fmt.Fprintf(b, "  %s\n", none)
		}
	} else {
		fmt.Fprintf(b, "  %s\n", rc.ConnectionSummary())
		for _, c := range rc.Connections {
			fmt.Fprintf(b, "    %s  %d  %s\n", p(cutMiddle(c.Destination, 60)), c.Count, verdictWords(c.Verdicts))
		}
		if rc.ConnectionsMore > 0 {
			fmt.Fprintf(b, "    and %d other identified places; tego events %s --kind net lists every attempt\n", rc.ConnectionsMore, p(rc.Run))
		}
		for _, also := range rc.RoutineAlsoWords() {
			fmt.Fprintf(b, "  %s\n", also)
		}
	}
	if rc.ConnectionsNote != "" {
		fmt.Fprintf(b, "  %s.\n", capital(rc.ConnectionsNote))
	}

	b.WriteString("\nPrograms run\n")
	if len(rc.Programs) == 0 {
		b.WriteString("  None recorded.\n")
	} else {
		fmt.Fprintf(b, "  %s\n", rc.ProgramSummary())
		for _, g := range rc.Programs {
			fmt.Fprintf(b, "    %s  %d\n", p(cutMiddle(rc.shortPath(g.Path), 70)), g.Count)
		}
		if rc.ProgramsMore > 0 {
			fmt.Fprintf(b, "    and %d other identified programs; tego events %s --kind exec lists every start\n", rc.ProgramsMore, p(rc.Run))
		}
	}

	b.WriteString("\nSensitive files read\n")
	switch {
	case len(rc.SensitiveReads) == 0 && rc.SensitiveReadsUnknown:
		fmt.Fprintf(b, "  %s\n", rc.UnlistedReadsWords())
	case len(rc.SensitiveReads) == 0:
		b.WriteString("  None: no file that looks like a secret, and none a read rule guards.\n")
	default:
		for i, s := range rc.SensitiveReads {
			if i == maxListed {
				fmt.Fprintf(b, "    and %d more\n", len(rc.SensitiveReads)-maxListed)
				break
			}
			fmt.Fprintf(b, "    %s  %d  %s\n", p(cutMiddle(rc.shortPath(s.Path), 70)), s.Verdicts.Total(), verdictWords(s.Verdicts))
		}
		if rc.SensitiveReadsTruncated {
			fmt.Fprintf(b, "  The list stops at %d files.\n", MaxPaths)
		}
	}
	if rc.SensitiveReadsNote != "" {
		fmt.Fprintf(b, "  %s.\n", capital(rc.SensitiveReadsNote))
	}
}

// verdictWords says what happened to an action's tries in plain words: one word when they all ended the same way,
// else the count of each.
func verdictWords(v Verdicts) string {
	words := []struct {
		n    int
		word string
	}{{v.Observed, "recorded, not blocked"}, {v.Allowed, "allowed"}, {v.Refused, "refused"}}
	var parts []string
	for _, w := range words {
		if w.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", w.n, w.word))
		}
	}
	if len(parts) == 1 {
		for _, w := range words {
			if w.n > 0 {
				return w.word
			}
		}
	}
	return strings.Join(parts, ", ")
}

// overTime renders the per-minute counts, regrouped into at most 12 columns.
func overTime(c []int) string {
	if len(c) == 0 {
		return "none"
	}
	per := 1
	for (len(c)+per-1)/per > 12 {
		per++
	}
	var parts []string
	for i := 0; i < len(c); i += per {
		n := 0
		for j := i; j < min(i+per, len(c)); j++ {
			n += c[j]
		}
		parts = append(parts, strconv.Itoa(n))
	}
	s := strings.Join(parts, " ")
	if per > 1 {
		s += fmt.Sprintf(" (each number is %d minutes)", per)
	}
	return s
}

func cut(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

// cutMiddle shortens s to n runes by cutting its middle, never its tail: a path's file name is the part a reader
// needs ("…/teleme…" hid which file was written). It keeps a third of the room for the head.
func cutMiddle(s string, n int) string {
	r := []rune(s)
	if len(r) <= n || n < 5 {
		return s
	}
	head := (n - 1) / 3
	tail := n - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// ConnectionSummary separates listed identities, unlisted known identities and
// attempts whose identities the bounded builder could not retain.
//
// An attempt the rules refused is no connection that was made: when any was refused, the summary says "attempts" and
// how many were refused, so "1 connection to 1 place" never stands for a connection that never happened (public issue
// 162). With the listed places short of the whole, the refused count is the listed places' and says "at least".
//
// DatagramSends, when the run sent any, are said apart: of the attempts, how many were UDP datagrams sent and how many
// only connected (a UDP connect sends nothing).
func (rc *Receipt) ConnectionSummary() string {
	refused := rc.ConnectionsRefused()
	if rc.ConnectionsMore == 0 && rc.ConnectionsOverflowAttempts == 0 {
		n := len(rc.Connections)
		places := fmt.Sprintf("%d %s%s", n, plural(n, "place", "places"), rc.sendsClause())
		switch {
		case refused == 0:
			return fmt.Sprintf("%d %s to %s.", rc.ConnectionTries, plural(rc.ConnectionTries, "connection", "connections"), places)
		case refused >= rc.ConnectionTries && rc.ConnectionTries == 1:
			return "1 connection attempt to " + places + ", refused."
		case refused >= rc.ConnectionTries:
			return fmt.Sprintf("%d connection attempts to %s, all refused.", rc.ConnectionTries, places)
		}
		return fmt.Sprintf("%d connection attempts to %s: %d made, %d refused.", rc.ConnectionTries, places, rc.ConnectionTries-refused, refused)
	}
	s := fmt.Sprintf("%d %s; %d listed %s", rc.ConnectionTries, plural(rc.ConnectionTries, "connection", "connections"), len(rc.Connections), plural(len(rc.Connections), "place", "places"))
	if rc.ConnectionsMore > 0 {
		s += fmt.Sprintf("; %d other identified places", rc.ConnectionsMore)
	}
	if rc.ConnectionsOverflowAttempts > 0 {
		s += fmt.Sprintf("; %d connection attempts beyond the identity limit", rc.ConnectionsOverflowAttempts)
	}
	if refused > 0 {
		s += fmt.Sprintf("; at least %d refused", refused)
	}
	return s + rc.sendsClause() + "."
}

// ConnectionsRefused is the refused attempts at the listed places (Connections): the dashboard's Connections heading
// says "attempts" instead of "connections" when it is not 0.
func (rc *Receipt) ConnectionsRefused() int {
	n := 0
	for _, c := range rc.Connections {
		n += c.Verdicts.Refused
	}
	return n
}

// sendsClause is " (S sent a UDP datagram, C only connected)" for a run that sent datagrams, else "".
func (rc *Receipt) sendsClause() string {
	if rc.DatagramSends == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d sent a UDP datagram, %d only connected)", rc.DatagramSends, rc.ConnectionTries-rc.DatagramSends)
}

// ProgramSummary describes starts of listed programs separately from overflow.
func (rc *Receipt) ProgramSummary() string {
	starts := 0
	for _, p := range rc.Programs {
		starts += p.Count
	}
	if rc.ProgramsMore == 0 && rc.ProgramsOverflowAttempts == 0 {
		n := len(rc.Programs)
		return fmt.Sprintf("%d %s, started %d %s.", n, plural(n, "program", "programs"), starts, plural(starts, "time", "times"))
	}
	s := fmt.Sprintf("%d listed %s, started %d %s", len(rc.Programs), plural(len(rc.Programs), "program", "programs"), starts, plural(starts, "time", "times"))
	if rc.ProgramsMore > 0 {
		s += fmt.Sprintf("; %d other identified programs", rc.ProgramsMore)
	}
	if rc.ProgramsOverflowAttempts > 0 {
		s += fmt.Sprintf("; %d program starts beyond the identity limit", rc.ProgramsOverflowAttempts)
	}
	return s + "."
}

// UnlistedReadsWords is the first line of "Sensitive files read" for a run whose list is empty because the run did not
// record every read. It says the one fact that is true, without alarm: the receipt cannot show that no secret file was
// read (the list is empty because nothing was recorded, not because nothing was read). At Basic protection it says why and
// what records reads; for any other cause it names no level.
func (rc *Receipt) UnlistedReadsWords() string {
	const cannotShow = "so this receipt cannot show that no secret file was read."
	if rc.Tier == string(backend.TierLandlock) {
		records := " tego run --record full records them."
		if backend.RootLevelsHere() {
			records = " A stronger level records them, and so does tego run --record full."
		}
		return "Not listed. " + backend.LevelName(backend.TierLandlock) + " protection does not record each file a run reads, " + cannotShow + records
	}
	return "Not listed. Tego did not record each file this run read, " + cannotShow + " tego run --record full records them."
}

// summaryText is the top of the short layout: what the run did in three lines, each a count the sections below spell out.
func (rc *Receipt) summaryText(b *strings.Builder) {
	p := record.Printable
	b.WriteString("\nIn short\n")
	switch f := rc.Files; {
	case !f.Recorded:
		b.WriteString("  File writes are not recorded for this run.\n")
	case len(f.Written) == 1 && len(f.Created)+len(f.Deleted)+len(f.Renamed) == 0 && !f.Truncated:
		fmt.Fprintf(b, "  Wrote 1 file: %s.\n", p(cutMiddle(rc.shortPath(f.Written[0]), 70)))
	default:
		wrote, sep := rc.WroteWords(), ","
		if strings.Contains(wrote, ",") {
			sep = ";"
		}
		fmt.Fprintf(b, "  Wrote %s%s created %s, deleted %s, renamed %s.\n", wrote, sep,
			rc.countWords(len(f.Created)), rc.countWords(len(f.Deleted)), rc.countWords(len(f.Renamed)))
	}
	rf := rc.Refusals
	switch {
	case rf.Total == 0:
		fmt.Fprintf(b, "  Refused 0 actions. %s\n", rc.RefusedWords())
	case rf.Total == 1 && len(rf.List) == 1 && rc.lookupAttempts == 0:
		r := rf.List[0]
		fmt.Fprintf(b, "  Refused 1 action: %s %s (%s).\n", p(record.RefusedOpWord(r.Op, r.Rule)), p(cutMiddle(rc.shortTarget(r.Target), 70)), p(rc.refusalWords(r)))
		if words := rc.SocketWords(r); words != "" {
			fmt.Fprintf(b, "  %s\n", p(words))
		}
	default:
		tried := rf.Total - rc.lookupAttempts
		fmt.Fprintf(b, "  Refused %d %s%s.", tried, plural(tried, "action", "actions"), rc.LookupAttemptsAfter())
		if n := rc.sysLookupRefusals; n > 0 {
			// A fetch that worked still shows these: glibc asks nscd first and falls back to its own resolver when refused.
			verb, noun := "were", "routine system lookups"
			if n == 1 {
				verb, noun = "was", "a routine system lookup"
			}
			fmt.Fprintf(b, " %d of them %s %s (the name-service socket and the like; a program refused one falls back to its own lookup).", n, verb, noun)
		}
		if g := rc.RefusalGroups(); len(g) > 0 {
			fmt.Fprintf(b, " Most: %s (%d).", p(g[0].Words), g[0].Count)
		}
		b.WriteString("\n")
		// A refused socket the built-in list names, said once each (the full list is under Refused actions).
		said := map[string]bool{}
		for _, r := range rf.List {
			if r.What != "" && !said[r.Target] && len(said) < 3 {
				said[r.Target] = true
				fmt.Fprintf(b, "  %s is %s.\n", p(cutMiddle(rc.shortTarget(r.Target), 70)), p(r.What))
			}
		}
	}
	conn := "connections: none"
	if rc.NoConnectionWords() == "" {
		conn = "connections: " + strings.TrimSuffix(rc.ConnectionSummary(), ".")
	}
	prog := "programs started: none recorded"
	if len(rc.Programs) > 0 {
		var names []string
		for i, g := range rc.Programs {
			if i == 3 {
				names = append(names, "...")
				break
			}
			names = append(names, p(cutMiddle(rc.shortPath(g.Path), 40)))
		}
		prog = "programs started: " + strings.Join(names, ", ")
	}
	asked := rc.Asks.OfAPerson()
	fmt.Fprintf(b, "  Asked you %d %s · %s · %s\n", asked, plural(asked, "time", "times"), conn, prog)
}

// notRecordedWords is what the short layout says in one line of the sections it folds when they are not recorded: the
// tests result, and the model calls and tokens, each with its own reason.
func (rc *Receipt) notRecordedWords(tests, tokens bool) string {
	reason := func(note string) string {
		note = strings.TrimPrefix(note, "not recorded: ")
		return strings.TrimPrefix(note, "Not recorded: ")
	}
	var parts []string
	if tests {
		parts = append(parts, "tests ("+reason(rc.Tests.Note)+")")
	}
	if tokens {
		parts = append(parts, "model calls and tokens ("+reason(rc.Tokens.Note)+")")
	}
	return strings.Join(parts, "; ")
}
