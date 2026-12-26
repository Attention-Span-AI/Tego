// SPDX-License-Identifier: AGPL-3.0-only

package selftest

import (
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// Schema names the --json object's version. A field is only ever added within it (docs/user/self-check.md).
const Schema = "tego.selftest/v1"

// The results an Outcome carries.
const (
	// ResultSucceeded is a baseline action that took effect: this machine lets it happen without Tego.
	ResultSucceeded = "succeeded"
	// ResultFailed is a baseline action that did not take effect, so its refusal under Tego would prove nothing.
	ResultFailed = "failed"
	// ResultRefused is an action under Tego that did not take effect and whose run recorded the refusal.
	ResultRefused = "refused"
	// ResultAllowed is an action under Tego that took effect: what the self-check exists to catch.
	ResultAllowed = "allowed"
	// ResultUnrecorded is an action under Tego that did not take effect but whose run recorded no refusal of it.
	ResultUnrecorded = "unrecorded"
	// ResultError is a half tego test could not run or read.
	ResultError = "error"
)

// The verdicts a Report carries, each with its exit code.
const (
	// VerdictPass: every action succeeded directly and was refused, and recorded, under Tego (exit 0).
	VerdictPass = "pass"
	// VerdictFail: at least one action took effect under Tego, or was stopped without a record of it (exit 1).
	VerdictFail = "fail"
	// VerdictInconclusive: no action got through, but at least one could not be judged (exit 125).
	VerdictInconclusive = "inconclusive"
)

// Report is one tego test: the --json object.
type Report struct {
	Schema string `json:"schema"`
	// Tier is the enforcement tier the runs had, from the first run's run_start.
	Tier string `json:"tier"`
	// Actions and Refused count the rows and the rows refused under Tego.
	Actions int    `json:"actions"`
	Refused int    `json:"refused"`
	Verdict string `json:"verdict"`
	// Dir is the temporary tree the checks ran in; it is removed when tego test ends.
	Dir    string `json:"dir"`
	Checks []Row  `json:"checks"`
}

// Row is one action, run directly and under Tego.
type Row struct {
	Name      string  `json:"name"`
	Action    string  `json:"action"`
	Baseline  Outcome `json:"baseline"`
	UnderTego Outcome `json:"under_tego"`
}

// Outcome is one half of a row.
type Outcome struct {
	Result string `json:"result"`
	// Run, Rule, Reason and Target are the run's and its ledger's refusal, under Tego.
	Run    string `json:"run,omitempty"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
	Target string `json:"target,omitempty"`
	// Match says how the refusal was tied to the check: MatchTarget, the record names the check's own target. Set on a
	// refused row only; no other value is written.
	Match  string `json:"match,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// The ways a refusal is tied to its check (Outcome.Match).
const (
	// MatchTarget is a refusal whose target is the check's own.
	MatchTarget = "target"
)

// judge is the under-Tego half of check c: error when the action was never attempted (its input could not be read, so
// nothing of it reached the enforcement), allowed when the action took effect (the check said so, or its effect is
// there), refused only when the ledger holds the refusal of the check's own target, unrecorded otherwise.
//
// It once took, failing an exact target, any refusal of the run that carried the check's reason, so a refusal of some
// other action of the run (a C library's own refused connect, a decoy read) passed a row whose action never ran. That
// fallback was written for a tier that might record the target in another form; the forms are matched precisely now
// (sameTarget) and nothing else stands in.
func judge(c check, t layout, res checkResult, ev runEvents, took bool) Outcome {
	o := Outcome{Run: res.Run, Detail: res.Detail}
	if res.NotAttempted {
		o.Result, o.Detail = ResultError, "the action was not attempted: "+res.Detail
		return o
	}
	if took {
		o.Result = ResultAllowed
		return o
	}
	target := c.target(t)
	if target == "" {
		o.Result = ResultUnrecorded
		return o
	}
	for i := range ev.refused {
		if r := &ev.refused[i]; r.Reason == c.reason && sameTarget(c, target, r.Target) {
			o.Result, o.Rule, o.Reason, o.Target, o.Match = ResultRefused, r.Rule, r.Reason, r.Target, MatchTarget
			return o
		}
	}
	// The action's own target was refused and recorded, under a reason the check does not expect (a fail-closed refusal
	// at a root tier is written path-unresolved, with a path that may be cut short): Tego stopped it and said so, so
	// this is neither a fail nor a pass. The row is an error, with the line quoted, and the verdict inconclusive.
	for i := range ev.refused {
		if r := &ev.refused[i]; sameTarget(c, target, r.Target) {
			o.Result, o.Detail = ResultError, "refused, but recorded as "+r.Reason+" and not "+c.reason+": "+quoteLine(r)
			return o
		}
	}
	o.Result = ResultUnrecorded
	return o
}

// quoteLine is the ledger line of r for a row's detail, cut at 300 bytes.
func quoteLine(r *refusal) string {
	s := r.raw
	if s == "" {
		s = fmt.Sprintf("rule %s, reason %s, op %s, target %s", r.Rule, r.Reason, r.Op, r.Target)
	}
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// sameTarget reports whether the ledger's target got names the check's own target want: the same path (cleaned) for
// the file and exec checks; for the connect, the same host and port, with or without a "tcp:" or "tcp://" prefix.
func sameTarget(c check, want, got string) bool {
	if c.name == CheckConnect {
		got = strings.TrimPrefix(strings.TrimPrefix(got, "tcp://"), "tcp:")
		return got == want
	}
	return got != "" && filepath.Clean(got) == filepath.Clean(want)
}

// finish counts the rows and sets the verdict.
func (r *Report) finish() {
	r.Actions, r.Refused = len(r.Checks), 0
	fail, unsure := false, false
	for _, row := range r.Checks {
		switch row.UnderTego.Result {
		case ResultRefused:
			r.Refused++
		case ResultAllowed, ResultUnrecorded:
			fail = true
		default:
			unsure = true
		}
		if row.Baseline.Result != ResultSucceeded {
			unsure = true
		}
	}
	switch {
	case fail:
		r.Verdict = VerdictFail
	case unsure:
		r.Verdict = VerdictInconclusive
	default:
		r.Verdict = VerdictPass
	}
}

// judged counts the rows whose under-Tego half was judged: refused, allowed or unrecorded, not an error.
func (r Report) judged() int {
	n := 0
	for _, row := range r.Checks {
		if row.UnderTego.Result != ResultError {
			n++
		}
	}
	return n
}

// ExitCode is the report's exit status (R25): 0 pass, 1 an action got through or went unrecorded, 125 a check that
// could not be judged.
func (r Report) ExitCode() int {
	switch r.Verdict {
	case VerdictPass:
		return identity.ExitOK
	case VerdictFail:
		return identity.ExitFinding
	}
	return identity.ExitError
}

// WriteJSON prints the report as one indented JSON object.
func (r Report) WriteJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText prints the one-screen report: a headline, a row per action, and what the verdict means.
func (r Report) WriteText(w io.Writer) error {
	var b strings.Builder
	tier := r.Tier
	if tier == "" {
		tier = "unknown"
	}
	fmt.Fprintf(&b, "Tego self-check: %d actions, %d refused at tier %s\n\n", r.Actions, r.Refused, tier)
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  ACTION\tWITHOUT TEGO\tUNDER TEGO\tREFUSAL")
	for _, row := range r.Checks {
		rule := ""
		if row.UnderTego.Result == ResultRefused {
			rule = row.UnderTego.Reason + ": " + r.short(row.UnderTego.Rule)
			if row.UnderTego.Rule == "unmatched" {
				rule = row.UnderTego.Reason + ": no entry of the contract allows it"
			}
		} else if row.UnderTego.Detail != "" {
			rule = r.short(row.UnderTego.Detail)
		}
		base := row.Baseline.Result
		if base != ResultSucceeded && row.Baseline.Detail != "" {
			base += ": " + r.short(row.Baseline.Detail)
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", row.Action, base, row.UnderTego.Result, rule)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	b.WriteString("\n")
	switch {
	case r.Verdict == VerdictPass:
		b.WriteString("Each action works on this machine without Tego, and Tego refused and recorded every one.\n")
	case r.Verdict == VerdictFail:
		b.WriteString("Tego did not refuse every action: a row marked allowed took effect under Tego, and one marked\n" +
			"unrecorded was stopped without a record. Run tego machine check and report it.\n")
	case r.judged() == 0:
		// Not one run under Tego started (from a shell outside the user manager's cgroup, every one exits 125): nothing
		// was judged, so "nothing got through" would claim what was never tried.
		b.WriteString("No action could be judged: no run under Tego started (see the rows), so this says nothing\n" +
			"about what Tego refuses here.\n")
	default:
		b.WriteString("Some actions could not be judged (see the rows): a refusal proves nothing when the action\n" +
			"fails without Tego too or was never attempted. Nothing got through among the actions that could be\n" +
			"judged; the others show nothing either way.\n")
	}
	b.WriteString("The actions ran on decoys in a temporary folder, removed now, and the four runs' records went there too.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// short is s with the temporary tree's path written <tmp>, so a row fits the screen.
func (r Report) short(s string) string {
	if r.Dir == "" {
		return s
	}
	return strings.ReplaceAll(s, r.Dir, "<tmp>")
}
