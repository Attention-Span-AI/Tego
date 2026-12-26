// SPDX-License-Identifier: AGPL-3.0-only

package record

import (
	jsonv2 "encoding/json/v2"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// The members of revision 43 that carry a person's standing ask answers across an agent's restarts (ask.remember):
// run_start.ask_remember, answer.standing_run, run_end.standing and the gap's standing block. A ledger below the revision
// refuses each of them [below-minor].
const (
	// StandingKeyVersion is the meaning of a standing key (operation, rule, target, second target). A build that
	// changes what a key means raises it, and an earlier run's answers then carry nowhere.
	StandingKeyVersion = 1

	// MaxStandingEntries bounds run_end.standing.entries: the most standing answers one run holds (ask.MaxStanding).
	MaxStandingEntries = 256

	// MaxStandingBytes bounds the encoded size of run_end.standing, well under the ledger's line bound (MaxLineBytes,
	// 2 MiB). The member stays on its line whatever its size (IsMVPField), so a writer that would pass the bound leaves
	// entries out and counts them (StandingLeftOut.TooLarge) rather than lose the run_end.
	MaxStandingBytes = 1 << 20

	// MaxStandingTarget bounds the target and the second target of an entry (PATH_MAX).
	MaxStandingTarget = 4096

	// MaxStandingText bounds an entry's operation and rule and a gap's detail and by.
	MaxStandingText = 1024
)

// The why values of a gap what=enforce about standing answers (GapPayload.Standing).
const (
	// GapStandingCarried says the run began with standing answers kept from the agent's newest earlier run
	// (standing.run, anchored as standing.head, standing.count answers).
	GapStandingCarried = "standing-carried"
	// GapStandingNotCarried says the run began with none although its contract asks to keep them; standing.detail
	// is the reason. It is not written for an agent's first run, where nothing stood.
	GapStandingNotCarried = "standing-not-carried"
	// GapStandingForgotten says a person took one standing answer back (standing.entry, standing.by); the answer is
	// removed only after this line is written.
	GapStandingForgotten = "standing-forgotten"
)

// StandingEntry is one standing answer: the person's "always" for an exact operation, rule and target, as the broker
// keys it.
type StandingEntry struct {
	// AskID is the ask whose answer the person gave with "always"; every later use cites it.
	AskID string `json:"ask_id"`
	// Run is the run the person answered in.
	Run string `json:"run"`
	// At is when the request was first held, never later than the answer.
	At       time.Time `json:"at"`
	Approved bool      `json:"approved"`
	Op       string    `json:"op"`
	Rule     string    `json:"rule"`
	Target   string    `json:"target"`
	Target2  string    `json:"target2,omitempty"`
	// CoversCreate is a yes whose question said that it also covers writing the name anew (AskPayload.CoversCreate).
	CoversCreate bool `json:"covers_create,omitempty"`
}

// StandingLeftOut counts what a run's summary did not pass on, by cause. Zero counts are not written.
type StandingLeftOut struct {
	// Expired are answers past their time at the run's end.
	Expired int `json:"expired,omitempty"`
	// Blocked are approvals left out because a live block that is not part of the run's fence was in the run's set at
	// its end, whether in force, waiting for its time or already over.
	Blocked int `json:"blocked,omitempty"`
	// Credential are approvals under an fs.ask_read rule that opens a built-in credential entry to asking: those are
	// asked once in every run.
	Credential int `json:"credential,omitempty"`
	// TooLarge are answers left out because the member would pass MaxStandingBytes; the newest answers are kept.
	TooLarge int `json:"too_large,omitempty"`
}

// StandingSummary is run_end.standing: what stood at the end of a run whose contract sets ask.remember, with every fact a
// later run is held to before it takes any of it. The line's own digest is anchored in chain.log, so the member is as
// proven as the line; the run_start is not, which is why the facts are repeated here.
type StandingSummary struct {
	KeyV int `json:"key_v"`
	// Identity names the agent across restarts (budgetwindow.Identity).
	Identity  string `json:"identity"`
	Contract  string `json:"contract"`
	Effective string `json:"effective"`
	// Commit names the build that wrote the member: its version, commit and kernel-program hash. An upgrade costs one more question.
	Commit string `json:"commit"`
	Tier   string `json:"tier"`
	UID    uint32 `json:"uid"`
	Host   string `json:"host"`
	// CommandSHA256 is the digest of the argv the run executed; the contract hash does not cover it.
	CommandSHA256   string `json:"command_sha256"`
	RunCommandGrant string `json:"run_command_grant,omitempty"`
	Cwd             string `json:"cwd"`
	// AfterRun and AfterHead name the run of the same agent that was the newest to have ended, in chain.log's order, when this
	// run started, and the head chain.log anchors for it; AfterFirst says the agent had none. A later run takes this summary
	// only when AfterRun is the run chain.log has for the agent just before this one: a run whose line was appended late or
	// again, or one that was live beside this one, breaks that chain and nothing is carried. A summary naming neither says its
	// start could not tell, and carries nothing.
	AfterRun   string          `json:"after_run,omitempty"`
	AfterHead  string          `json:"after_head,omitempty"`
	AfterFirst bool            `json:"after_first,omitempty"`
	Entries    []StandingEntry `json:"entries"`
	LeftOut    StandingLeftOut `json:"left_out"`
}

// StandingChange is the gap member of the three standing whys: which run the carried answers came from, why none
// carried, or the answer a person took back and who.
type StandingChange struct {
	// Run, Head and Count name the run the answers were carried from, the head chain.log anchors for it and how many
	// answers (standing-carried). The count is here and not the gap's own: that one counts events lost.
	Run   string `json:"run,omitempty"`
	Head  string `json:"head,omitempty"`
	Count int    `json:"count,omitempty"`
	// Detail is the reason nothing carried (standing-not-carried): a short code, a fact that changed or a run that
	// could not be read.
	Detail string `json:"detail,omitempty"`
	// Entry and By are the answer a person forgot and who did (standing-forgotten), by as an answer's by is written.
	Entry *StandingEntry `json:"entry,omitempty"`
	By    string         `json:"by,omitempty"`
}

// ValidateStandingEntry checks one entry as the broker would have admitted its request: ids, a run id, a plain
// operation, rule and targets in valid UTF-8, at most the bounds above.
func ValidateStandingEntry(e StandingEntry) error {
	switch {
	case !plainID(e.AskID):
		return fmt.Errorf("ask_id %q is not a plain id of 1 to %d bytes", e.AskID, MaxAskID)
	case !runIDRe.MatchString(e.Run):
		return fmt.Errorf("run %q is not a run id", e.Run)
	case e.At.IsZero():
		return fmt.Errorf("at is absent")
	case e.Op == "" || len(e.Op) > 64 || !utf8.ValidString(e.Op):
		return fmt.Errorf("op %q is not 1 to 64 bytes of UTF-8", e.Op)
	case len(e.Rule) > MaxStandingText || !utf8.ValidString(e.Rule):
		return fmt.Errorf("rule is more than %d bytes or not UTF-8", MaxStandingText)
	case e.Target == "" || len(e.Target) > MaxStandingTarget || !utf8.ValidString(e.Target):
		return fmt.Errorf("target is empty, more than %d bytes or not UTF-8", MaxStandingTarget)
	case len(e.Target2) > MaxStandingTarget || !utf8.ValidString(e.Target2):
		return fmt.Errorf("target2 is more than %d bytes or not UTF-8", MaxStandingTarget)
	case e.CoversCreate && !(e.Approved && FreesName(e.Op)):
		return fmt.Errorf("covers_create on an answer that is not a yes to a removal or a move")
	}
	return nil
}

// plainID is a non-empty id of at most MaxAskID bytes of UTF-8 with no space or control character.
func plainID(id string) bool {
	return id != "" && len(id) <= MaxAskID && utf8.ValidString(id) &&
		!strings.ContainsFunc(id, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) })
}

// validateStandingSummary checks run_end.standing, raw, on a line of a ledger at revision minor [standing]: refused
// below MinorAskResolverPath, within MaxStandingBytes, with the facts a later run compares all present, at most
// MaxStandingEntries entries each valid and none twice by its key, and counts that are not negative.
func validateStandingSummary(minor int, raw []byte) error {
	const f = "run_end.standing"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	if len(raw) > MaxStandingBytes {
		return fieldErr("standing", f, "%d bytes, more than %d", len(raw), MaxStandingBytes)
	}
	var s StandingSummary
	if err := decodeField(f, raw, &s); err != nil {
		return err
	}
	return validateStandingValue(f, s)
}

// ValidateStandingFacts checks the binding facts of s alone, with the rule the record applies to run_end.standing: what a
// run must be able to record before it keeps answers, so that the summary it writes at its end is never the reason its
// closing line is refused. The error is the record's own, and names the fact.
func ValidateStandingFacts(s StandingSummary) error { return s.checkFacts("run_end.standing") }

// checkFacts is the part of the summary's validation that reads the facts a later run is held to, and the run it was started
// after.
func (s StandingSummary) checkFacts(f string) error {
	switch {
	case s.KeyV < 1:
		return fieldErr("standing", f+".key_v", "%d is not a key version", s.KeyV)
	case s.Identity == "" || !shortText(s.Identity, 8192):
		return fieldErr("standing", f+".identity", "the agent's identity (its contract file or registry name) is empty, too long, or holds a control character")
	case !sha256Hex.MatchString(s.Contract) || !sha256Hex.MatchString(s.Effective) || !sha256Hex.MatchString(s.CommandSHA256):
		return fieldErr("standing", f, "a hash of the contract, the effective rules or the program is absent or malformed")
	case s.Commit == "" || !shortText(s.Commit, MaxStandingText):
		return fieldErr("standing", f+".commit", "the build is empty, too long, or holds a control character")
	case s.Tier == "" || !shortText(s.Tier, MaxStandingText):
		return fieldErr("standing", f+".tier", "the tier is empty, too long, or holds a control character")
	case s.Host == "" || !shortText(s.Host, 255):
		return fieldErr("standing", f+".host", "the host name is empty, too long, or holds a control character")
	case !shortText(s.RunCommandGrant, MaxStandingTarget):
		return fieldErr("standing", f+".run_command_grant", "the run-command grant is too long or holds a control character")
	case s.Cwd == "" || !shortText(s.Cwd, MaxStandingTarget):
		return fieldErr("standing", f+".cwd", "the folder is empty, too long, or holds a control character")
	case (s.AfterRun == "") != (s.AfterHead == "") || (s.AfterRun != "" && (!runIDRe.MatchString(s.AfterRun) || !IsID(s.AfterHead))) ||
		(s.AfterFirst && s.AfterRun != ""):
		return fieldErr("standing", f+".after_run", "names a run without its head, a run that is no run id, or both a run and first")
	}
	return nil
}

func validateStandingValue(f string, s StandingSummary) error {
	if err := s.checkFacts(f); err != nil {
		return err
	}
	switch {
	case s.Entries == nil || len(s.Entries) > MaxStandingEntries:
		return fieldErr("standing", f+".entries", "absent, or more than %d", MaxStandingEntries)
	case s.LeftOut.Expired < 0 || s.LeftOut.Blocked < 0 || s.LeftOut.Credential < 0 || s.LeftOut.TooLarge < 0:
		return fieldErr("standing", f+".left_out", "a negative count")
	}
	type key struct{ op, rule, target, target2 string }
	seen := make(map[key]bool, len(s.Entries))
	for i, e := range s.Entries {
		if err := ValidateStandingEntry(e); err != nil {
			return fieldErr("standing", f+".entries", "entry %d: %v", i, err)
		}
		k := key{e.Op, e.Rule, e.Target, e.Target2}
		if seen[k] {
			return fieldErr("standing", f+".entries", "entry %d names a key an earlier entry holds", i)
		}
		seen[k] = true
	}
	return nil
}

// shortText is s with at most max bytes of UTF-8 and no control character.
func shortText(s string, max int) bool {
	return len(s) <= max && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
}

// validateStandingGap checks a gap's standing block (raw, nil when absent) against the line's what, why and count
// [standing]: present exactly on the three standing whys, under what enforce, and holding what the why says.
func validateStandingGap(minor int, what, why string, count int, raw []byte) error {
	const f = "gap.standing"
	isStanding := why == GapStandingCarried || why == GapStandingNotCarried || why == GapStandingForgotten
	if raw == nil {
		if isStanding {
			return fieldErr("standing", f, "a why %q line without a standing block", why)
		}
		return nil
	}
	var c StandingChange
	if err := decodeField(f, raw, &c); err != nil {
		return err
	}
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	switch {
	case count != 0:
		return fieldErr("standing", f, "on a line with a count, which counts events lost")
	case !isStanding:
		return fieldErr("standing", f, "on a gap why %q, not one of the standing whys", why)
	case what != GapEnforce:
		return fieldErr("standing", f, "on a gap what %q, not %q", what, GapEnforce)
	}
	switch why {
	case GapStandingCarried:
		switch {
		case !runIDRe.MatchString(c.Run) || !IsID(c.Head):
			return fieldErr("standing", f, "a carried line names the run and the head chain.log anchors for it")
		case c.Detail != "" || c.Entry != nil || c.By != "":
			return fieldErr("standing", f, "a carried line holds only the run, its head and the count")
		case c.Count < 1 || c.Count > MaxStandingEntries:
			return fieldErr("standing", f+".count", "%d, not 1 to %d answers", c.Count, MaxStandingEntries)
		}
	case GapStandingNotCarried:
		switch {
		case c.Detail == "" || !shortText(c.Detail, MaxStandingText):
			return fieldErr("standing", f+".detail", "absent, too long or not plain text")
		case (c.Run != "" && !runIDRe.MatchString(c.Run)) || (c.Head != "" && !IsID(c.Head)):
			return fieldErr("standing", f, "the run or the head is malformed")
		case c.Entry != nil || c.By != "" || c.Count != 0:
			return fieldErr("standing", f, "a not-carried line holds a reason and nothing else")
		}
	case GapStandingForgotten:
		switch {
		case c.Entry == nil || c.By == "" || !shortText(c.By, MaxStandingText):
			return fieldErr("standing", f, "a forgotten line names the answer and who forgot it")
		case c.Run != "" || c.Head != "" || c.Detail != "" || c.Count != 0:
			return fieldErr("standing", f, "a forgotten line holds the answer and who forgot it, nothing else")
		}
		if err := ValidateStandingEntry(*c.Entry); err != nil {
			return fieldErr("standing", f+".entry", "%v", err)
		}
	}
	return nil
}

// validateAskRemember checks run_start's ask_remember, raw: a positive duration, refused below the revision.
func validateAskRemember(minor int, raw []byte) error {
	const f = "run_start.ask_remember"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var s string
	if err := decodeField(f, raw, &s); err != nil {
		return err
	}
	if d, err := time.ParseDuration(s); err != nil || d <= 0 || len(s) > 32 {
		return fieldErr("standing", f, "%q is not a positive duration", s)
	}
	return nil
}

// validateStandingRun checks an answer's standing_run, raw: the run id the answer was first given in, refused below the
// revision.
func validateStandingRun(minor int, raw []byte) error {
	const f = "answer.standing_run"
	if err := belowMinor(f, true, minor, MinorAskResolverPath); err != nil {
		return err
	}
	var s string
	if err := decodeField(f, raw, &s); err != nil {
		return err
	}
	if !runIDRe.MatchString(s) {
		return fieldErr("standing", f, "%q is not a run id", s)
	}
	return nil
}

// validateGapStanding is validateStandingGap on the what, why and count of the line's own members. A standing block moved to
// a blob is never read: the writer keeps the member on its line (IsMVPField).
func (e *Event) validateGapStanding(minor int, fields []field, raw []byte) error {
	var what, why string
	var count int
	for _, fl := range fields {
		switch fl.key {
		case "what":
			_ = jsonv2.Unmarshal(fl.val, &what)
		case "why":
			_ = jsonv2.Unmarshal(fl.val, &why)
		case "count":
			_ = jsonv2.Unmarshal(fl.val, &count)
		}
	}
	return validateStandingGap(minor, what, why, count, raw)
}
