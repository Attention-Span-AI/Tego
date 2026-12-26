// SPDX-License-Identifier: AGPL-3.0-only

package askproto

import (
	"encoding/hex"
	"errors"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// SocketName is the broker's socket in the run directory.
const SocketName = "ask.sock"

// Limits of one exchange.
const (
	// MaxPacket bounds a command packet.
	MaxPacket = 8 << 10
	// MaxResponse bounds a response packet; a reply that would be larger is sent as ResponseTooLarge.
	MaxResponse = 128 << 10
	// NonceLen is the hello nonce's length: 16 random bytes in lower-case hex.
	NonceLen = 32
	// Timeout bounds one exchange on either side.
	Timeout = 5 * time.Second
	// MaxAlternate bounds an alternate's path, PATH_MAX with its terminator.
	MaxAlternate = 4095
	// MaxSummaryTarget and MaxSummaryRule bound a listed request's target and rule (Summary); Detail returns
	// them whole.
	MaxSummaryTarget = 128
	MaxSummaryRule   = 64
)

// ResponseTooLarge is the reply the broker sends in place of one longer than MaxResponse.
const ResponseTooLarge = `{"error":"ask: response too large","code":"unavailable"}`

// Command actions.
const (
	ActionList   = "list"
	ActionDetail = "detail"
	ActionAnswer = "answer"
	// ActionStanding lists the standing answers the run holds; ActionForget takes one back, or all of them.
	ActionStanding = "standing"
	ActionForget   = "forget"
)

// Response error codes, one per sentinel error below.
const (
	CodeApprovalPolicyChanged = "approval-policy-changed"
	CodeOwnerOnly             = "owner-only"
	CodeNotPending            = "not-pending"
	CodeNotRememberable       = "not-rememberable"
	CodeStandingFull          = "standing-full"
	CodeStandingBusy          = "standing-busy"
	CodeNotStanding           = "not-standing"
	CodeNoAlternate           = "no-alternate"
	CodeBadAlternate          = "bad-alternate"
	CodeUnauthorized          = "unauthorized"
	CodeProtocol              = "protocol"
	CodeUnavailable           = "unavailable"
)

// The errors an exchange ends in. Their texts are on the wire (Response.Error), so they never change.
var (
	// ErrApprovalPolicyChanged names recovery when the pinned source no longer
	// matches or cannot be read. Before selection the ask remains pending; after
	// recording it ends with delivery refused.
	ErrApprovalPolicyChanged = errors.New("ask: the approval policy file changed since this run started; stop the run as root with tego stop <run>, then relaunch with the same ledger configuration")
	// ErrOwnerOnly leaves the ask pending and names the only answering authority.
	ErrOwnerOnly    = errors.New("ask: only root may answer once; run the approval as root from a terminal outside any governed run")
	ErrUnavailable  = errors.New("ask: unavailable")
	ErrNotPending   = errors.New("ask: request is no longer pending")
	ErrUnauthorized = errors.New("ask: unauthorized peer")
	ErrProtocol     = errors.New("ask: invalid protocol")
	// ErrNotRememberable answers an "always" that cannot be kept: the ask stays pending, so the human can
	// answer it once instead. A scored gate request and a content-bound hold are never remembered.
	ErrNotRememberable = errors.New("ask: this request cannot be remembered")
	// ErrStandingFull answers an "always" when the run already holds the most standing decisions it keeps.
	ErrStandingFull = errors.New("ask: too many standing decisions in this run")
	// ErrStandingBusy answers an "always" for a key whose standing answer another "always" has already chosen and is
	// still recording: the ask stays pending, and answering again after a moment either finds it resolved by that
	// answer or, if that answer did not stand, answerable.
	ErrStandingBusy = errors.New("ask: another always answer for the same operation, rule and target is being recorded")
	// ErrNotStanding answers a forget of an answer that does not stand: it was never given, was forgotten, has run out or
	// is not a person's to forget in this run.
	ErrNotStanding = errors.New("ask: that answer does not stand in this run")
	// ErrNoAlternate answers an alternate for a request that cannot take one: only a held file open can be
	// completed on another file. The ask stays pending.
	ErrNoAlternate = errors.New("ask: this request cannot be answered with an alternate file")
	// ErrBadAlternate answers an alternate the held open's own check refused (not a regular file, tego's own
	// state, a protected path, one the agent's credentials cannot open as asked). The ask stays pending.
	ErrBadAlternate = errors.New("ask: the alternate cannot be used")
)

// Command is the client's one packet.
type Command struct {
	Action  string `json:"action"`
	Nonce   string `json:"nonce"`
	AskID   string `json:"ask_id,omitempty"`
	Approve *bool  `json:"approve,omitempty"`
	// Remember asks that the answer also stand for the rest of the run (and for the agent's later runs, when its contract sets
	// ask.remember), for the same operation, rule and
	// exact target ("approve --always"). Only an answer may carry it.
	Remember *bool `json:"remember,omitempty"`
	// Alternate is the file a person names in place of a held open's target (`tego alternate`, ADR 0057): an
	// answer with approve false, the absolute clean path the command named the file by (ValidAlternate), shown to
	// the person only. The file itself is the one descriptor the packet passes (SCM_RIGHTS), opened by the
	// person's command when they named it: an answer with an alternate carries exactly one, and every other
	// packet none. Only an answer may carry it.
	Alternate *string `json:"alternate,omitempty"`
	// Via says where the person answered when the answering program is not their terminal: Via* below. It rides in
	// the answer line's by after the uid and pid ("uid:26743 pid:912 dashboard"), so the record says the answer
	// came through the dashboard and not that the dashboard's own process decided. It is the answering program's
	// claim, which the uid and pid beside it back; only an answer may carry it, and no other value is valid.
	Via string `json:"via,omitempty"`
	// All, on a forget, takes back every standing answer the run holds (`tego ask forget --all`); a forget names an
	// ask id or sets it, never both.
	All *bool `json:"all,omitempty"`
}

// The values of Command.Via.
const (
	// ViaDashboard is an answer given in the dashboard by the person signed in to it.
	ViaDashboard = "dashboard"
	// ViaDashboardRelay is the same, from a browser on another system that reached the dashboard through its relay
	// (a Windows browser, ADR 0123).
	ViaDashboardRelay = "dashboard relay"
)

// ValidVia reports whether v is a value Command.Via takes; "" (no claim) is valid.
func ValidVia(v string) bool { return v == "" || v == ViaDashboard || v == ViaDashboardRelay }

// Response is the broker's hello (Ready) or its reply: the pending requests (list), one request (detail), the
// decision (answer), or an error with its code.
type Response struct {
	Ready    string    `json:"ready,omitempty"`
	Pending  []Summary `json:"pending,omitempty"`
	Request  *Request  `json:"request,omitempty"`
	Decision *Decision `json:"decision,omitempty"`
	// Standing is the run's standing answers (ActionStanding), oldest first, StandingMore the number left out because
	// the reply would pass MaxResponse; Forgotten is the number a forget took back.
	Standing     []StandingItem `json:"standing,omitempty"`
	StandingMore int            `json:"standing_more,omitempty"`
	Forgotten    int            `json:"forgotten,omitempty"`
	Error        string         `json:"error,omitempty"`
	Code         string         `json:"code,omitempty"`
}

// Request is a held operation as the broker shows it. Target is in the ledger's form (askclient.LedgerTarget, the
// form the ask line records), never the raw target the supervisor holds.
type Request struct {
	LocalApprovalAuthority string `json:"local_approval_authority,omitempty"`
	Score                  *int   `json:"score,omitempty"`
	GateRule               string `json:"gate_rule,omitempty"`
	AskID                  string `json:"ask_id"`
	Op                     string `json:"op"`
	Target                 string `json:"target"`
	// Target2 is a held mutation's second name (hold "mutation", ADR 0047): a rename's or a link's new name, or a
	// symlink's stored target. Empty for every other request. A listed request cuts it as it cuts Target, and
	// TargetTruncated marks either cut.
	Target2 string `json:"target2,omitempty"`
	Rule    string `json:"rule"`
	Hold    string `json:"hold"`
	PID     int    `json:"pid"`
	TID     int    `json:"tid"`
	// CoversCreate, on the removal of a file or its move to another name, says that a yes also lets the same process write
	// that name anew, once. Whoever shows the request to a person says so (record.CoversCreateWords).
	CoversCreate bool `json:"covers_create,omitempty"`
}

// Summary is a listed request, its target cut to MaxSummaryTarget bytes (TargetTruncated) and its rule to
// MaxSummaryRule (RuleTruncated), each by Cut. A cut is always marked, so a reader never takes a cut value for the
// whole; Detail returns both whole.
type Summary struct {
	Request
	TargetTruncated bool `json:"target_truncated,omitempty"`
	RuleTruncated   bool `json:"rule_truncated,omitempty"`
}

// cutMark stands where Cut took bytes out.
const cutMark = "…"

// Cut is s and false when s is at most max bytes. Otherwise it is s's start and its end around "…" (U+2026), at most
// max bytes, each part at a UTF-8 boundary, and true: a third of the room for the start and the rest for the end,
// which is where a path keeps its file name and a rule its target. Two values that differ only in their middle can be
// cut alike, which is why a cut is marked and Detail returns the whole value.
func Cut(s string, max int) (string, bool) {
	if len(s) <= max {
		return s, false
	}
	room := max - len(cutMark)
	if room < 2 {
		return utf8Head(s, max), true
	}
	head := utf8Head(s, room/3)
	return head + cutMark + utf8Tail(s, room-len(head)), true
}

// utf8Head is s's longest start of at most n bytes that ends at a rune boundary.
func utf8Head(s string, n int) string {
	if n >= len(s) {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// utf8Tail is s's longest end of at most n bytes that starts at a rune boundary.
func utf8Tail(s string, n int) string {
	if n >= len(s) {
		return s
	}
	i := len(s) - n
	for i < len(s) && !utf8.RuneStart(s[i]) {
		i++
	}
	return s[i:]
}

// The kinds of StandingItem.
const (
	// StandingAnswer is a person's "always" answer, an approval or a refusal.
	StandingAnswer = "answer"
	// StandingAlternate is a person's "always" alternate file: it stands for the run only.
	StandingAlternate = "alternate"
	// StandingTimeout is a refusal an unanswered ask left under ask.on_timeout: refuse_always; it stands for the run only.
	StandingTimeout = "timeout"
)

// StandingItem is one standing answer as the socket lists it, its target and rule cut as a Summary's are
// (TargetTruncated, RuleTruncated).
type StandingItem struct {
	AskID    string    `json:"ask_id"`
	Kind     string    `json:"kind"`
	Approved bool      `json:"approved"`
	Op       string    `json:"op"`
	Rule     string    `json:"rule"`
	Target   string    `json:"target"`
	Target2  string    `json:"target2,omitempty"`
	Run      string    `json:"run,omitempty"`
	At       time.Time `json:"at"`
	// Until is when a kept answer ends; absent for one that stands for the run it was given in.
	Until           time.Time `json:"until,omitzero"`
	TargetTruncated bool      `json:"target_truncated,omitempty"`
	RuleTruncated   bool      `json:"rule_truncated,omitempty"`
	// CoversCreate is a yes that also covers writing the name anew each time it answers (Request.CoversCreate).
	CoversCreate bool `json:"covers_create,omitempty"`
}

// Decision is how a held request ended.
type Decision struct {
	AnswerAuthority
	AskID    string  `json:"ask_id"`
	Approved bool    `json:"approved"`
	By       string  `json:"by"`
	Reason   string  `json:"reason,omitempty"`
	AfterS   float64 `json:"after_s"`
	// Always marks a decision that set a standing decision ("approve --always") or was taken from one.
	Always bool `json:"always,omitempty"`
	// Alternate is the file a person named in place of the target (ADR 0057), by the path the supervisor's check
	// read from its descriptor. Approved is false and Reason empty: the target was not granted and nothing was
	// refused, so a consumer that does not know alternates refuses the operation.
	Alternate string `json:"alternate,omitempty"`
	// AlternateDev and AlternateIno are the alternate's identity (st_dev, st_ino), fixed when the person named it.
	AlternateDev uint64 `json:"alternate_dev,omitempty"`
	AlternateIno uint64 `json:"alternate_ino,omitempty"`
	// RememberS is, on a decision that set a standing answer in a run whose contract sets ask.remember, the seconds the
	// answer stands in the agent's later runs after this one (an alternate never does); 0 and absent, it stands for the
	// run only. It lets whoever prints what an answer did say where it stands.
	RememberS int64 `json:"remember_s,omitempty"`
}

// AlwaysWhere says where a standing answer stands, for the words a person reads after "approve --always" and the like: "in
// this run", or "in this run, and it may stand in this agent's later runs for up to 7 days" when the run's contract keeps
// answers across restarts. The second says "may": the summary a run passes on leaves an answer out when a block or a credential
// rule is in play, when the span ends, or when the contract, program or build changed, and a person can take it back.
func AlwaysWhere(d Decision) string {
	if d.RememberS <= 0 {
		return "in this run"
	}
	return "in this run, and it may stand in this agent's later runs for up to " + SpanWords(time.Duration(d.RememberS)*time.Second) + " (it names this exact path or address, not whatever or whoever is there later; tego ask forget takes it back while the agent runs)"
}

// SpanWords is a span in the largest whole unit that holds it: "7 days", "90 minutes", "1 hour".
func SpanWords(d time.Duration) string {
	for _, u := range []struct {
		unit time.Duration
		name string
	}{{24 * time.Hour, "day"}, {time.Hour, "hour"}, {time.Minute, "minute"}} {
		if d >= u.unit && d%u.unit == 0 {
			n := int64(d / u.unit)
			if n == 1 {
				return "1 " + u.name
			}
			return strconv.FormatInt(n, 10) + " " + u.name + "s"
		}
	}
	return d.String()
}

// ValidID reports whether id is a broker's ask id: "q-" and 32 hex digits.
func ValidID(id string) bool {
	if len(id) != 34 || id[:2] != "q-" {
		return false
	}
	_, err := hex.DecodeString(id[2:])
	return err == nil
}

// ValidAlternate reports whether p can be an alternate at all, before any file is looked at: absolute, clean (no "."
// or ".." component, no doubled or trailing slash), not "/", at most MaxAlternate bytes of valid UTF-8 with no
// control character. A control character is refused because the path is printed to a person and written to the
// ledger, where a newline or an escape sequence would forge what they read.
func ValidAlternate(p string) bool {
	if len(p) < 2 || len(p) > MaxAlternate || p[0] != '/' || p != path.Clean(p) || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// ByWords is an answer line's by in a sentence's words: the uid and pid as written, then, when the answer was given in
// the dashboard (a word after them, Via*), where. "uid:26743 pid:912 dashboard always" reads "uid:26743 pid:912 always,
// answered in the dashboard by the person signed in to it": the uid is the person's, and the pid is the dashboard's
// own process, which is not who decided. Any other by is returned as written.
func ByWords(by string) string {
	for _, c := range []struct{ via, words string }{
		{ViaDashboardRelay, "answered in the dashboard by the person signed in to it, from a browser on another system through the dashboard's relay"},
		{ViaDashboard, "answered in the dashboard by the person signed in to it"},
	} {
		for _, tail := range []string{" " + c.via, " " + c.via + " always"} {
			if rest, ok := strings.CutSuffix(by, tail); ok && strings.HasPrefix(rest, "uid:") {
				if strings.HasSuffix(tail, " always") {
					rest += " always"
				}
				return rest + ", " + c.words
			}
		}
	}
	return by
}
