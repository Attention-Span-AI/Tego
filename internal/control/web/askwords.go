// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"encoding/json"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/linewords"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The words the dashboard uses for a held request and for the person who acted on one, in one place so the ask
// banner, the Approvals card, the run page and the line an answer leaves all say the same thing.

// askVerb is what an ask asks to do, as a verb phrase: "read", "write to", "connect to". A held file open is a write
// under fs.ask (write-only, SEMANTICS §6) and a read under fs.ask_read; hold names a request whose ask line carries
// no operation. A held mutation (ADR 0047) reads as what it changes, never as its record op: unlink is "delete" (a
// file, or an empty folder: record v1 has no rmdir op, so an rmdir asks as an unlink). The target of a rename, a link
// or a symlink holds two names, and its phrase reads them in order: rename the first to the second, make a hard link
// of the first (a file) at the second, make a symbolic link at the first that points to the second.
func askVerb(op, rule, hold string) string {
	switch op {
	case "read":
		return "read"
	case "unlink":
		return "delete"
	case "mkdir":
		return "create a folder at"
	case "rename":
		return "rename"
	case "symlink":
		return "make a symbolic link at"
	case "link":
		return "make a hard link of"
	case "write", "create", "truncate", "append":
		return "write to"
	case "open":
		// A held open is worded for what the person allows (linewords.AskOp): a read or a write.
		if w := linewords.AskOp(op, rule); w != op {
			return askVerb(w, rule, hold)
		}
		return "open"
	case "connect":
		return "connect to"
	case "send", "first_write":
		return "send data to"
	case "request":
		return "send a request to"
	case "exec":
		return "run"
	case "mcp_tool":
		// A tools/call Tego's MCP relay holds (ADR 0126 §4); its target is "<server> <tool>".
		return "call the MCP tool"
	case "":
		// The line names no operation: the family that held it says what the agent wants to do.
		switch hold {
		case "net", "connect":
			return "connect to"
		case "exec":
			return "run"
		case "fs", "open":
			return askVerb("open", rule, "")
		case "":
			return "go on"
		}
		return "go on with a held " + hold
	}
	return opWords(op, rule)
}

// askNoun is askVerb as a noun phrase, for "Denied: read of ~/.ssh/id_rsa".
func askNoun(op, rule, hold string) string {
	switch v := askVerb(op, rule, hold); v {
	case "read":
		return "read of"
	case "write to":
		return "write to"
	case "open":
		return "open of"
	case "connect to":
		return "connection to"
	case "send data to":
		return "data sent to"
	case "send a request to":
		return "request to"
	case "run":
		return "running"
	case "call the MCP tool":
		return "call of the MCP tool"
	case "delete":
		return "deletion of"
	case "create a folder at":
		return "new folder at"
	case "rename":
		return "rename of"
	case "make a symbolic link at":
		return "symbolic link at"
	case "make a hard link of":
		return "hard link of"
	default:
		return v
	}
}

var homeDir = sync.OnceValue(func() string {
	h, err := os.UserHomeDir()
	if err != nil || h == "/" {
		return ""
	}
	return strings.TrimSuffix(h, "/")
})

// tilde shortens a path under the dashboard user's home to ~/…, as a person reads it.
func tilde(p string) string {
	if h := homeDir(); h != "" && strings.HasPrefix(p, h+"/") {
		return "~" + p[len(h):]
	}
	return p
}

var (
	userMu    sync.Mutex
	userNames = map[string]string{}
)

// userName is the login name of uid, or "" when the machine does not know it. Lookups are kept: the same few uids
// answer every request.
func userName(uid string) string {
	userMu.Lock()
	defer userMu.Unlock()
	if n, ok := userNames[uid]; ok {
		return n
	}
	n := ""
	if u, err := user.LookupId(uid); err == nil {
		n = u.Username
	}
	userNames[uid] = n
	return n
}

// who is a ledger principal in words. The ledger names the person who answered, stopped or blocked as
// "uid:1000 pid:1754516", optionally followed by where they acted ("dashboard") or " always"; a person reads
// "somebody, from the dashboard". A standing answer ("standing:q-…") was given by an earlier answer, and a principal
// with no uid is shown as written.
func who(by string) string {
	if by == "" {
		return ""
	}
	if strings.HasPrefix(by, "standing:") {
		return linewords.StandingBy
	}
	f := strings.Fields(by)
	name, rest := "", []string{}
	for _, w := range f {
		switch {
		case strings.HasPrefix(w, "uid:"):
			uid := strings.TrimPrefix(w, "uid:")
			if _, err := strconv.Atoi(uid); err == nil {
				if name = userName(uid); name == "" {
					name = "user " + uid
				}
			}
		case strings.HasPrefix(w, "pid:"), w == "always":
		default:
			rest = append(rest, w)
		}
	}
	if name == "" {
		return by
	}
	switch strings.Join(rest, " ") {
	case "":
		return name
	case "dashboard":
		return name + ", from the dashboard"
	case "dashboard relay":
		return name + ", from the dashboard in a browser on another system (through its relay)"
	case "cli", "terminal":
		return name + ", from a terminal"
	default:
		if id, ok := strings.CutPrefix(strings.Join(rest, " "), "cli inside run "); ok {
			return name + ", from inside run " + id // tego block from the agent's own run (blockVia)
		}
		return name + " (" + strings.Join(rest, " ") + ")"
	}
}

// askObject is what an ask is about, for the card's question "Let codex read this file?". A held mutation's object fits
// its askVerb: a deletion or a rename may be of a folder, which its ask line does not say ("Let codex delete this?"),
// and a new folder or symbolic link is made at a path where nothing is yet.
func askObject(op, rule, hold string) string {
	switch op {
	case "unlink", "rename":
		return "this"
	case "mkdir", "symlink":
		return "this path"
	case "link":
		return "this file"
	}
	switch {
	case strings.HasPrefix(rule, "fs.") || op == "read" || op == "write" || op == "open" || op == "create":
		return "this file"
	case op == "exec":
		return "this program"
	case op == "mcp_tool":
		return "named below"
	case op == "connect" || op == "send" || op == "first_write" || op == "request" || hold == "connect" || hold == "net":
		return "this address"
	}
	return "this"
}

// answered is one answer line as Approvals lists it under "Answered recently".
type answered struct {
	// Managed answers record selection; the operation line records completion.
	Managed           bool
	Seq               uint64
	Run, Agent, AskID string
	Op, Rule, Target  string
	// Word describes the recorded answer; Approved is the selection, not proof of completion.
	Word     string
	Approved bool
	// TimedOut is a request nobody answered in time (answer_reason ask-timeout): Tego refused it, no person denied
	// it, so its chip reads "Timed out", not "Denied".
	TimedOut bool
	// Withdrawn is a request the broker took back because a live block landed while the person was deciding
	// (linewords.WithdrawnBy): no person denied it, so its chip reads "Withdrawn", not "Denied".
	Withdrawn bool
	TS        time.Time
}

// answersOf is the newest n answers people gave, newest first. An answer line repeats the ask's operation, target
// (a held mutation's two names: Event.AskTarget) and rule, so each row says what was asked without reading the ask.
func answersOf(snap *ledgerview.Snapshot, n int) []answered {
	var out []answered
	for _, r := range snap.Runs {
		if r.Kinds["answer"] == 0 {
			continue // the summary says it has none: its lines are not read (the read model may have let them go)
		}
		evs := r.AllEvents()
		for i := range evs {
			e := &evs[i]
			if e.Kind != "answer" || e.Malformed != "" { // an answer with no ask before it answers nothing (askpair)
				continue
			}
			var p struct {
				record.AnswerAuthority
				Approved  *bool   `json:"approved"`
				By        string  `json:"by"`
				After     float64 `json:"after_s"`
				Reason    string  `json:"answer_reason"`
				Alternate string  `json:"alternate"`
				Op        string  `json:"op"`
				Rule      string  `json:"ask_rule"`
			}
			// A standing answer is Tego repeating a person's "always" answer: the person's own is listed.
			if json.Unmarshal([]byte(e.Raw), &p) != nil || p.Approved == nil || strings.HasPrefix(p.By, "standing:") {
				continue
			}
			word := answerPhrase(*p.Approved, p.Reason, p.By, p.After, p.Alternate)
			a := record.AnswerAuthorityOf(json.RawMessage(e.Raw), e.RecordMinor, e.LocalFloor)
			if a.Actor != nil && *p.Approved {
				word = "approval recorded; operation completion is separate"
			}
			if a.Actor != nil || a.SystemCause != "" {
				word += "; " + ledgerview.ApprovalIdentity(a)
			}
			out = append(out, answered{Seq: e.Seq, Run: r.ID, Agent: r.Agent, AskID: e.AskID, Op: p.Op, Rule: p.Rule, Target: record.AskTargetWords(p.Rule, e.AskTarget()),
				Word: word, Approved: *p.Approved, Managed: a.Actor != nil,
				TimedOut:  !*p.Approved && p.Reason == string(record.ReasonAskTimeout),
				Withdrawn: !*p.Approved && p.By == linewords.WithdrawnBy, TS: e.TS})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].TS.After(out[j].TS) })
	if len(out) > n {
		out = out[:n]
	}
	return out
}

// hlAsks is the run page's Highlights Approvals card cut for reading: Head is the asks a person answers or answered
// (a waiting one first), up to n; More the rest of those; Repeats the asks Tego answered at once from a person's
// earlier "always" answer, which a long run repeats hundreds of times and the card folds under one line.
type hlAsks struct {
	Head, More, Repeats []ledgerview.Approval
}

// splitAsks cuts apps (in ledger order) into hlAsks.
func splitAsks(apps []ledgerview.Approval, n int) hlAsks {
	var out hlAsks
	var people []ledgerview.Approval
	for _, a := range apps {
		switch {
		case a.State == "pending":
			people = append([]ledgerview.Approval{a}, people...)
		case strings.HasPrefix(a.By, "standing:"):
			out.Repeats = append(out.Repeats, a)
		default:
			people = append(people, a)
		}
	}
	if len(people) > n {
		out.Head, out.More = people[:n], people[n:]
	} else {
		out.Head = people
	}
	return out
}

// harnessWait is how long the note on an agent whose limit is not known here says it may still wait: Codex's limit.
const harnessWait = 30 * time.Second

// clientWait is how long an agent's own client waits on a held action before it gives up: Limit, 0 for none, with what
// the card says until then (Soon) and after (Late).
type clientWait struct {
	Limit      time.Duration
	Soon, Late string
}

// anyClient is the note for an agent whose limit is not known.
var anyClient = clientWait{Limit: harnessWait, Soon: "some agents give up after about 30 s", Late: "some agents give up after about 30 s"}

// clientWaits are the limits that are known, by the run's harness (run_start's harness). Codex: seen in its runs. Claude
// Code: its documentation gives a command 2 minutes where nothing else is set (BASH_DEFAULT_TIMEOUT_MS), and then can move
// it to the background, where it still waits for the answer; it stops the command in bare mode or with
// CLAUDE_CODE_DISABLE_BACKGROUND_TASKS. Pi, 1.6.0 and 1.11.0: its shell tool has no limit but the one the model asks for,
// and its file tools have none.
var clientWaits = map[string]clientWait{
	"codex":       {Limit: harnessWait, Soon: "Codex gives up at about 30 s", Late: "Codex has likely given up"},
	"claude-code": {Limit: 2 * time.Minute, Soon: claudeCodeWaits, Late: claudeCodeWaits},
	"pi":          {Soon: "Pi waits for you, unless it gave its command a time limit"},
}

// claudeCodeWaits holds for both endings of a command that reaches Claude Code's limit: in the background, or stopped.
const claudeCodeWaits = "Claude Code goes on without a command after about 2 m, and may leave it waiting"

// piToolServer is Pi's limit on a call of a tool server (its mcp.json's timeout has this default), which a held one behind
// Tego's relay is too.
var piToolServer = clientWait{Limit: time.Minute, Soon: "Pi gives up on a tool server at about 1 m", Late: "Pi has likely given up"}

// clientWaitOf is the wait of harness for a held action op. The two limits on a command are not a tool server's.
func clientWaitOf(harness, op string) clientWait {
	if op == "mcp_tool" {
		switch harness {
		case "pi":
			return piToolServer
		case "claude-code":
			return anyClient
		}
	}
	if w, ok := clientWaits[harness]; ok {
		return w
	}
	return anyClient
}

// askMeta is what the banner, Overview's Waiting on you and the ask card know about a waiting request's run: its
// harness (whose wait the note names), its home (a path reads ~/.config/telemetry/token, as Highlights shows it)
// and how long Tego holds the request before it refuses it (the run's ask.timeout; 0 when its copy was not read).
type askMeta struct {
	Harness, Home string
	// Cwd is the run's working directory: a file of the project reads ./confidential/plan.md.
	Cwd     string
	Timeout time.Duration
}

// askMetas is the askMeta of each run that has one of asks waiting.
func (s *Server) askMetas(snap *ledgerview.Snapshot, asks []ledgerview.Ask) map[string]askMeta {
	out := make(map[string]askMeta, len(asks))
	for _, a := range asks {
		if _, ok := out[a.Run]; ok {
			continue
		}
		m := askMeta{Timeout: rulesview.RunLists(s.cfg.Ledger, a.Run).AskTimeout}
		if r := snap.Find(a.Run); r != nil {
			m.Harness, m.Home, m.Cwd = r.Harness, ledgerview.RunHome(r), r.Cwd
		}
		out[a.Run] = m
	}
	return out
}

// metaOf is the card's run argument: an askMeta, or a bare harness name (a caller that knows only that).
func metaOf(v any) askMeta {
	switch m := v.(type) {
	case askMeta:
		return m
	case string:
		return askMeta{Harness: m}
	}
	return askMeta{}
}

// askWait is the note on how long a waiting request is held, as of the page's time. While the agent's own client
// may still wait (clientWait's Limit after the ask) Text says how long and Late is the words live.js puts in its place at
// LateAt; past it Text is those words already and Late is "". A client with no limit has the one note.
type askWait struct {
	Text, Late string
	LateAt     time.Time
}

// waitOf is the askWait of a request a, read at now.
func waitOf(m askMeta, a ledgerview.Ask, now time.Time) askWait {
	refuses := "; Tego refuses it when its time runs out"
	if m.Timeout > 0 {
		refuses = "; Tego refuses it at " + minutes(m.Timeout)
	}
	w := clientWaitOf(m.Harness, a.Op)
	if w.Limit == 0 {
		return askWait{Text: w.Soon + refuses}
	}
	late := w.Late + refuses
	at := a.TS.Add(w.Limit)
	if !now.Before(at) {
		return askWait{Text: late}
	}
	return askWait{Text: w.Soon, Late: late, LateAt: at}
}

// sharedWait is the one wait note of a banner that lists several requests: the note every row would repeat, said once
// under the rows. It is nil for one request and when the rows' notes differ; each row then keeps its own. Its time
// is the first row's, the first to change.
func sharedWait(asks []ledgerview.Ask, metas map[string]askMeta, now time.Time) *askWait {
	if len(asks) < 2 {
		return nil
	}
	first := waitOf(metas[asks[0].Run], asks[0], now)
	for _, a := range asks[1:] {
		if w := waitOf(metas[a.Run], a, now); w.Text != first.Text || w.Late != first.Late {
			return nil
		}
	}
	// One row's note says "it" of its request; under several rows the note speaks of a request.
	first.Text = strings.ReplaceAll(first.Text, "Tego refuses it", "Tego refuses a request")
	first.Late = strings.ReplaceAll(first.Late, "Tego refuses it", "Tego refuses a request")
	return &first
}

// minutes is a timeout as a person reads it: "5 m" for whole minutes, human's form otherwise.
func minutes(d time.Duration) string {
	if d >= time.Minute && d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + " m"
	}
	return human(d)
}

// requestParts permits breaks after path and host separators while preserving
// every byte of the requested target in both the decision card and queue.
func requestParts(target string) []string {
	var parts []string
	start := 0
	for i, r := range target {
		if r == '.' || r == '/' {
			parts = append(parts, target[start:i+1])
			start = i + 1
		}
	}
	if start < len(target) {
		parts = append(parts, target[start:])
	}
	return parts
}

type requestTargetView struct {
	Paths []wordsPart
	Full  string
}

// requestTarget retains desktop path roots and styling without shortening names.
func requestTarget(target, home, cwd string) requestTargetView {
	first, _, _ := strings.Cut(target, " → ")
	if strings.HasPrefix(first, "/") && !strings.Contains(first, " ") {
		return requestTargetView{Paths: pathWordsIn(target, home, cwd).Parts}
	}
	return requestTargetView{Full: target}
}
