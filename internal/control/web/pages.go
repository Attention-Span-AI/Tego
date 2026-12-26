// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/attention-span-ai/tego/internal/control/ledgerview"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

var pageNames = []string{"overview", "agents", "detections", "hours", "investigate", "glossary", "more", "severity", "runs", "run", "logs", "approvals", "error", "stop", "rules", "rule", "machine", "compare", "rules-change", "rules-preview", "rules-saved", "rules-new", "livefence"}

// pageSet is every page's parsed template set, and the layout twin of each (regions.go, layoutTwin) that a full
// page executes so each live region renders once.
type pageSet struct {
	pages map[string]*template.Template
	twins map[*template.Template]*template.Template
}

// parsedPages parses the pages once per process: the sets are read only after they are escaped, so every Server
// shares them.
var parsedPages = sync.OnceValues(func() (*pageSet, error) {
	ps := &pageSet{pages: map[string]*template.Template{}, twins: map[*template.Template]*template.Template{}}
	for _, n := range allPages() {
		t, err := template.New("layout.tmpl").Funcs(funcs).ParseFS(assets, "templates/layout.tmpl", "templates/guide-frame.tmpl", "templates/rulelink.tmpl", "templates/highlights.tmpl", "templates/cmpform.tmpl", "templates/rules-parts.tmpl", "templates/builder-parts.tmpl", "templates/hostwarn.tmpl", "templates/rcrows.tmpl", "templates/charts.tmpl", "templates/"+n+".tmpl")
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", n, err)
		}
		if extra := pageParts[n]; extra != nil {
			if t, err = t.ParseFS(assets, extra...); err != nil {
				return nil, fmt.Errorf("template %s: %w", n, err)
			}
		}
		tw, err := layoutTwin(n, t) // before t executes: a set that has executed cannot be cloned
		if err != nil {
			return nil, fmt.Errorf("template %s: %w", n, err)
		}
		if err := escapeRegions(n, t); err != nil {
			return nil, fmt.Errorf("template %s: %w", n, err)
		}
		ps.pages[n], ps.twins[t] = t, tw
	}
	return ps, nil
})

func parsePages() (map[string]*template.Template, error) {
	ps, err := parsedPages()
	if err != nil {
		return nil, err
	}
	return ps.pages, nil
}

// twinOf is t's layout twin; a set parsed apart (the event page) has none, and its layout renders its regions again.
func twinOf(t *template.Template) (*template.Template, bool) {
	if ps, err := parsedPages(); err == nil && ps.twins[t] != nil {
		return ps.twins[t], true
	}
	return nil, false
}

var funcs = template.FuncMap{
	"cmd":              cmdText,
	"nextRunWords":     func() string { return nextRunWords },
	"askline":          answerTwin,
	"builderHasError":  builderHasError,
	"builderErrorText": builderErrorText,
	"requestParts":     requestParts,
	"requestTarget":    requestTarget,
	"request":          requestOf,
	"approvalURL":      approvalURL,
	"answerSummary": func(a answered, now time.Time) any {
		return struct {
			answered
			Now time.Time
		}{a, now}
	},
	"pageLabel": func(title string) string {
		label, _, _ := strings.Cut(title, " · ")
		if strings.HasPrefix(label, "The ledger") {
			return "Record unavailable"
		}
		if strings.HasPrefix(label, "Lift:") || strings.HasPrefix(label, "Grant:") {
			return "Check access"
		}
		return label
	},
	"runText":        runText,
	"agentScanWord":  agentScanWord,
	"agentScanClass": agentScanClass,
	"agentTime":      agentTime,
	"agentSub":       agentSub,
	"agentsNext":     agentsNextSentence,
	"agCopy":         agCopy,
	"agDetail":       agDetail,
	"layerNav":       layerNav,
	"rootLevels":     backend.RootLevelsHere, // what needs Plus or Max is offered only where this edition has them
	"layerLinks":     layerLinks,
	"layerRouteNote": layerRouteNote,
	// sevLevels and sevGroups lay a run's refusal groups out by severity, High first (routine ones are folded apart).
	"sevLevels": func() []ledgerview.Severity {
		return []ledgerview.Severity{ledgerview.SevHigh, ledgerview.SevMedium, ledgerview.SevLow}
	},
	"sevGroups": func(gs []ledgerview.Group, v ledgerview.Severity) []ledgerview.Group {
		var out []ledgerview.Group
		for _, g := range gs {
			if !g.Background && g.Severity == v {
				out = append(out, g)
			}
		}
		return out
	},
	"ruleName":      ruleName,
	"routineWords":  func() string { return ledgerview.RoutineWords },
	"tourFactTitle": tourFactTitle,
	"stepWord":      stepWord,
	"stepBadge":     stepBadge,
	"lower":         strings.ToLower,
	"baseName":      path.Base,
	"fileKind":      fileKind,
	// dtab is a detections table's rows and the time they are read at (for "Yesterday 20:58").
	"dtab": func(rows []detection, now time.Time) any {
		return struct {
			Rows []detection
			Now  time.Time
		}{rows, now}
	},
	"logsFor":      logsFor,
	"logsByTarget": logsByTarget,
	"portSpans":    portSpans,
	"someOf":       someOf,
	"presetLabel":  presetLabel,
	"clock": func(t time.Time) string {
		if t.IsZero() {
			return "—"
		}
		return t.Local().Format("15:04:05")
	},
	"clockms": func(t time.Time) string { return t.Local().Format("15:04:05.000") },
	"stamp": func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.Local().Format("2006-01-02 15:04:05.000 MST")
	},
	"iso":    func(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) },
	"day":    func(t time.Time) string { return t.Local().Format("Mon 2 Jan 2006") },
	"runDay": runDay,
	// tz names the zone the page shows times in: the machine's local zone, as the person reading it expects.
	"tz":          func() string { return time.Now().Format("MST") },
	"dur":         human,
	"rid":         shortRun,
	"cut":         cutMiddle,
	"cutTool":     cutTool,
	"moreCurrent": moreCurrent,
	"tier":        tierWord,
	// ckOf is a run's duration for the "ck" template (a ticking clock while it has no end line); runsQuery a Runs
	// page's address.
	"ckOf":      ckOf,
	"runsQuery": runsQuery,
	// endWord is a finished run's status word and endWhy the sentence under it (title and run page).
	"endWord": endWord,
	"endWhy":  endWhy,
	// verdictClass, verdictIcon and verdictWord are a line's verdict chip (lineVerdict): Asked on an ask line and the
	// person's Allowed or Denied on an answer line, which carry no verdict of their own.
	"verdictClass": func(e ledgerview.Event) string { class, _, _ := lineVerdict(e); return class },
	"verdictIcon":  func(e ledgerview.Event) string { _, icon, _ := lineVerdict(e); return icon },
	"verdictWord":  func(e ledgerview.Event) string { _, _, word := lineVerdict(e); return word },
	"kindIcon": func(k string) string {
		switch k {
		case "fs":
			return "i-scroll-text"
		case "exec":
			return "i-terminal"
		case "net":
			return "i-activity"
		case "ask", "answer":
			return "i-hand"
		case "refused":
			return "i-ban"
		case "run_start", "run_end":
			return "i-square"
		}
		return "i-eye"
	},
	"reasonText": reasonText,
	// noneRefused is the receipt's sentence for run r when it refused nothing recorded (the Refusals tab's empty state).
	"noneRefused":       func(r *ledgerview.Run) string { return ledgerview.ReceiptRefusedWords(0, r.ReceiptReadsUnrecorded) },
	"foldKey":           foldKey,
	"dict2":             func(runs []*ledgerview.Run, now time.Time) runTable { return runTable{Runs: runs, Now: now} },
	"pathEsc":           url.PathEscape,
	"queryEsc":          url.QueryEscape,
	"contractFilterURL": contractFilterURL,
	"phoneRuleName":     phoneRuleName,
	"phoneRuleEntry":    phoneRuleEntry,
	"acts":              rowActsOf,
	"answerChip":        answerChip,
	"tl":                tlOf,
	"approvalIdentity":  ledgerview.ApprovalIdentity,
	"askForm": func(a ledgerview.Ask, csrf string) map[string]any {
		// A stand-in file answers only a held file open (op read under fs.ask_read, or open): ADR 0057. A held read's
		// ask line may follow no verdict line, so its card can carry the hold (open) and no op.
		file := func(s string) bool { return s == "read" || s == "open" }
		return map[string]any{"OwnerOnly": a.OwnerOnly, "Run": a.Run, "AskID": a.AskID, "CSRF": csrf, "Alternate": file(a.Op) || (a.Op == "" && file(a.Hold)),
			"Verb": askVerb(a.Op, a.Rule, a.Hold)}
	},
	"askVerb":  askVerb,
	"bandVerb": bandVerb,
	// askTarget is the target of a request or an answer with the host its rule names (AskTargetWords). A template prints
	// such a target through it (TestEveryTemplateNamesTheHost).
	"askTarget": record.AskTargetWords,
	// coversCreate is what a yes to a request covers beside it, in the sentence every surface shows.
	"coversCreate": record.CoversCreateWords,
	// card hands the askcard template one waiting request, the form token, whether to name its run, what is known of
	// the run (an askMeta from chrome.AskMeta, or its bare harness name: the note on how long the request waits and
	// the home its path is shortened against) and the time the page was read (for "asked 8 s ago").
	"card": func(a ledgerview.Ask, csrf string, show bool, run any, now time.Time) map[string]any {
		m := metaOf(run)
		return map[string]any{"V": a, "CSRF": csrf, "Show": show, "Harness": m.Harness, "Home": m.Home, "Cwd": m.Cwd,
			"Wait": waitOf(m, a, now), "Now": now}
	},
	"sharedWait": sharedWait,
	// bandCard is a banner row's card that leaves its wait note to the banner's one note (sharedWait).
	"bandCard": func(card map[string]any, shared *askWait) map[string]any {
		card["SharedWait"] = shared != nil
		return card
	},
	"askObject":   askObject,
	"tilde":       tilde,
	"who":         who,
	"shown":       shown,
	"mask":        mask,
	"splitAsks":   splitAsks,
	"shownOp":     shownOp,
	"eventAction": eventAction,
	"opWords":     opWords,
	"heldWords":   heldWords,
	"dayStart": func(t time.Time) string {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location()).Format(time.RFC3339)
	},
	"secretChips":      secretChips,
	"pageVerdictClass": func(e ledgerview.Event, ctx ...*readContext) string { c, _, _ := pageVerdict(e, ctx...); return c },
	"pageVerdictIcon":  func(e ledgerview.Event, ctx ...*readContext) string { _, i, _ := pageVerdict(e, ctx...); return i },
	"pageVerdictWord":  func(e ledgerview.Event, ctx ...*readContext) string { _, _, w := pageVerdict(e, ctx...); return w },
	"blockWhat":        blockWhat,
	"logsURL":          logsURL,
	"secretWhy":        secretWhy,
	"ownSignIn":        ownSignIn,
	"tail":             tailCut,
	// firstPart is a rule label up to its " · " detail (the full label goes in a title).
	"firstPart": func(s string) string { a, _, _ := strings.Cut(s, " · "); return a },
	"join":      strings.Join,
	"baseNames": baseNames,
	// bind hands a sub-template the run id with one value (.Run and .V).
	"bind": func(run string, v any) map[string]any { return map[string]any{"Run": run, "V": v} },
	// refRow is one of the Overview's refusals (refrow): its run's home, the row, and its program fold if it has one.
	"refRow": func(home string, v ledgerview.Row, folds map[string]progFold) map[string]any {
		return map[string]any{"Run": home, "V": v, "Fold": folds[refKey(v)]}
	},
	"plural": func(n int, one, many string) string {
		if n == 1 {
			return one
		}
		return many
	},
}

type runTable struct {
	Runs []*ledgerview.Run
	Now  time.Time
	// V is each run's verdict, for the Secrets column (story.go); a run missing from it shows none.
	V map[string]ledgerview.Verdict
}

// clockDur is a run's duration as the "ck" template writes it. Ticks is a running run, whose duration is the wall
// clock's now minus Start (ledgerview.Run.Duration): live.js ticks it from Start every second, and its text stays out
// of the region's hash (regions.go, hashRegion). A lost run has stopped, so its time does not tick.
type clockDur struct {
	Ticks bool
	Start time.Time
	D     time.Duration
}

// ckOf is run r's duration at now for the "ck" template.
func ckOf(r *ledgerview.Run, now time.Time) clockDur {
	return clockDur{Ticks: !r.Start.IsZero() && r.State() == "running", Start: r.Start, D: r.Duration(now)}
}

// human is a duration in the design's words: 48 m 24 s, 12 h 0 m, 3 s.
func human(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	switch {
	case d < time.Second:
		return fmt.Sprintf("%d ms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d m %d s", int(d.Minutes()), int(d.Seconds())%60)
	case d < 72*time.Hour:
		return fmt.Sprintf("%d h %d m", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%d d %d h", int(d.Hours())/24, int(d.Hours())%24)
}

func shortRun(id string) string {
	// r-<host>-<time>-<random>: the host part is the same for every run of a machine, so the short form keeps the
	// random tail.
	if i := strings.LastIndexByte(id, '-'); i > 1 && len(id)-i-1 >= 4 {
		return "r-…" + id[i+1:]
	}
	return id
}

// phoneToolRunes is the room of a tool's name on the phone's row: one line of the row's name at the narrowest
// phone, beside the mark of its fold.
const phoneToolRunes = 24

// cutTool is a tool's name for the phone's row, where it has one line. A name longer than the line is shortened in
// its middle, so that both its ends are read: the tools of one server differ at either end, and a name cut at its
// end can be another tool's. The row's title has the name whole, and so has the opened row.
func cutTool(name string) string { return cutMiddle(name, phoneToolRunes) }

func cutMiddle(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	h := n * 2 / 3
	return string(r[:h]) + "…" + trimMarks(string(r[len(r)-(n-h-1):]))
}

// endWord is the status word of an ended run, from its run_end reason: Stopped is a run ended by tego stop or the
// dashboard's Stop; an exit keeps its code.
func endWord(r *ledgerview.Run) string {
	if r.State() == "unknown" {
		return "Not known"
	}
	switch r.EndReason {
	case "exit":
		return "Exit " + strconv.Itoa(r.ExitCode)
	case "stopped":
		return "Stopped"
	case "signal":
		if r.Signal != 0 {
			return "Ended by " + signalName(r.Signal)
		}
		return "Ended by a signal"
	case "oom":
		return "Out of memory"
	case "pids":
		return "Too many processes"
	case "limit":
		return "Hit a limit"
	case "exec-failed":
		return "Could not start"
	case "orphaned":
		return "Orphaned"
	case "error":
		return "Tego error"
	case "":
		return "Ended"
	}
	return r.EndReason
}

// signalName is a signal's name when it is one a run ends on, else "signal N".
func signalName(n int) string {
	if s, ok := map[int]string{1: "SIGHUP", 2: "SIGINT", 3: "SIGQUIT", 6: "SIGABRT", 9: "SIGKILL", 11: "SIGSEGV", 15: "SIGTERM"}[n]; ok {
		return s
	}
	return "signal " + strconv.Itoa(n)
}

// endWhy says in a sentence what an ended run's word means, for the badge's title and the run page.
func endWhy(r *ledgerview.Run) string {
	switch r.EndReason {
	case "exit":
		if r.ExitCode == 0 {
			return "The agent finished and exited with code 0."
		}
		return "The agent exited with code " + strconv.Itoa(r.ExitCode) + ", which usually means it failed."
	case "stopped":
		if r.StoppedBy != "" {
			return "Stopped on request by " + r.StoppedBy + " (tego session stop or the dashboard's Stop)."
		}
		return "Stopped on request (tego session stop or the dashboard's Stop)."
	case "signal":
		if r.Signal == 1 {
			return "SIGHUP ended the agent: its terminal was closed or hung up."
		}
		return "A signal ended the agent."
	case "oom":
		return "The run used more memory than its limit and was ended."
	case "pids":
		return "The run started more processes than its limit and was ended."
	case "limit":
		return "The run reached a limit of its contract and was ended."
	case "exec-failed":
		return "The agent's program could not be started."
	case "orphaned":
		if ledgerview.LiveFactsOf(r).EndedPaused {
			return "The run's launcher died, and the last state it recorded was paused, with no resume after it. Tego closed the orphaned record; its last lines may be missing."
		}
		return "The run's supervisor was gone; Tego closed the run afterwards, and the record's last lines may be missing."
	case "error":
		return "Tego ended the run on an internal error."
	}
	return ""
}

// tierWord is a protection level's name: Basic, Plus, Max (tier 1 to 3), or Watched only.
func tierWord(t string) string {
	switch t {
	case "1", "tier1", "tier-1", "landlock":
		return "Basic"
	case "2", "tier2", "tier-2", "cgroup":
		return "Plus"
	case "3", "tier3", "tier-3", "bpflsm":
		return "Max"
	case "observe":
		return "Watched only"
	case "":
		return "—"
	}
	return t
}

// reasonText is the short label for a reason code (spec/reason/REASON-CHANNEL.md's set). Every code of the closed
// set (record.Reasons) has one (TestEveryReasonCodeHasDashboardWords); a code outside it, a newer ledger's, reads as
// written.
func reasonText(code string) string {
	switch code {
	case "write-outside-contract":
		return "Write outside contract"
	case "delete-outside-contract", "rename-outside-contract", "mkdir-outside-contract":
		return "Change outside contract"
	case "read-denied":
		return "Read refused"
	case "path-unresolved":
		return "Unresolved path"
	case "exec-not-allowed":
		return "Program refused"
	case "net-not-allowed":
		return "Connection refused"
	case "net-http":
		return "Request refused"
	case "fs-gate", "exec-gate", "net-gate":
		return "Refused by a gate"
	case "ask-denied":
		return "Denied"
	case "ask-timeout":
		return "No answer"
	case "ask-unavailable", "ask-unreadable":
		return "The question could not be asked"
	case "landlock-topology":
		// A mount, a new namespace or a nested sandbox (SEMANTICS §10), or a signal, a limit or priority change or the
		// open of a private /proc file aimed at a process outside the run (rules signal-scope, process-scope).
		return "Run boundary"
	case "limit-tokens", "limit-cost", "limit-wall", "limit-stall", "limit-repeats":
		return "A run limit was reached"
	case "oom":
		return "Out of memory"
	case "pids":
		return "Too many processes"
	case "credential-not-allowed":
		return "Key not allowed there"
	case "credential-revoked":
		return "Revoked key"
	case "credential-unavailable":
		return "Key unavailable"
	case "mcp-tool-denied":
		return "MCP tool refused"
	case string(record.ReasonModelRouteChanged):
		return "Route changed while held"
	case "":
		return ""
	}
	return code
}

// chrome is what every page's layout reads.
type chrome struct {
	Tour      *tourFrame
	TourOffer bool
	// AgentsNav puts Agents in the main navigation, ahead of Overview.
	AgentsNav bool
	// Numbers is the page's source completeness, which qualifies every number it shows (numbers.go).
	Numbers countScopes
	// GlobalNumbers always describes the run list and queue, including on a local run page.
	GlobalNumbers    countScopes
	globalNumbersSet bool
	HeadStyles       []string // Page styles that must block the first paint, in cascade order.
	PhoneName        string   // Optional fixed page type in the compact header; Title retains full document context.
	Title            string
	Nav              string
	Host             string
	Ledger           string
	Live             bool
	// Preview is Config.Preview: the nav lists the pages a first run leaves empty.
	Preview                 bool
	Pending                 int
	RunLimit, CandidateRuns int
	// Asks are the waiting asks the banner at the top of every page offers to answer (the first maxBanner).
	Asks []ledgerview.Ask
	// AskKeys includes every pending request, even beyond the compact banner, for one polite arrival announcement.
	AskKeys []string
	// AskWords is, for each of those keys, the request in the banner's words (who wants to do what to which target, cut as
	// the banner cuts it): the polite announcement of a new request names it.
	AskWords map[string]string
	// AskMeta holds each waiting run's harness, home and ask timeout. The band and cards shorten paths against
	// the run's home and explain how long the request is held.
	AskMeta map[string]askMeta
	// Now is the time the shared page chrome was read.
	Now time.Time
	// ManualRefresh offers a native reload link when scripts are off. Automatic
	// document reloads would discard keyboard focus and open disclosures. Sig and
	// Rev identify the live state for in-place script updates (regions.go).
	ManualRefresh bool
	Sig, Rev      string
	Notes         []string
	// bannered are the count reasons a banner in Notes already states (bannerReasons).
	bannered map[string]bool
	// BaselineNotice reports unreadable or unapplied baselines on HTML pages and live regions.
	BaselineNotice string
	Query          string
	// CSRF is the session's token, which every form that changes something carries.
	CSRF string
	// Flash is the line the action just taken left for this page (flash.go), nil on every other view.
	Flash *flash
}

type page struct {
	chrome
	Data any
	// L is the page's live regions, each rendered once with its hash (regions.go); the layout and the page's
	// template place them with {{template "live" (index $.L "<region>")}}.
	L map[string]*liveRegion
}

func (s *Server) render(w http.ResponseWriter, status int, name string, c chrome, data any) {
	if tw, ok := w.(*tourWriter); ok {
		c.Tour, c.TourOffer = tw.frame, tw.offer
		if d, ok := data.(overviewData); ok && d.Guide != nil && d.Guide.Done {
			c.TourOffer = false
		}
		if d, ok := data.(agentsData); ok && d.V.GuideDone {
			c.TourOffer = false
		}
		w = tw.ResponseWriter
		if c.Tour != nil {
			if d, ok := data.(newData); ok && d.Created != nil && c.Tour.Builder && c.Tour.Pending == 0 {
				c.Tour.Title = "Its contract is saved"
				c.Tour.Instruction = "Open Enforce to start a run with its saved rules."
				c.Tour.Action, c.Tour.Href = "Enforce its rules", "/guide?step=enforce"
			}
			c.Title = "Guide: " + c.Tour.Title
			c.ManualRefresh = false
		}
	}
	s.shell(&c)
	c.BaselineNotice = s.baselineNotice()
	if fw, ok := w.(*flashWriter); ok {
		c.Flash = fw.flash
	}
	renderPage(w, status, s.pages[name], name, page{chrome: c, Data: data})
}

// AskWordsJSON is AskWords for the navigation's data-ask-words, which place.js reads.
func (c chrome) AskWordsJSON() string {
	if len(c.AskWords) == 0 {
		return ""
	}
	b, _ := json.Marshal(c.AskWords)
	return string(b)
}

// shell fills what the frame of every page shows and no ledger read decides: the computer's name, the CSRF token and
// the navigation. A page that calls renderPage itself must call it too, or its bottom bar differs from every other page's.
func (s *Server) shell(c *chrome) {
	c.Host, c.Ledger, c.CSRF, c.Preview = s.host, s.cfg.Ledger, s.csrf, s.cfg.Preview
	// Agents has its own place in the main navigation wherever the dashboard can read the user's state.
	c.AgentsNav = s.cfg.Agents != nil || s.cfg.Guide != nil
}

// renderPage writes page name of template set t: the page, or, for a region request (fragWriter), its changed live
// regions.
func renderPage(w http.ResponseWriter, status int, t *template.Template, name string, p page) {
	if !p.globalNumbersSet {
		http.Error(w, "tego-control serve: render: global numbers scope is required", http.StatusInternalServerError)
		return
	}

	if name == "runs" {
		// A body stylesheet can pause parsing after the shell paints, before
		// the document is tall enough for native reload scroll restoration.
		p.HeadStyles = []string{"/static/compare.css"}
	}
	if fw, ok := w.(*fragWriter); ok {
		renderRegions(fw, status, t, name, p)
		return
	}
	var err error
	if p.L, err = regions(t, name, p, nil); err != nil {
		http.Error(w, "tego-control serve: render: "+err.Error(), http.StatusInternalServerError)
		return
	}
	var buf bytes.Buffer
	if tw, ok := twinOf(t); ok {
		var out bytes.Buffer
		err := tw.ExecuteTemplate(&out, "layout", p)
		if err == nil {
			err = spliceRegions(&buf, out.Bytes(), p.L)
		}
		if err != nil {
			http.Error(w, "tego-control serve: render: "+err.Error(), http.StatusInternalServerError)
			return
		}
	} else if err := t.ExecuteTemplate(&buf, "layout", p); err != nil {
		http.Error(w, "tego-control serve: render: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = w.Write(visibleHTML(buf.Bytes()))
}

// banner records that a banner in Notes states the count reason of kind (bannerReasons).
func (c *chrome) banner(kind string) {
	if c.bannered == nil {
		c.bannered = map[string]bool{}
	}
	c.bannered[bannerReasons[kind]] = true
}

// CountNotes are the page's count reasons that no banner states already.
func (c chrome) CountNotes() []string {
	var out []string
	for _, note := range c.Numbers.Notes() {
		if !c.bannered[note] && note != c.GlobalNumbers.Queue.Reason && note != "Could not read: "+c.GlobalNumbers.Queue.Error {
			out = append(out, note)
		}
	}
	return out
}

// maxBanner is how many waiting asks the banner shows; the rest are a link to Approvals.
const maxBanner = 3

func (s *Server) chromeOf(snap *ledgerview.Snapshot, title, nav string) chrome {
	c := chrome{Title: title, Nav: nav, Now: s.cfg.Now(), BaselineNotice: s.baselineNotice(), Numbers: snapshotNumbers(snap), GlobalNumbers: snapshotNumbers(snap), globalNumbersSet: true}
	pendingCut := false
	for _, r := range snap.Runs {
		pendingCut = pendingCut || r.PendingCut
		if r.Live {
			c.Live = true
		}
	}
	if pendingCut {
		c.Notes = append(c.Notes, "Too many pending requests to list. Inspect the ledger or stop the affected run.")
		c.banner("queue")
	}
	c.Asks = snap.Pending()
	c.Pending = len(c.Asks)
	for _, a := range c.Asks {
		key := url.QueryEscape(a.Run + "/" + a.AskID)
		c.AskKeys = append(c.AskKeys, key)
		if c.AskWords == nil {
			c.AskWords = map[string]string{}
		}
		v := requestOf(a, nil)
		c.AskWords[key] = v.Band.Agent + " wants to " + bandVerb(a.Op, a.Rule, a.Hold) + " " + v.Band.Target
	}
	c.AskMeta = s.askMetas(snap, c.Asks)
	if len(c.Asks) > maxBanner {
		c.Asks = c.Asks[:maxBanner]
	}
	st := stateOf(snap)
	c.Sig, c.Rev = st.Sig, st.Rev
	if snap.RunsCut {
		c.RunLimit, c.CandidateRuns = ledgerview.MaxRuns, snap.TotalRuns
		c.banner("omitted")
	}
	if snap.LinesCut {
		c.Notes = append(c.Notes, "Showing bounded event windows. Run totals cover all decoded events; searches and highlights cover the displayed windows.")
		c.banner("window")
	}
	return c
}

// askFirst puts the waiting requests of run ahead of every other agent's in what the banner offers (the oldest of them
// first, then the others, oldest first): a person on a run's page answers that run's request, not a stranger's. A
// run with none leaves the banner as every other page has it. The count and the navigation still cover every request.
func (s *Server) askFirst(c *chrome, snap *ledgerview.Snapshot, run string) {
	var own, rest []ledgerview.Ask
	for _, a := range snap.Pending() {
		if a.Run == run {
			own = append(own, a)
		} else {
			rest = append(rest, a)
		}
	}
	if len(own) == 0 {
		return
	}
	asks := slices.Concat(own, rest)
	c.AskMeta = s.askMetas(snap, asks)
	c.Asks = asks[:min(len(asks), maxBanner)]
}

// builderGetRoutes registers every read route of the contract builder. The
// read-only filesystem regression walks this same table, including aliases.
var builderGetRoutes = []struct {
	path  string
	serve func(*Server, http.ResponseWriter, *http.Request)
}{
	{"/rules", (*Server).rules},
	{"/rules/new", (*Server).rulesNew},
	{"/rules/change", (*Server).rulesChange},
	{"/rules/change/preview", (*Server).rulesChange},
	{"/rules/change/saved", (*Server).rulesChange},
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	if p == "/guide" {
		s.guideEntry(w, r)
		return
	}
	w = s.tourRequest(w, r)
	for _, route := range builderGetRoutes {
		if p == route.path {
			route.serve(s, w, r)
			return
		}
	}
	switch {
	case p == "/":
		s.home(w, r)
	case p == "/overview":
		s.overview(w, r)
	case p == "/agents":
		s.agentsPage(w, r)
	case strings.HasPrefix(p, "/agents/"):
		s.agentPage(w, r)
	case p == "/detections":
		s.detections(w, r)
	case p == "/refusals":
		s.refusalHours(w, r)
	case p == "/more":
		s.more(w, r)
	case p == "/glossary":
		s.glossary(w, r)
	case p == "/severity":
		s.severity(w, r)
	case p == "/runs":
		s.runs(w, r)
	case p == "/status.json":
		s.status(w, r)
	case p == "/events":
		s.events(w, r)
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/rows"):
		s.rows(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/rows"))
	case strings.HasPrefix(p, "/runs/") && strings.HasSuffix(p, "/stop"):
		s.stopConfirm(w, r, strings.TrimSuffix(strings.TrimPrefix(p, "/runs/"), "/stop"))
	case strings.HasPrefix(p, "/runs/") && strings.Contains(p, "/investigate/"):
		s.investigate(w, r)
	case strings.HasPrefix(p, "/runs/") && strings.Contains(p, "/lines/"):
		s.eventDetail(w, r)
	case isFenceChange(p):
		s.liftPreview(w, r, fenceRunOf(p))
	case strings.HasPrefix(p, "/runs/"):
		s.run(w, r, strings.TrimPrefix(p, "/runs/"))
	case p == "/logs":
		s.logs(w, r)
	case p == "/logs/rows":
		s.logsRows(w, r)
	case p == "/logs/changes":
		s.logsChangeRows(w, r)
	case p == "/logs/line":
		s.logsLine(w, r)
	case p == "/logs.jsonl":
		s.logsJSONL(w, r)
	case p == "/logs.csv":
		s.logsCSV(w, r)
	case p == "/approvals":
		s.approvals(w, r)
	case p == "/contracts" || strings.HasPrefix(p, "/contracts/"):
		s.contractsAlias(w, r)
	case p == "/rule":
		s.rulePage(w, r)
	case p == "/compare":
		s.compare(w, r)
	case p == "/machine":
		s.machine(w, r)
	default:
		if !s.layerGet(w, r) {
			s.fail(w, http.StatusNotFound, "Not found", "There is no page at this address.")
		}
	}
}

// contractsAlias answers GET /contracts, /contracts/new and /contracts/change (with its /preview and /saved) with 303
// to the same page under /rules, the query kept. The pages are named Contracts since the dashboard took the command
// line's word (docs/DASHBOARD.md, Contract and refused); their addresses stay /rules, where every link, bookmark, form, live region and printed
// line already points, and no address ever said policy. The alias only lets the page's name be typed. It is not
// cached (Cache-Control no-store, as every page), so the canonical address can still change later. Any other path
// under /contracts is the 404 page.
func (s *Server) contractsAlias(w http.ResponseWriter, r *http.Request) {
	dst := "/rules" + strings.TrimPrefix(r.URL.Path, "/contracts")
	known := false
	for _, route := range builderGetRoutes {
		known = known || dst == route.path
	}
	if !known {
		s.fail(w, http.StatusNotFound, "Not found", "There is no page at this address.")
		return
	}
	if r.URL.RawQuery != "" {
		dst += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, dst, http.StatusSeeOther)
}

func (s *Server) load(w http.ResponseWriter) (*ledgerview.Snapshot, bool) {
	snap, err := ledgerview.Load(s.cfg.Ledger)
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "The ledger could not be read", err.Error())
		return nil, false
	}
	return snap, true
}

type errorData struct {
	Heading, Text string
	Technical     bool
	// Visible shows Text in the page itself, not under Technical details: the text is what the person is to do, and
	// for a check that did not finish it names the cause.
	Visible bool
}

// chromeFromLedger reads global chrome for a page without another snapshot.
// An unreadable root is unknown, never an exact empty global source.
func (s *Server) chromeFromLedger(title, nav string) chrome {
	snap, err := ledgerview.LoadNow(s.cfg.Ledger)
	if err != nil {
		snap = &ledgerview.Snapshot{ReadError: err.Error()}
	}
	c := s.chromeOf(snap, title, nav)
	// Recovery and retired POST receipts have no valid live GET to follow.
	c.Sig, c.Rev = "", ""
	return c
}

// fail answers status with the error page. Its top bar, nav and banner say what every other page says, read from the
// snapshot the live state reads (ledgerview.LoadNow, which never waits): Live while a run is live, the Approvals
// count and the waiting-ask banner. They say it as of the answer: the page follows nothing (no signature, so live.js
// leaves it alone, and a region request of its address would only answer status again), and carries none of chromeOf's
// notes about runs or lines left out, since it lists none. An unreadable root keeps global presence and waiting unknown.
func (s *Server) fail(w http.ResponseWriter, status int, heading, text string) {
	s.failPage(w, status, "", heading, text, false)
}

// failIn is fail for a page that belongs to a section of the navigation, which it marks (nav).
func (s *Server) failIn(w http.ResponseWriter, status int, nav, heading, text string) {
	s.failPage(w, status, nav, heading, text, false)
}

// failPage is fail with the text shown on the page itself when visible (a refusal that says what to do and why).
func (s *Server) failPage(w http.ResponseWriter, status int, nav, heading, text string, visible bool) {
	c := s.chromeFromLedger(heading, nav)
	c.Sig, c.Rev, c.Notes = "", "", nil
	c.RunLimit, c.CandidateRuns = 0, 0
	s.render(w, status, "error", c, errorData{Heading: heading, Text: text, Technical: status >= 500 && !visible, Visible: visible})
}

type overviewData struct {
	AttentionSource attentionSource
	Live            []*ledgerview.Run
	Recent          []*ledgerview.Run
	Refusals        []ledgerview.Row
	// Background are the refusals the run page's Highlights call background (ledgerview.Signal), folded under
	// Refusals; BgLines counts them all, Background lists the newest few.
	Background        []ledgerview.Row
	BgLines           int
	Pending           []ledgerview.Ask
	Total             int
	Refused           int
	RefusedToday      int
	RefusedTodayLower bool
	RefusalRecords    []*ledgerview.Run
	RefusalUnreadable bool
	// ReadsNote is the receipt's sentence for a run whose refused reads leave no line, beside today's count
	// (ledgerview.ReceiptRefusedWordsRuns), "" when every run records them.
	ReadsNote string
	Now       time.Time
	SysRefuse int
	Chain     ledgerview.LedgerChain
	MaxChain  int
	// V is each run's verdict. Leaked counts recorded leaks; Watched counts runs with actual
	// sensitive reads that are not routine own-login reads. Matter and BgTotal
	// split the refused lines the way the run pages do (ledgerview.Signal: the ones that matter, the background ones).
	// Homes is each listed refusal's run home, for the path shortener. CmpURL compares the newest watched run with the
	// newest enforced one, "" without both.
	V               map[string]ledgerview.Verdict
	Leaked, Watched int
	// LeakedRuns and ReadRuns are the runs Leaked and Watched count, by id; Extra are the attention items a layer adds
	// (layerAttention), none in a build without one.
	LeakedRuns, ReadRuns []string
	Extra                []attentionItem
	Matter, BgTotal      int
	Homes                map[string]string
	CmpURL               string
	// Folds are the listed refusals that stand for one program refused under several paths (progFold), by row key.
	Folds map[string]progFold
	// Charts are the tiles' sparklines and the two bars under them (ovcharts.go).
	Charts ovCharts
	// Grid is the detections counted by severity and channel; Top the newest High and Medium ones (detections.go).
	Grid sevGrid
	Top  []detection
	// Guide is the machine's setup steps and the one next step, as tego setup tells them (setupguide.go); nil when the
	// server has none.
	Guide     *setupGuide
	GuideOpen bool
}

// sevGrid is the Overview's figure: blocked actions that are not routine, by severity (rows) and channel (columns).
type sevGrid struct {
	Channels []string
	Rows     []sevRow
	High     int
	Medium   int
	Total    int
}

// sevRow is one severity's counts, one per channel, and their sum.
type sevRow struct {
	Sev   string
	Cells []int
	Sum   int
}

// gridOf counts all by severity and channel.
func gridOf(all []detection) sevGrid {
	g := sevGrid{Channels: []string{"Files", "Programs", "Network"}}
	for _, sev := range []ledgerview.Severity{ledgerview.SevHigh, ledgerview.SevMedium, ledgerview.SevLow} {
		row := sevRow{Sev: sev.String(), Cells: make([]int, len(g.Channels))}
		for _, x := range all {
			if x.Severity != sev {
				continue
			}
			row.Cells[slices.Index(g.Channels, x.Channel)]++
			row.Sum++
		}
		g.Rows = append(g.Rows, row)
		g.Total += row.Sum
	}
	g.High, g.Medium = g.Rows[0].Sum, g.Rows[1].Sum
	return g
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	snap, ok := s.load(w)
	if !ok {
		return
	}
	d := overviewData{AttentionSource: attentionSourceOf(snap), Now: s.cfg.Now(), Total: len(snap.Runs), Pending: snap.Pending()}
	d.RefusedToday, d.RefusedTodayLower, d.RefusalRecords = dailyRefusals(snap, d.Now)
	d.ReadsNote = ledgerview.ReceiptRefusedWordsRuns(snap.Runs, d.RefusedToday)
	for _, r := range d.RefusalRecords {
		d.RefusalUnreadable = d.RefusalUnreadable || r.Bad > 0 || r.ReadError != ""
	}
	for _, r := range snap.Runs {
		// Recent runs are the newest runs not running: a running run is under Running now, so its new lines move one
		// table, not two (each a live region of its own, regions.go).
		if r.Live {
			d.Live = append(d.Live, r)
		} else if len(d.Recent) < 8 {
			d.Recent = append(d.Recent, r)
		}
		d.Refused += r.Refusals
		d.SysRefuse += r.SysRefusals // counted as Refusals is, a mirror with its action
	}
	sigs := s.signals(snap.Runs) // one Signal per run for the whole page
	d.Refusals, d.Background, d.BgLines, d.Folds = s.overviewRefusals(snap, sigs, 8)
	s.labelRows(d.Refusals)
	s.labelRows(d.Background)
	relabelLive(d.Refusals, snap.Find)
	relabelLive(d.Background, snap.Find)
	s.overviewStory(snap, sigs, &d)
	d.Charts = overviewCharts(snap.Runs, d.V)
	all, _ := s.detectionList(snap, sigs)
	d.Grid = gridOf(all)
	for _, x := range all {
		if x.Severity >= ledgerview.SevMedium && len(d.Top) < 6 {
			d.Top = append(d.Top, x)
		}
	}
	d.Chain, d.MaxChain = ledgerview.VerifySnapshot(r.Context(), snap, s.cfg.Anchor), ledgerview.MaxChainRuns
	d.Extra = s.layerAttention(snap, &d)
	d.Guide = s.setupGuide(r.Context(), snap)
	if guideHidden(r) && !guideNeedsAttention(d.Guide) {
		d.Guide = nil
	}
	d.GuideOpen = r.URL.Query().Get("guide") == "1"
	c := s.chromeOf(snap, "Overview", "overview")
	qualifyOverviewCharts(&d.Charts, c.Numbers)
	if d.RefusedTodayLower && c.Numbers.Daily.Error == "" {
		// The daily aggregate knows more than the page-wide scopes: a refusal outside the retained windows may still
		// be bounded to an earlier day. Its own lower bound is the one the count shows; the note below names why.
		c.Numbers.Daily = countScope{Lower: true, Reason: "Some records needed for today's count are incomplete."}
	} else if !d.RefusedTodayLower {
		c.Numbers.Daily = countScope{}
	}
	if c.Live {
		c.ManualRefresh = true
	}
	s.render(w, http.StatusOK, "overview", c, d)
}

// runsData is the Runs page: the running runs (on the first page only), then a page of the others, newest first.
type runsData struct {
	// Live are the running runs that match State, shown above the others on the first page; Runs is this page of
	// the others (ended and lost), newest first.
	Live, Runs []*ledgerview.Run
	// All is every run, for the Compare chooser.
	All                                   []*ledgerview.Run
	State                                 string
	Query, Period, PeriodLabel, FilterURL string
	FilterPage, Filtered                  bool
	Matches, Today                        int
	Count                                 map[string]int
	Now                                   time.Time
	V                                     map[string]ledgerview.Verdict
	// Before is this page's cursor ("" on the first page): the others start after the run with that id. Older is the
	// next page's ("" when this is the last), and From, To and Rest place the page among the Rest others (1-based).
	Before, Older  string
	From, To, Rest int
	// Room says how much disk the runs take and how to remove old ones, "" where that is little or not counted yet.
	Room string
}

// runsPage is how many runs other than the running ones a page of Runs lists; "Older runs" pages back by run id.
const runsPage = 100

// runsQuery is the address of a Runs page: the state filter and the cursor, either one left out when empty.
func runsQuery(state, before string, filters ...string) string {
	q := url.Values{}
	if len(filters) > 0 && filters[0] != "" {
		q.Set("q", filters[0])
	}
	if len(filters) > 1 && filters[1] != "" {
		q.Set("period", filters[1])
	}
	if state != "" {
		q.Set("state", state)
	}
	if before != "" {
		q.Set("before", before)
	}
	if len(q) == 0 {
		return "/runs"
	}
	return "/runs?" + q.Encode()
}

func (s *Server) runs(w http.ResponseWriter, r *http.Request) {
	snap, ok := s.load(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	d := runsData{State: q.Get("state"), Before: q.Get("before"), Count: map[string]int{}, Now: s.cfg.Now(), All: snap.Runs}
	d.Query, d.Period, d.FilterPage = q.Get("q"), q.Get("period"), q.Get("filters") == "1"
	d.Filtered = d.Query != "" || d.State != "" || d.Period != ""
	d.PeriodLabel = "All time"
	var since time.Time
	switch d.Period {
	case "today":
		since = time.Date(d.Now.Year(), d.Now.Month(), d.Now.Day(), 0, 0, 0, 0, d.Now.Location())
		d.PeriodLabel = "Today"
	case "24h":
		since = d.Now.Add(-24 * time.Hour)
		d.PeriodLabel = "Last 24 hours"
	case "7d":
		since = d.Now.Add(-7 * 24 * time.Hour)
		d.PeriodLabel = "Last 7 days"
	default:
		d.Period = ""
	}
	fq := url.Values{"filters": {"1"}}
	if d.State != "" {
		fq.Set("state", d.State)
	}
	if d.Query != "" {
		fq.Set("q", d.Query)
	}
	if d.Period != "" {
		fq.Set("period", d.Period)
	}
	d.FilterURL = "/runs?" + fq.Encode()
	query := strings.ToLower(d.Query)
	var live, rest []*ledgerview.Run
	for _, run := range snap.Runs {
		st := run.State()
		d.Count[st]++
		if run.Start.In(d.Now.Location()).Format("2006-01-02") == d.Now.Format("2006-01-02") {
			d.Today++
		}
		if (!since.IsZero() && run.Start.Before(since)) || (d.Query != "" && !strings.Contains(strings.ToLower(run.Agent+" "+run.ID), query)) {
			continue
		}
		if d.State == "" || d.State == st {
			d.Matches++
		}
		switch {
		case d.State != "" && d.State != st:
		case st == "running":
			live = append(live, run)
		default:
			rest = append(rest, run)
		}
	}
	d.Count["all"] = len(snap.Runs)
	start := 0
	if d.Before != "" {
		// A cursor whose run left the snapshot (evicted, deleted) starts again at the newest page.
		if i := slices.IndexFunc(rest, func(x *ledgerview.Run) bool { return x.ID == d.Before }); i >= 0 {
			start = i + 1
		} else {
			d.Before = ""
		}
	}
	if d.Before == "" {
		d.Live = live
	}
	end := min(start+runsPage, len(rest))
	d.Runs, d.From, d.To, d.Rest = rest[start:end], start+1, end, len(rest)
	if end < len(rest) {
		d.Older = rest[end-1].ID
	}
	d.V = s.verdicts(snap.Runs, slices.Concat(d.Live, d.Runs))
	d.Room = ledgerview.Open(s.cfg.Ledger).RunsRoom(d.Now).Line()
	c := s.chromeOf(snap, "Runs", "runs")
	if d.State != "" && d.State != "ended" {
		c.Numbers.Selection = worse(c.Numbers.Selection, c.Numbers.Live)
	}
	if d.State == "ended" {
		c.Numbers.Rest = c.Numbers.Aggregate
	}
	if c.Live {
		c.ManualRefresh = true
	}
	s.render(w, http.StatusOK, "runs", c, d)
}

type runData struct {
	AttentionSource attentionSource
	Details         bool
	Run             *ledgerview.Run
	Tab             string
	Lines           []ledgerview.Row
	Refusals        []ledgerview.Row
	Now             time.Time
	Shown           int
	Kinds           []kindCount
	Verdict         string
	// Total is the timeline's row count. Before is this page's cursor (0 on the newest page), Older the next page's
	// (0 when there is none), After the run's last line read, which a live page polls after.
	Total                int
	Before, Older, After uint64
	// Rows is the unfiltered timeline's row count, the number its tab and its All chip show: one per refusal and
	// per folded group, so it agrees with the rows below it (the receipt counts lines).
	Rows  int
	Chain ledgerview.Chain
	// Blocks are the run's live blocks; BlockErr says why they could not be read, in plain words
	// (rulesview.LiveErrWords). Live is what each one does to the run now (livechip.go): the run's live facts and the
	// blocks' serials.
	Blocks     []liveblock.Entry
	BlockErr   string
	BlockKinds []liveblock.Kind
	Live       liveView
	// BlockKind and BlockValue prefill the Block now form (the Block link on a timeline row sets them).
	BlockKind, BlockValue string
	// Learn and Drift are the Least privilege and Unused permissions tabs, read only when one is open. On an
	// enforced run Least privilege reads Drift too: Cut is the grants to remove and Keep the protections it keeps.
	Learn     *rulesview.Learned
	Drift     *rulesview.Drifted
	Keep, Cut []string
	// Signal is the Highlights card and the grouped refusals; View is "lines" for the Refusals tab's every-line
	// view; BgOpen opens its Background fold.
	Signal *ledgerview.RunSignal
	Reads  *readContext
	View   string
	BgOpen bool
	// Changes are the rule-change rows among the timeline's (changefeed.go), on its unfiltered pages.
	Changes changesAt
	// Receipt is the Receipt tab's, from internal/check/receipt, read only when that tab is open.
	Receipt *receiptView
	// Procs is the Processes tab's tree (procs.go), built only when that tab is open.
	Procs *procsView
	// Stopping is a live run a stop was asked of (its stop marker is in place): the header says Stopping, not Stop.
	Stopping bool
	// Story is the run's verdict (the banner above Highlights) and Home its home for the path shortener.
	Story ledgerview.Verdict
	Home  string
	// Withheld are the leak destinations the Least privilege proposal leaves out (rulesview.Withhold).
	Withheld []string
	// Adjustable is a run whose run_start says live_mode adjustable (ADR 0125): its head shows the mode's chip.
	Adjustable bool
	// CanSetUp is a dashboard with the rule service's New contract (Config.Setup), for a run that has ended: the head's
	// "Make a contract" and the Tighten tab's "Make a contract from this run" then open it with the run chosen, which
	// saves the proposal as tego rules learn --save does.
	CanSetUp bool
	// CanAct is a dashboard whose rule service makes a rule from a line (ActService): Highlights then links a secret
	// the run touched to the line, with the block action picked.
	CanAct bool
}

type kindCount struct {
	Kind string
	N    int
}

func (s *Server) run(w http.ResponseWriter, r *http.Request, id string) {
	tab := "timeline"
	if i := strings.IndexByte(id, '/'); i >= 0 {
		id, tab = id[:i], id[i+1:]
	}
	if tab == "least-privilege.yaml" {
		s.downloadProposal(w, r, id)
		return
	}
	if !slices.Contains([]string{"timeline", "refusals", "processes", "receipt", "least-privilege", "unused"}, tab) {
		s.fail(w, http.StatusNotFound, "Not found", "A run page has the tabs timeline, refusals, processes, receipt, least-privilege and unused.")
		return
	}
	run, err := ledgerview.LoadRun(s.cfg.Ledger, id)
	if errors.Is(err, os.ErrNotExist) {
		s.fail(w, http.StatusNotFound, "No such run", "No run "+id+" is in this ledger root.")
		return
	}
	if err != nil {
		s.fail(w, http.StatusInternalServerError, "The run could not be read", err.Error())
		return
	}
	snap, ok := s.load(w)
	if !ok {
		return
	}
	q := r.URL.Query()
	d := runData{AttentionSource: runAttentionSource(run), Details: q.Get("details") == "1", Run: run, Tab: tab, Now: s.cfg.Now(), Refusals: ledgerview.RunRefusals(run), Verdict: q.Get("verdict"),
		Chain: ledgerview.VerifyRun(r.Context(), s.cfg.Ledger, id, s.cfg.Anchor, run)}
	// Every tab's head links "Make a contract" straight to New contract from this run where it is served; the
	// Tighten tab offers it too.
	d.CanSetUp = s.cfg.Setup != nil && !run.Live
	_, d.CanAct = s.cfg.Rules.(ActService)
	d.BlockKinds = liveblock.Kinds
	if k, err := liveblock.ParseKind(q.Get("block")); err == nil {
		if v := q.Get("value"); len(v) <= liveblock.MaxValueBytes {
			d.BlockKind, d.BlockValue = string(k), v
		}
	}
	s.fillRunTab(r.Context(), &d)
	s.fillRunLive(&d)
	view, rows := s.fillRunTimeline(&d, snap, q)
	s.fillRunSignal(&d, snap, view, rows)
	d.View, d.BgOpen = q.Get("view"), q.Get("bg") == "open"
	if d.Verdict == "" {
		d.Changes = placed(rows, changesOfRun(s.feed(r.Context()), run), d.Before == 0, d.Older == 0)
	}
	for _, k := range []string{"exec", "fs", "net", "refused", "ask", "answer", "gap", "limit", "mcp", "decision"} {
		if n := run.Kinds[k]; n > 0 {
			d.Kinds = append(d.Kinds, kindCount{k, n})
		}
	}
	s.render(w, http.StatusOK, "run", s.runChrome(snap, d), d)
}

// fillRunTab reads what the open tab shows beyond the timeline: the process tree, the receipt, the proposal and the
// rules never used.
func (s *Server) fillRunTab(ctx context.Context, d *runData) {
	run, id := d.Run, d.Run.ID
	switch d.Tab {
	case "processes":
		d.Procs = procsFor(s.cfg.Ledger, run, d.Now)
	case "receipt":
		d.Receipt = loadReceipt(ctx, s.cfg.Ledger, id, s.sensitiveOf(rulesview.RunLists(s.cfg.Ledger, id), run), s.receiptPricing())
		d.Receipt.Gap = readGap(run)
	case "least-privilege":
		d.Learn = rulesview.Learn(ctx, s.cfg.Ledger, s.cfg.Anchor, id, rulesview.Options{Machine: s.cfg.Machine, Profiles: s.cfg.Profiles})
		if run.Tier != "observe" {
			d.Drift = rulesview.Drift(ctx, s.cfg.Ledger, id, rulesview.Options{Machine: s.cfg.Machine, Anchor: s.cfg.Anchor})
			d.Keep, d.Cut = keepOf(rulesview.RunLists(s.cfg.Ledger, id)), cutOf(d.Drift)
		}
	case "unused":
		d.Drift = rulesview.Drift(ctx, s.cfg.Ledger, id, rulesview.Options{Machine: s.cfg.Machine, Anchor: s.cfg.Anchor})
	}
}

// fillRunLive reads what a running run lets a person do now: stop, pause and block, from the run's live facts and overlay.
func (s *Server) fillRunLive(d *runData) {
	run, id := d.Run, d.Run.ID
	d.Stopping = run.Live && runact.Stopping(s.cfg.Ledger, id)
	d.Adjustable = ledgerview.LiveFactsOf(run).Adjustable
	// The live facts (one pass over the run's lines per version) serve only the Block now panel and the head's
	// button, which show while the run runs; an ended run skips them. The overlay is still read for its blocks.
	if run.State() == "running" {
		d.Live.Facts = ledgerview.LiveFactsOf(run)
		d.Live.Pause = pauseAskOf(runact.PauseRequest(s.cfg.Ledger, id), d.Live.Facts)
		d.Live.LauncherUnknown = launcherUnknown(s.cfg.Ledger, id)
	}
	if lb, err := runact.Live(s.cfg.Ledger, id); err != nil {
		d.BlockErr = rulesview.LiveErrWords(err)
	} else {
		d.Blocks, d.Live.Serials, d.Live.Serial = lb.Blocks, lb.Serials, lb.Serial
		d.Live.Now = s.cfg.Now()
	}
}

// fillRunTimeline picks the page of the timeline the address asks for and returns the run the page reads (a window of
// it when an older page is asked for) and the page's rows.
//
// The timeline reads newest first, with identical refusals folded, so a live run's latest action is at the top.
// It shows timelinePage rows at a time and "Older" pages back by seq (?before=<seq>), so a new line never shifts
// a page; a live run's newest page adds its new rows itself (static/live.js fetching /runs/<id>/rows).
func (s *Server) fillRunTimeline(d *runData, snap *ledgerview.Snapshot, q url.Values) (view *ledgerview.Run, rows []ledgerview.Row) {
	run := d.Run
	view = run
	if before, err := strconv.ParseUint(q.Get("before"), 10, 64); err == nil && run.Cut && before > 0 {
		if window, err := ledgerview.WindowBefore(s.cfg.Ledger, run, before); err == nil {
			view = window
		}
	}
	tl := s.timelineOf(snap.Runs, view, d.Verdict)
	d.Total, d.After = tl.Len(), lastSeq(run)
	d.Rows = d.Total
	if d.Verdict != "" {
		d.Rows = timeline(run, "").Len()
	}
	start := 0
	if b, err := strconv.ParseUint(q.Get("before"), 10, 64); err == nil {
		d.Before = b
		start = tl.Below(b)
	}
	rows = tl.Rows(start, start+timelinePage)
	if tl.Len()-start > timelinePage || view.Cut && len(rows) > 0 && rows[len(rows)-1].Seq > 0 {
		d.Older = rows[len(rows)-1].Seq
	}
	return view, rows
}

// fillRunSignal reads the run's signal and verdict, and labels the groups, the timeline rows and the refusals with the
// rules that decided them.
func (s *Server) fillRunSignal(d *runData, snap *ledgerview.Snapshot, view *ledgerview.Run, rows []ledgerview.Row) {
	run := d.Run
	lists := rulesview.RunLists(s.cfg.Ledger, run.ID)
	d.Signal = s.signalOf(snap.Runs, run)
	d.Reads = readContextOf(view, s.signalOf(snap.Runs, view))
	d.Story, d.Home = ledgerview.RunVerdict(run, d.Signal), ledgerview.RunHome(run)
	d.Reads.verdict = d.Story
	if d.Tab == "least-privilege" && d.Learn != nil && d.Learn.Err == "" && d.Story.Kind == ledgerview.VerdictLeak {
		// A contract made from a run that leaked never allows where its secrets went (QA PW-1). Learned is the
		// shared cache's value, so the withheld text goes on a copy.
		l := *d.Learn
		l.Text, d.Withheld = rulesview.Withhold(l.Text, d.Story.NeverAllow())
		d.Learn = &l
	}
	blocks := blockLabels(run)
	for i := range d.Signal.Groups {
		g := &d.Signal.Groups[i]
		g.Label = rowRuleLabel(g.Event, lists)
		if l, ok := blocks[g.Rule]; ok {
			g.Label = l
		}
	}
	for i := range rows {
		rows[i].Label = rowRuleLabel(rows[i].Event, lists)
		watchLabel(&rows[i], run)
	}
	for i := range d.Refusals {
		d.Refusals[i].Label = rowRuleLabel(d.Refusals[i].Event, lists)
	}
	relabelLive(rows, func(string) *ledgerview.Run { return run })
	ledgerview.GroupSteps(rows, run)
	relabelLive(d.Refusals, func(string) *ledgerview.Run { return run })
	d.Lines, d.Shown = rows, len(rows)
}

// runChrome is the run page's frame: its title and navigation, and the notices a bounded or busy record calls for.
func (s *Server) runChrome(snap *ledgerview.Snapshot, d runData) chrome {
	run := d.Run
	title := run.Agent
	if title == "" {
		title = run.ID
	}
	c := s.chromeOf(snap, title+" · run", "runs")
	s.askFirst(&c, snap, run.ID)
	// The run's own numbers follow its own record; the waiting count in the navigation and title stays the queue's.
	numbers := runNumbers(run)
	numbers.Queue = c.Numbers.Queue
	if numbers.Queue.incomplete() {
		for _, l := range c.Numbers.Links {
			numbers.addLink(l)
		}
	}
	c.Numbers = numbers
	// One outer request band retains the shared pointer and keyboard hold.
	if run.Live && d.Before == 0 {
		// The timeline adds its own rows and the rest of the page updates its live regions in place (live.js); the
		// native refresh is explicit in a browser without JavaScript.
		c.ManualRefresh = true
	}
	if run.PendingCut {
		c.Notes = append(c.Notes, "Too many simultaneous unanswered requests to list; inspect the full ledger or stop the run.")
		c.banner("queue")
	}
	if run.Cut {
		c.Notes = append(c.Notes, "Showing a bounded window of this run. Counts cover the full run; highlights, searches and process details cover this window. Older opens earlier timeline windows; download the full ledger for all events.")
		c.banner("window")
	}
	return c
}

type approvalsData struct {
	AttentionSource attentionSource
	Selected        *ledgerview.Ask
	Answered        *answered
	Missing         bool
	Detail          bool
	Pending         []ledgerview.Ask
	Now             time.Time
	// Recent is the newest answers, from every run; Lost is the asks of runs that crashed before anyone answered.
	Recent []answered
	Lost   []ledgerview.Ask
	// Homes is the home of each run Recent and Lost list, and Cwds its working directory, so their paths read ~/… and
	// ./… as the cards' do. (The cards' harness, home and timeout come from chrome.AskMeta.)
	Homes, Cwds map[string]string
	// Standing is each live run's standing answers where its contract keeps them across the agent's restarts.
	Standing []standingRun
	// Tab is "" (Waiting) or "history"; Sessions is History's answers by run, newest run first, and Answers how many.
	Tab      string
	Sessions []answerSession
	Answers  int
}

// answerSession is one run's answers on the History tab.
type answerSession struct {
	Managed             bool
	Run, Agent, Project string
	Start               time.Time
	Allowed, Denied     int
	Answers             []answered
}

// recentAnswers is how many answers Approvals lists under "Answered recently"; historyAnswers how many History reads.
const (
	recentAnswers  = 8
	historyAnswers = 200
)

func (s *Server) approvals(w http.ResponseWriter, r *http.Request) {
	snap, ok := s.load(w)
	if !ok {
		return
	}
	c := s.chromeOf(snap, "Approvals", "approvals")
	if c.Live {
		c.ManualRefresh = true
	}
	d := approvalsData{AttentionSource: attentionSourceOf(snap), Pending: snap.Pending(), Now: s.cfg.Now(), Recent: answersOf(snap, recentAnswers), Lost: snap.Lost(),
		Homes: map[string]string{}, Cwds: map[string]string{}}
	if r.URL.Query().Get("tab") != "history" {
		d.Standing = s.standingRuns(r.Context(), snap)
	}
	roots := func(run string) {
		r := snap.Find(run)
		d.Homes[run] = ledgerview.RunHome(r)
		if r != nil {
			d.Cwds[run] = r.Cwd
		}
	}
	for _, a := range d.Recent {
		roots(a.Run)
	}
	for _, a := range d.Lost {
		roots(a.Run)
	}
	// History reads one answer past its limit, so a cut history says so instead of passing for every answer.
	all := answersOf(snap, historyAnswers+1)
	if len(all) > historyAnswers {
		c.Numbers.History = worse(c.Numbers.History, countScope{Lower: true, Reason: "Answer history shows only the newest " + strconv.Itoa(historyAnswers) + " answers."})
		c.Numbers.addLink(countLink{Label: "Complete record of the oldest answer left out", URL: "/logs.jsonl?run=" + url.QueryEscape(all[historyAnswers].Run)})
		c.Numbers.addLink(countLink{Label: "All runs", URL: "/runs"})
		all = all[:historyAnswers]
	}
	if query := r.URL.Query(); query.Has("ask") || query.Has("run") {
		d.Detail = true
		ask, run := query.Get("ask"), query.Get("run")
		for i := range d.Pending {
			if d.Pending[i].AskID == ask && d.Pending[i].Run == run {
				d.Selected = &d.Pending[i]
				break
			}
		}
		if d.Selected == nil {
			// A saved request link is independent of the recent History page limit.
			if rr := snap.Find(run); rr != nil {
				answers := answersOf(&ledgerview.Snapshot{Runs: []*ledgerview.Run{rr}}, rr.Kinds["answer"])
				for i := range answers {
					if answers[i].AskID == ask {
						d.Answered = &answers[i]
						break
					}
				}
			}
		}
		d.Missing = d.Selected == nil && d.Answered == nil
	} else if len(d.Pending) > 0 {
		d.Selected = &d.Pending[0]
	}

	d.Answers = len(all)
	if r.URL.Query().Get("tab") == "history" {
		d.Tab = "history"
		at := map[string]int{}
		for _, a := range all { // newest first, so each run's first answer places it
			i, ok := at[a.Run]
			if !ok {
				i = len(d.Sessions)
				at[a.Run] = i
				ses := answerSession{Run: a.Run, Agent: a.Agent}
				if run := snap.Find(a.Run); run != nil {
					ses.Project, ses.Start = path.Base(run.Cwd), run.Start
					ses.Managed = run.LocalApprovalAuthority != nil
				}
				d.Sessions = append(d.Sessions, ses)
				roots(a.Run)
			}
			ses := &d.Sessions[i]
			ses.Answers = append(ses.Answers, a)
			if a.Approved {
				ses.Allowed++
			} else {
				ses.Denied++
			}
		}
	}
	s.render(w, http.StatusOK, "approvals", c, d)
}

// tlRows is what the "tlrows" template renders: timeline rows, whether the run is live (its rows offer Block), and
// whether it names a contract file (its refusals and asks offer Rule).
type tlRows struct {
	Rows     []ledgerview.Row
	Live     bool
	Contract bool
	// Changes are the rule-change rows among them (changefeed.go).
	Changes changesAt
}

// rowActs is what a timeline or log row offers beside its verdict: Block, the link that opens the run page's Block
// now panel with the program, destination or path filled in ("" when the row offers none), what it blocks in the
// link's title (BlockWhat: "program", "destination", or "file or folder" as the panel's kind reads), and the Rule
// link (the event) when Rule is set.
type rowActs struct {
	E         ledgerview.Event
	Block     string
	BlockWhat string
	Rule      bool
}

// hostDst matches a net row's target "host (ip:port)": the host, and the destination's ":port".
var hostDst = regexp.MustCompile(`^(\S+) \([^ ()]*(:\d+)\)$`)

// rowActsOf is a row's actions. Block is offered only on a live run, for an exec, net or fs row that was not already
// refused: blocking it again would change nothing. A file row's Block is of kind path (its reads and changes, and
// everything beneath it) on the path the line names first (blockPathOf), as the line page's Block now is. Rule is
// offered only where a rule can be made and is worth making: the run names a contract file (a tego watch run has
// none, and every Rule link led to an error page), and the row is a file, program or connection that was refused or
// asked about, not one of the many allowed writes.
func rowActsOf(e ledgerview.Event, live, contract bool) rowActs {
	a := rowActs{E: e}
	switch e.Kind {
	case "fs", "exec", "net", "refused":
		a.Rule = contract && (e.Refused() || e.Verdict == "ask")
	}
	if !live || e.Refused() || e.SystemLookup {
		return a
	}
	var kind liveblock.Kind
	var what, value string
	switch e.Kind {
	case "exec":
		// The program as the command names it (a path, or the bare name the agent typed, which a live block takes
		// too), read from the recorded arguments: the first word of the command line a row shows is not it when the
		// path holds a space.
		kind, what = liveblock.KindExec, "program"
		value = e.Argv0()
	case "net":
		if e.Op == "bind" || e.Op == "listen" {
			return a // a live block names a place to connect to, not a port the program opens
		}
		kind, what, value = liveblock.KindNet, "destination", e.Target
		if m := hostDst.FindStringSubmatch(e.Target); m != nil {
			// A named destination reads "host (ip:port)": block the host on that port.
			value = m[1] + m[2]
		}
	case "fs":
		kind, what, value = liveblock.KindPath, "file or folder", blockPathOf(e)
	}
	if value != "" {
		a.Block = "/runs/" + url.PathEscape(e.Run) + "?block=" + string(kind) + "&value=" + url.QueryEscape(value) + "#block"
		a.BlockWhat = what
	}
	return a
}

// blockPathOf is the path a file row's Block names: the line's path as recorded. A rename's, a link's or a symlink's
// target joins its second name after " → ", which a name may hold too, so the first is read from the line itself
// then, never cut out of the target. "" when the path is not absolute: a live path block holds only an absolute path
// (liveblock.Normalize).
func blockPathOf(e ledgerview.Event) string {
	p := e.Target
	if strings.Contains(p, " → ") {
		var f record.FSPayload
		if json.Unmarshal([]byte(e.Raw), &f) != nil {
			return ""
		}
		p = f.Path
	}
	if !strings.HasPrefix(p, "/") {
		return ""
	}
	return p
}

// ruleName turns a ledger rule key into words a person reads at a glance: rulesview.RuleWords, inforce.Words, the
// one vocabulary for rule keys, so this page and every other say a rule alike. The key itself stays in the page's
// title attribute and in the ledger. "unmatched" means no entry of the contract names the action, so the contract's
// default decided it: refused for writes, programs and connections, allowed for plain reads.
func ruleName(rule string) string { return rulesview.RuleWords(rule) }

// overviewRefusals is the newest refusals with the ones that matter first: a line the run page's Highlights call
// background (its run's ledgerview.Signal) is folded apart, so an agent's own probes do not open the list. It returns
// up to limit of each, newest first, and the number of background lines.
func (s *Server) overviewRefusals(snap *ledgerview.Snapshot, sigs *sigMemo, limit int) (front, bg []ledgerview.Row, bgLines int, folds map[string]progFold) {
	runs := map[string]*ledgerview.Run{}
	for _, r := range snap.Runs {
		runs[r.ID] = r
	}
	folds = map[string]progFold{}
	at := map[string]int{} // a program's fold key: the front row its other paths fold into
	for _, row := range snap.Refusals(0) {
		var sig *ledgerview.RunSignal
		if r := runs[row.Run]; r != nil {
			sig = sigs.ownOf(r)
		}
		if sig != nil && sig.IsBackground(&row.Event) {
			bgLines += row.Count
			if len(bg) < limit {
				bg = append(bg, row)
			}
			continue
		}
		k, prog := progKey(row)
		if i, ok := at[k]; ok && k != "" {
			key := refKey(front[i])
			f := folds[key]
			f.Paths = append(f.Paths, prog)
			folds[key] = f
			front[i].Count = max(front[i].Count, row.Count)
			continue
		}
		if len(front) < limit {
			if k != "" {
				at[k] = len(front)
				folds[refKey(row)] = progFold{Name: path.Base(prog), Paths: []string{prog}}
			}
			front = append(front, row)
		}
	}
	for k, f := range folds {
		if len(f.Paths) < 2 {
			delete(folds, k) // one path: the row shows it as it is
		}
	}
	return front, bg, bgLines, folds
}

// progFold is one program refused under several paths in one run, by one rule: a shell tries each folder of PATH in
// turn, so one `curl` reads /usr/bin/curl and /bin/curl. The Overview lists it once, by its name ("curl"), the
// paths in the row's title, and counts it as often as the most refused path was (each attempt tries every path once).
type progFold struct {
	Name  string
	Paths []string
}

// progKey is the fold key of a refused program start (its run, rule, reason and program name) and the program's path;
// "" for any other refusal.
func progKey(row ledgerview.Row) (key, prog string) {
	if row.Kind != "exec" && row.Op != "exec" {
		return "", ""
	}
	p := row.Argv0()
	if !strings.HasPrefix(p, "/") {
		return "", ""
	}
	return row.Run + "\x00" + row.Rule + "\x00" + row.Reason + "\x00" + path.Base(p), p
}

// refKey names a listed row: its run and line.
func refKey(row ledgerview.Row) string { return row.Run + "-" + strconv.FormatUint(row.Seq, 10) }

// labelRows sets each row's Label (ruleLabel), reading each run's contract lists once.
func (s *Server) labelRows(rows []ledgerview.Row) {
	lists := map[string]rulesview.Lists{}
	for i := range rows {
		e := rows[i].Event
		l, ok := lists[e.Run]
		if !ok {
			l = rulesview.RunLists(s.cfg.Ledger, e.Run)
			lists[e.Run] = l
		}
		rows[i].Label = rowRuleLabel(e, l)
	}
}

// ruleLabel is the rule an event shows: tego's built-in refusal of setsockopt(TCP_ULP) as the receipt names it
// (ledgerview.BuiltInRefusal, the receipt's rule: "built in: kernel TLS", which no list of the contract could allow); for another decision
// the contract's default made ("unmatched"), the exact list it fell outside of, read from the run's contract copy;
// otherwise the rule key in words (ruleName).
func ruleLabel(e ledgerview.Event, l rulesview.Lists) string {
	if kind := ledgerview.BuiltInRefusal(e); kind != "" {
		return kind
	}
	if e.Rule == "unmatched" {
		if x := l.Explain(e.Kind, e.Op, e.Verdict); x != "" {
			return x
		}
	}
	return ruleName(e.Rule)
}

// rowRuleLabel is ruleLabel for a row of a list (the run page's refusals, the Refusals page, Live): a refused host
// socket the built-in list names carries what reaching it would have given the run, as the line page, tego events and
// the receipt do, so a person who does not know Nix sees what "Host socket" was.
func rowRuleLabel(e ledgerview.Event, l rulesview.Lists) string {
	label := ruleLabel(e, l)
	if what := hostSocketWhat(e); what != "" {
		return label + ": " + what
	}
	return label
}

// hostSocketWhat is what the well-known daemon socket a host-sockets line names would give an agent that reaches it
// (agent.HostSocketWhat), "" for any other line. A net line carries it (`what`); the refused line that mirrors it does not,
// so the destination names it again, with the runtime directory read from the path itself.
func hostSocketWhat(e ledgerview.Event) string {
	if e.Rule != "host-sockets" && e.Rule != "unmatched" {
		return ""
	}
	var p struct {
		What string `json:"what"`
	}
	if json.Unmarshal([]byte(e.Raw), &p) == nil && p.What != "" {
		return mask(p.What)
	}
	path := strings.TrimPrefix(e.Target, "unix:")
	runtimeDir := ""
	if rest, ok := strings.CutPrefix(path, "/run/user/"); ok {
		uid, _, _ := strings.Cut(rest, "/")
		runtimeDir = "/run/user/" + uid
	}
	return mask(agent.HostSocketWhat(path, runtimeDir))
}
