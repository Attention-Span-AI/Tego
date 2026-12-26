// SPDX-License-Identifier: AGPL-3.0-only

package events

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/askproto"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Filter selects which events a view shows. A zero Filter selects everything. Every field is a conjunct:
// an event must satisfy all of the set ones. Within a field the values are alternatives.
type Filter struct {
	Kinds    []record.Kind    // event kinds to keep
	Sources  []record.Source  // producers to keep
	Verdicts []record.Verdict // allow, ask, refused, observed
	Rules    []string         // the declared entry an action matched, or "unmatched"
	Steps    []int            // model steps (record.Event.ModelStep); -1 is the lines tied to none
	Since    time.Time        // wall-clock lower bound, inclusive
	Until    time.Time        // wall-clock upper bound, exclusive
	Limit    int              // at most this many events; 0 is no limit
}

// Match reports whether e passes the filter. It ignores Limit, which is a property of the stream.
func (f Filter) Match(e *record.Event) bool {
	if len(f.Kinds) > 0 && !slices.Contains(f.Kinds, e.Kind) {
		return false
	}
	if len(f.Sources) > 0 && !slices.Contains(f.Sources, e.Source) {
		return false
	}
	if len(f.Verdicts) > 0 && !slices.Contains(f.Verdicts, effectiveVerdict(e)) {
		return false
	}
	if len(f.Rules) > 0 && !slices.Contains(f.Rules, e.Rule) {
		return false
	}
	if len(f.Steps) > 0 {
		step, tied := e.ModelStep() // a line tied to no step is -1, which --step -1 asks for
		if !tied {
			step = -1
		}
		if !slices.Contains(f.Steps, step) {
			return false
		}
	}
	if !f.Since.IsZero() && e.TS.Before(f.Since) {
		return false
	}
	if !f.Until.IsZero() && !e.TS.Before(f.Until) {
		return false
	}
	return true
}

// effectiveVerdict is the verdict --verdict tests. A refused line is the refusal itself and carries no
// verdict field (the schema forbids one on a non-action line), so it counts as refused: `--last --verdict
// refused` would otherwise be empty, and the standalone refusals (socket family, keyring, signal, topology,
// procscope) would be missed, which drift and measure both count.
func effectiveVerdict(e *record.Event) record.Verdict {
	if e.Kind == record.KindRefused {
		return record.VerdictRefused
	}
	return e.Verdict
}

// ParseFilter builds a Filter from the CLI's repeatable --kind, --source, --verdict, --rule and --step
// values. An unknown kind, source or verdict is an error naming the accepted set, because a typo that
// silently matched nothing would read as "the run did not do that".
func ParseFilter(kinds, sources, verdicts, rules, steps []string, limit int) (Filter, error) {
	f := Filter{Rules: rules, Limit: limit}
	for _, s := range kinds {
		k := record.Kind(s)
		if !k.Valid() {
			return Filter{}, fmt.Errorf("unknown event kind %q: one of %s", s, joinKinds(record.Kinds))
		}
		f.Kinds = append(f.Kinds, k)
	}
	for _, s := range sources {
		src := record.Source(s)
		if !src.Valid() {
			return Filter{}, fmt.Errorf("unknown source %q: one of %s", s, joinSources(record.Sources))
		}
		f.Sources = append(f.Sources, src)
	}
	for _, s := range verdicts {
		v := record.Verdict(s)
		if !v.Valid() {
			return Filter{}, fmt.Errorf("unknown verdict %q: one of allow, ask, refused, observed", s)
		}
		f.Verdicts = append(f.Verdicts, v)
	}
	for _, s := range steps {
		n, err := strconv.Atoi(s)
		if err != nil {
			return Filter{}, fmt.Errorf("step %q is not a number", s)
		}
		f.Steps = append(f.Steps, n)
	}
	return f, nil
}

func joinKinds(ks []record.Kind) string {
	out := make([]string, len(ks))
	for i, k := range ks {
		out[i] = string(k)
	}
	return strings.Join(out, ", ")
}

func joinSources(ss []record.Source) string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = string(s)
	}
	return strings.Join(out, ", ")
}

// JSONOf writes the matching events among entries, which r read (r.Entries() for the whole run, or the one
// entry a caller found, e.g. by ledger.Reader.Backward), as the ledger stored them, one line each, byte for
// byte; r names the file in an error. The bytes are what the chain hashed, so a caller can verify a line it
// copied out of this output; re-encoding the decoded event could differ from the stored line and would break
// that.
//
// A line that does not decode is E3's torn middle line: iteration stops and the error names the file and
// the line's position in it, the `<path>: corrupt ledger at line N` form §7 owes the operator.
func JSONOf(ctx context.Context, w io.Writer, r *ledger.Reader, entries iter.Seq2[ledger.Entry, error], f Filter) (int, error) {
	bw := bufio.NewWriter(w)
	n, err := writeJSON(ctx, bw, r.Dir(), entries, f)
	// Flush what was rendered even when iteration failed, as TableOf does.
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return n, err
}

// writeJSON is JSONOf's loop: one buffered write per line, so a pipe sees full blocks, not a syscall per event.
func writeJSON(ctx context.Context, bw *bufio.Writer, dir string, entries iter.Seq2[ledger.Entry, error], f Filter) (int, error) {
	n, read := 0, 0
	for en, err := range entries {
		if err != nil {
			return n, atPath(dir, err)
		}
		if read++; read%ctxEvery == 0 && ctx.Err() != nil {
			return n, ctx.Err()
		}
		// Entries decodes each line with record.Decode, as the table's reader does, not a bare Unmarshal: the
		// version gate, the kind and the field checks are what make a line the ledger's. A newer version's line
		// is skipped and counted when the caller asked for that (ledger.Reader.SkipNewerVersions), for the table
		// and --json alike; any other line that does not decode stops here with its position in events.jsonl.
		line, e := en.Line, en.Event
		if !f.Match(e) {
			continue
		}
		if _, werr := bw.Write(line); werr != nil {
			return n, werr
		}
		if werr := bw.WriteByte('\n'); werr != nil {
			return n, werr
		}
		n++
		if f.Limit > 0 && n >= f.Limit {
			return n, nil
		}
	}
	return n, nil
}

// ctxEvery is how many lines JSONOf and TableOf read between checks of their context: a ledger of millions of
// events takes seconds per pass, and the first SIGINT only cancels the context (R29), so a loop that never
// looked at it ran on until a second signal.
const ctxEvery = 1024

// atPath names the run's record (events.jsonl, or events.*.jsonl for a split one) in err. §7 specifies every check command's corrupt-ledger message as
// `<path>: corrupt ledger at line N`; the reader reports the position, only the caller knows the file. An
// error that is not about the file's bytes is returned as it is: a Follower's ErrRunLost and ErrCursorMismatch
// name the run directory themselves (§7 gives their text), and a context's end is no read of the file.
func atPath(dir string, err error) error {
	if errors.Is(err, ledger.ErrRunLost) || errors.Is(err, ledger.ErrCursorMismatch) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%s: %w", ledger.RecordDescription(dir), err)
}

// widthSample is how many matched rows TableOf measures the column widths over before it starts writing.
// The read side must stream in memory that does not grow with the ledger (E10), and `tego events <run>`
// carries no --limit by default, so a run of millions of events would otherwise be buffered whole; a
// thousand rows is enough for kind, source and verdict (closed sets) and rule (the contract's own names)
// to have settled, and caps what the command retains at a few hundred kilobytes.
const widthSample = 1024

// TableOf writes the matching events among entries, which r read, as aligned columns: seq, time (in the reader's
// zone, named in the header), kind, source, verdict, rule and a kind-specific summary; r names the file in an error. It is the human view;
// JSONOf is the one to parse.
//
// Widths are measured over the first widthSample matching rows and then fixed, and every row after that is
// written as it is read (E10): a later row whose cell is wider than its column overhangs it, keeping the
// two-space separator, which is the price of never holding the whole run in memory.
func TableOf(ctx context.Context, w io.Writer, r *ledger.Reader, entries iter.Seq2[ledger.Entry, error], f Filter) (int, error) {
	bw := bufio.NewWriter(w)
	n, err := writeTable(ctx, newTable(bw), r.Dir(), entries, f)
	// Flush what was rendered even when iteration failed: the rows before a corrupt line were correct, and
	// §7 asks for the position of the bad line, not for the good output to be thrown away.
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return n, err
}

// CellsOf writes the matching events among entries, which r read, one line each, as the table's own cells of four
// columns separated by one tab: seq, verdict, rule and detail (verdictCell, ruleCell and Summary, each through
// record.Printable). It is the view for a script that wants what `tego events` shows, cell by cell, without a copy of
// how the table is made: every control character is escaped by Printable, a tab included, so a tab or a line break in a
// cell is the two characters \t or \n, never the separator, and a row is exactly one line of exactly four cells. The
// time, kind and source columns are left out (the stored lines of --json hold them); a header is not written.
func CellsOf(ctx context.Context, w io.Writer, r *ledger.Reader, entries iter.Seq2[ledger.Entry, error], f Filter) (int, error) {
	bw := bufio.NewWriter(w)
	n, read := 0, 0
	var err error
	for en, ierr := range entries {
		if ierr != nil {
			err = atPath(r.Dir(), ierr)
			break
		}
		if read++; read%ctxEvery == 0 && ctx.Err() != nil {
			err = ctx.Err()
			break
		}
		e := en.Event
		if !f.Match(e) {
			continue
		}
		n++
		if _, err = bw.WriteString(strconv.FormatUint(e.Seq, 10) + "\t" + record.Printable(verdictCell(e)) + "\t" +
			record.Printable(ruleCell(e)) + "\t" + record.Printable(Summary(e)) + "\n"); err != nil {
			break
		}
		if f.Limit > 0 && n >= f.Limit {
			break
		}
	}
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return n, err
}

// table is TableOf's state: it holds rows back only until the widths are settled, then streams.
type table struct {
	w         *bufio.Writer
	head      [7]string
	loc       *time.Location
	zone      string // the zone the header names
	width     [7]int
	held      [][7]string
	streaming bool
}

// tableHead is the table's header row; the TIME column is named with its zone (tableClock).
var tableHead = [7]string{"SEQ", "TIME", "KIND", "SOURCE", "VERDICT", "RULE", "DETAIL"}

// tableClock is the zone the table prints times in: the reader's own, as the dashboard shows them, so a time read
// off `tego events` next to the dashboard is the same time. The ledger keeps UTC, and JSONOf prints it as
// recorded. Tests set it.
var tableClock = func() *time.Location { return time.Local }

func newTable(w *bufio.Writer) *table {
	t := &table{w: w, head: tableHead, loc: tableClock(), held: make([][7]string, 0, 64)}
	for i, h := range t.head {
		t.width[i] = utf8.RuneCountInString(h)
	}
	zone, _ := time.Now().In(t.loc).Zone()
	t.nameZone(zone)
	return t
}

// nameZone makes zone the one the header names.
func (t *table) nameZone(zone string) {
	t.zone = zone
	t.head[1] = "TIME (" + zone + ")"
	t.width[1] = utf8.RuneCountInString(t.head[1])
}

// clock is the time cell of an event stamped ts. A zone's name belongs to an instant, not to a place: a run from the
// week before a daylight-saving change is printed in EDT whatever the clock on the wall says now, and the header
// named today's EST over it, an hour off every row. So the first row names the column; a later row on the other side
// of a change says its own zone, since a run can cross one and a table this long streams past its header.
func (t *table) clock(ts time.Time) string {
	local := ts.In(t.loc)
	zone, _ := local.Zone()
	if zone != t.zone && !t.streaming && len(t.held) == 0 {
		t.nameZone(zone)
	}
	cell := local.Format("15:04:05.000")
	if zone != t.zone {
		cell += " " + zone
	}
	return cell
}

// settle writes the header and the held rows with the widths measured so far; after it the table streams. It is
// a no-op once the table streams.
func (t *table) settle() error {
	if t.streaming {
		return nil
	}
	if err := writeRow(t.w, t.head, t.width); err != nil {
		return err
	}
	for _, row := range t.held {
		if err := writeRow(t.w, row, t.width); err != nil {
			return err
		}
	}
	t.held, t.streaming = nil, true
	return nil
}

// add writes row once the table streams, and until then holds it and widens the columns to it, settling at
// widthSample rows.
func (t *table) add(row [7]string) error {
	if t.streaming {
		return writeRow(t.w, row, t.width)
	}
	for i, c := range row {
		if utf8.RuneCountInString(c) > t.width[i] {
			t.width[i] = utf8.RuneCountInString(c)
		}
	}
	t.held = append(t.held, row)
	if len(t.held) == widthSample {
		return t.settle()
	}
	return nil
}

// writeTable is TableOf's loop over entries, which dir's ledger holds.
func writeTable(ctx context.Context, t *table, dir string, entries iter.Seq2[ledger.Entry, error], f Filter) (int, error) {
	// fail writes the header and the rows still held before an iteration error is returned, so the rows before
	// a corrupt line are kept even in a ledger shorter than the sample.
	fail := func(cause error) error {
		if err := t.settle(); err != nil {
			return err
		}
		return cause
	}
	n, read := 0, 0
	for en, err := range entries {
		if err != nil {
			return n, fail(atPath(dir, err))
		}
		e := en.Event
		if read++; read%ctxEvery == 0 && ctx.Err() != nil {
			return n, fail(ctx.Err())
		}
		if !f.Match(e) {
			continue
		}
		// Every cell is escaped for the terminal (record.Printable): the ledger holds text the agent chose,
		// and a control byte in a path or an argv moved the cursor, erased the row above or forged a row.
		row := [7]string{
			strconv.FormatUint(e.Seq, 10),
			t.clock(e.TS),
			record.Printable(string(e.Kind)),
			record.Printable(string(e.Source)),
			record.Printable(verdictCell(e)),
			record.Printable(ruleCell(e)),
			record.Printable(Summary(e)),
		}
		n++
		if err := t.add(row); err != nil {
			return n, err
		}
		if f.Limit > 0 && n >= f.Limit {
			break
		}
	}
	// A run shorter than the sample: widths are exact, nothing has been written yet.
	return n, t.settle()
}

// FollowJSON writes each line fl delivers that f matches, byte for byte as JSONOf writes it, and flushes each
// time fl has delivered every line there is, so a reader of w sees a line as soon as the ledger holds it. It
// returns when the follow ends (ledger.Follower.Lines: run_end with the lock free, a break in the chain, a lost
// run, ctx) or f's limit is reached.
func FollowJSON(ctx context.Context, w io.Writer, fl *ledger.Follower, f Filter) (int, error) {
	bw := bufio.NewWriter(w)
	fl.OnIdle(bw.Flush)
	n, err := writeJSON(ctx, bw, fl.Dir(), followed(ctx, fl), f)
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return n, err
}

// FollowTable is TableOf over what fl delivers: the rows events prints, with the columns measured over the lines
// the ledger held when the follow caught up (at most widthSample of them), then streamed and flushed each time fl
// has delivered every line there is.
func FollowTable(ctx context.Context, w io.Writer, fl *ledger.Follower, f Filter) (int, error) {
	bw := bufio.NewWriter(w)
	t := newTable(bw)
	fl.OnIdle(func() error {
		if err := t.settle(); err != nil {
			return err
		}
		return bw.Flush()
	})
	n, err := writeTable(ctx, t, fl.Dir(), followed(ctx, fl), f)
	if ferr := bw.Flush(); err == nil {
		err = ferr
	}
	return n, err
}

// followed is fl's lines as the entries the renderers read.
func followed(ctx context.Context, fl *ledger.Follower) iter.Seq2[ledger.Entry, error] {
	return func(yield func(ledger.Entry, error) bool) {
		for en, err := range fl.Lines(ctx) {
			if !yield(en.Entry, err) || err != nil {
				return
			}
		}
	}
}

func writeRow(w *bufio.Writer, row [7]string, width [7]int) error {
	for i, c := range row {
		if _, err := w.WriteString(c); err != nil {
			return err
		}
		if i == len(row)-1 { // the last column is never padded
			break
		}
		// A cell wider than its measured column — one that arrived after widthSample rows — keeps the
		// separator instead of a negative pad: the row overhangs, it never runs two columns together.
		if err := writePad(w, max(width[i]-utf8.RuneCountInString(c), 0)+2); err != nil {
			return err
		}
	}
	return w.WriteByte('\n')
}

// blanks is one pad's worth of spaces, sliced rather than allocated: writePad runs six times per row and a
// streamed table is as long as the run (E10).
const blanks = "                                                                "

func writePad(w *bufio.Writer, n int) error {
	for n > len(blanks) {
		if _, err := w.WriteString(blanks); err != nil {
			return err
		}
		n -= len(blanks)
	}
	_, err := w.WriteString(blanks[:n])
	return err
}

func verdictCell(e *record.Event) string {
	switch {
	case e.Verdict != "" && e.Reason != "":
		return string(e.Verdict) + ":" + string(e.Reason)
	case e.Verdict != "":
		return string(e.Verdict)
	case e.Reason != "":
		// A refused event carries its reason in the common field and no verdict of its own; showing the
		// reason here is what makes the row say why the run was stopped from doing something.
		return string(e.Reason)
	}
	return "-"
}

// ruleCell is the Rule column. The record's "unmatched" is no rule's name: on a refused line it reads as the receipt's
// words for it. --rule and --json keep the record's word.
func ruleCell(e *record.Event) string {
	switch {
	case e.Rule == "":
		return "-"
	case e.Rule == "unmatched" && (e.Kind == record.KindRefused || e.Verdict == record.VerdictRefused):
		return "no rule allows it"
	}
	return e.Rule
}

// Summary renders the one-line, kind-specific detail of an event: the path an fs event touched, the
// destination a net event reached, the argv an exec ran. It reads the payload leniently, because a newer
// writer may add fields and a view must not fail on them.
func Summary(e *record.Event) string {
	p := payload{}
	if json.Valid(e.Payload) {
		decoder := json.NewDecoder(bytes.NewReader(e.Payload))
		decoder.UseNumber()
		_ = decoder.Decode(&p)
	}
	switch e.Kind {
	case record.KindRunStart:
		return p.runStartSummary()
	case record.KindRunEnd:
		s := "reason=" + p.str("reason")
		if c := p.num("exit_code"); c != "" {
			s += " exit=" + c
		}
		return s
	case record.KindExec:
		return p.execSummary(e.Verdict)
	case record.KindFS:
		return p.fsSummary() + builtInRowNote(e.Rule)
	case record.KindNet:
		s := p.str("proto") + " " + p.str("dst")
		if h := p.str("host"); h != "" {
			s += " (" + h + ")"
		}
		// A unix socket the built-in list names (the Nix daemon, Docker's): what reaching it would give the run.
		if w := p.str("what"); w != "" {
			s += " [" + w + "]"
		}
		if e.Rule == agent.OwnServersRule {
			s += ownServerNote(p)
		}
		return s
	case record.KindSSLRequest:
		return p.str("method") + " " + p.str("host") + p.str("path")
	case record.KindSSLResponse:
		s := p.str("model")
		if st := p.num("status"); st != "" {
			s = st + " " + s
		}
		return strings.TrimSpace(s + " " + usageCell(p))
	case record.KindDecision:
		if t := p.str("tool"); t != "" {
			return "tool " + t
		}
		return p.str("why")
	case record.KindGap:
		return p.str("what") + ": " + p.str("why")
	case record.KindLimit:
		return p.str("which") + "=" + p.num("value") + " ceiling=" + p.num("ceiling")
	case record.KindRefused:
		// The refusal's target, when the writer recorded one; the reason is already in the verdict column.
		return strings.TrimSpace(record.RefusedOpWord(p.str("op"), e.Rule) + " " + firstNonEmpty(p.str("target"), p.str("path"), p.str("dst")))
	case record.KindMCP:
		s := strings.TrimSpace(firstNonEmpty(p.str("server"), p.str("name")) + " " + p.str("transport"))
		if tool := p.str("tool"); tool != "" { // a tools/call
			s += " call " + tool
		}
		return s
	case record.KindAsk:
		hold := p.str("hold")
		if p.str("op") == "read" { // a held read under fs.ask_read: its hold is the open, its op says it reads
			hold += " read"
		}
		s := strings.TrimSpace(hold + " " + record.AskTargetWords(e.Rule, firstNonEmpty(p.str("target"), p.str("path"), p.str("dst"))))
		covers, _ := p["covers_create"].(bool)
		if w := record.CoversCreateWords(p.str("op"), covers); w != "" {
			s += " (" + w + ")"
		}
		return s
	case record.KindAnswer:
		return p.answerSummary()
	case record.KindBoundary:
		return strings.TrimSpace(p.str("dst") + " " + p.str("propagated"))
	}
	return ""
}

// payload is an event's payload read as loosely as Summary needs: a field that is missing or of another type reads as
// empty.
type payload map[string]any

func (p payload) str(k string) string {
	s, _ := p[k].(string)
	return s
}

// ownServerNote says what became of a server of the agent's own, or of a connect to one, where the destination does not:
// the address it got in place of the one it asked for, a port in use, and a port nobody listened on.
func ownServerNote(p payload) string {
	if b := p.str("bound"); b != "" {
		return " [opened on " + b + "]"
	}
	switch p.num("syscall_errno") {
	case "98": // EADDRINUSE
		return " [the port was in use]"
	case "111": // ECONNREFUSED
		return " [nobody listened there]"
	}
	return ""
}

func (p payload) num(k string) string { return numberText(p[k]) }

// list is the string items of the array field k.
func (p payload) list(k string) []string {
	items, _ := p[k].([]any)
	var out []string
	for _, item := range items {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func (p payload) runStartSummary() string {
	s := "tier=" + p.str("tier") + " capture=" + p.str("capture") + " " + p.str("kernel")
	// The command-line command's grant is not in the contract hash, so the run's first line says it.
	if g := p.str("run_command_grant"); g != "" {
		s += " run_command_grant=" + g
	}
	// The gate cells decided on copied syscall facts, never counted as enforced (ADR 0041 D7).
	if cells, _ := p["best_effort"].([]any); len(cells) != 0 {
		s += " best_effort=" + strings.Join(p.list("best_effort"), ",")
	}
	return s
}

func (p payload) execSummary(verdict record.Verdict) string {
	// argv is a JSON array: read as a string it was always "", and the summary never showed what an exec ran, only the
	// binary.
	s := p.str("path")
	if argv, ok := p["argv"].([]any); ok && len(argv) > 0 {
		parts := make([]string, 0, len(argv))
		for _, a := range argv {
			part, _ := a.(string)
			parts = append(parts, part)
		}
		s = strings.Join(parts, " ")
	}
	if p["fileless"] == true {
		s += " [fileless: executable in memory]"
	}
	if p["dropped"] == true {
		s += " [dropped: file written by the agent]"
	}
	// An exec's own EACCES result whose decision record the run lost: failed, not refused by any record, not run.
	var names []string
	if verdict == record.VerdictObserved {
		names = append(p.list("decision_lost"), p.list("decision_unread")...)
	}
	if len(names) > 0 {
		s += " [failed: permission denied; decision record may be lost: " + strings.Join(names, ", ") + "]"
	}
	// ADR 0048 (8): an exec a command rule decided names the entry, how it matched and how it was read.
	if rule := p.str("command_rule"); rule != "" {
		s += " command=" + p.str("command_list") + ":" + rule
		if p.str("command_match") == "ambiguous" {
			s += " (ambiguous)"
		}
		if via := p.str("command_via"); via != "" && via != "name" {
			s += " via=" + via
		}
	}
	return s
}

// builtInRowNote is " [built-in row]" for a line decided by fs.deny_read of a place Tego protects on every machine that has
// it (a secret manager's folder such as /run/secrets): the rule column names the entry, which looks like one the person
// wrote. A contract that lists the same place itself reads the same: the sentence says what is true of the place either way.
func builtInRowNote(rule string) string {
	inner, ok := strings.CutPrefix(rule, "fs.deny_read[")
	if !ok {
		return ""
	}
	if inner, ok = strings.CutSuffix(inner, "]"); ok && agent.BuiltInSystemRow(inner) {
		return " [a built-in row: Tego protects this place on every machine that has it]"
	}
	return ""
}

func (p payload) fsSummary() string {
	s := p.str("op")
	if s != "" {
		s += " "
	}
	s += p.str("path")
	if c := p.num("count"); c != "" && c != "0" {
		s += " x" + c
	}
	// An open a person answered with an alternate names the file delivered and the one it stands for.
	if a := p.str("alternate_for"); a != "" {
		s += " (alternate for " + a + ")"
	}
	return s
}

// answerSummary is what the answer was, then who gave it (ADR 0057 D1): an answer line has no verdict column of its
// own, and an alternate is not an approval of what was asked, so it says so. A line older than the approved key (minor
// 5) says only who answered.
func (p payload) answerSummary() string {
	s := ""
	switch approved, known := p["approved"].(bool); {
	case p.str("alternate") != "":
		s = "alternate " + p.str("alternate") + " (not the file asked for)"
	case known && approved:
		s = "approved"
	case p.str("answer_reason") != "":
		s = "refused " + p.str("answer_reason")
	case known:
		s = "not approved"
	}
	if by := p.str("by"); by != "" {
		s += " by " + askproto.ByWords(by)
	}
	if a := p.num("after_s"); a != "" {
		s += " after " + a + "s"
	}
	return strings.TrimSpace(s)
}

func usageCell(p map[string]any) string {
	u, ok := p["usage"].(map[string]any)
	if !ok {
		return ""
	}
	in, out := numberText(u["input"]), numberText(u["output"])
	if in == "" {
		in = "0"
	}
	if out == "" {
		out = "0"
	}
	if in == "0" && out == "0" {
		return ""
	}
	return "in=" + in + " out=" + out
}

// numberText preserves integral JSON values exactly, including uint64 counters larger than 2^53.
// Fractional and exponential values keep their human-readable decimal rendering.
func numberText(v any) string {
	switch n := v.(type) {
	case json.Number:
		if i, err := n.Int64(); err == nil {
			return strconv.FormatInt(i, 10)
		}
		if !strings.ContainsAny(n.String(), ".eE") {
			return n.String()
		}
		if f, err := n.Float64(); err == nil {
			return countText(f)
		}
		return n.String()
	case float64:
		return countText(n)
	}
	return ""
}

// countText prints a token count without wrapping: a value at or past 2^63 (a hostile endpoint's
// saturated count) or a fractional one is not converted through int64.
func countText(f float64) string {
	if f != math.Trunc(f) || f >= 1<<63 || f < -(1<<63) {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatInt(int64(f), 10)
}

// firstNonEmpty returns the first value that is not the empty string.
func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if v != "" {
			return v
		}
	}
	return ""
}
