// SPDX-License-Identifier: AGPL-3.0-only

package askcarry

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/ledger"
	"github.com/attention-span-ai/tego/internal/runtime/budgetwindow"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

var now = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

var (
	sourceA = &record.ContractSource{Path: "/etc/tego/a.yaml", Name: "retriever", Registry: "user"}
	sourceB = &record.ContractSource{Path: "/etc/tego/b.yaml", Name: "writer", Registry: "user"}
)

// clock stamps a ledger from a start time, one millisecond a line.
type clock struct {
	wall time.Time
	mono uint64
}

func (c *clock) Now() time.Time { c.wall = c.wall.Add(time.Millisecond); return c.wall }
func (c *clock) Mono() uint64   { c.mono += uint64(time.Millisecond); return c.mono + 5_000_000_000 }

// fixture is a ledger root and a chain.log beside it, the files the product reads.
type fixture struct {
	t      *testing.T
	root   string
	anchor string
	n      int
	// ended is the agent's runs that closed, in the order their lines were appended: what each next run's summary names as
	// the run it started after, as the product's start reads it from chain.log.
	ended []endedRun
}

type endedRun struct{ run, head string }

func newFixture(t *testing.T) *fixture {
	dir := t.TempDir()
	return &fixture{t: t, root: filepath.Join(dir, "runs"), anchor: filepath.Join(dir, "chain.log")}
}

// runID mints the id of a run that started at the given time. The time is the id's own, so a test can mint ids whose
// order is not the order the runs ended in.
func (f *fixture) runID(at time.Time) string {
	f.n++
	t36 := strconv.FormatInt(at.UnixNano(), 36)
	return "r-3f9c2a1b-" + strings.Repeat("0", 13-len(t36)) + t36 + "-k7m2" + string(rune('a'+f.n/26)) + string(rune('a'+f.n%26))
}

func facts() Facts {
	id, _ := budgetwindow.IdentityOf(sourceA)
	return Facts{Identity: id, Contract: strings.Repeat("a1", 32), Effective: strings.Repeat("b2", 32), Commit: "5330a30",
		Tier: "landlock", UID: 1000, Host: "box", CommandSHA256: strings.Repeat("c3", 32), Cwd: "/home/u/proj"}
}

// entry is a person's "always" given in the run named by from, at the given time.
func entry(n int, from string, at time.Time, approved bool, op, target string) record.StandingEntry {
	return record.StandingEntry{AskID: "q-" + strings.Repeat("0", 30) + strconv.Itoa(10+n), Run: from, At: at, Approved: approved, Op: op,
		Rule: "fs.ask[0]", Target: target}
}

// summary is what a run with facts f and these entries passes on.
func summary(f Facts, entries ...record.StandingEntry) *record.StandingSummary {
	if entries == nil {
		entries = []record.StandingEntry{}
	}
	return &record.StandingSummary{KeyV: record.StandingKeyVersion, Identity: string(f.Identity), Contract: f.Contract,
		Effective: f.Effective, Commit: f.Commit, Tier: f.Tier, UID: f.UID, Host: f.Host, CommandSHA256: f.CommandSHA256,
		RunCommandGrant: f.RunCommandGrant, Cwd: f.Cwd, Entries: entries}
}

// spec is one run: whose it is, when its id says it began, and how it ended.
type spec struct {
	source *record.ContractSource
	id     string
	// standing is the summary run_end carries; nil is a run that kept none.
	standing *record.StandingSummary
	// lost leaves the run with no run_end, as a launcher killed with its agent does; open leaves it running.
	lost, open bool
	// after is appended to the events file after run_end, as nothing a launcher writes.
	after string
	// link sets the run this run's summary says it started after; without it the summary names the fixture's newest closed
	// run of the same source, or says it started first.
	link func(*record.StandingSummary)
}

func (f *fixture) run(s spec) string {
	f.t.Helper()
	if s.id == "" {
		s.id = f.runID(now.Add(-time.Hour))
	}
	dir := filepath.Join(f.root, s.id)
	if s.standing != nil {
		st := *s.standing
		if s.link != nil {
			s.link(&st)
		} else if st.AfterRun == "" && !st.AfterFirst {
			if len(f.ended) == 0 {
				st.AfterFirst = true
			} else {
				prev := f.ended[len(f.ended)-1]
				st.AfterRun, st.AfterHead = prev.run, prev.head
			}
		}
		s.standing = &st
	}
	c := &clock{wall: now.Add(-2 * time.Hour)}
	w, err := ledger.Open(dir, record.RunRef{ID: s.id, Agent: "retriever"}, ledger.WithClock(c), ledger.WithAnchor(ledger.NewFileChainAnchor(f.anchor)))
	if err != nil {
		f.t.Fatalf("Open: %v", err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{LauncherPID: 1, LauncherStartNS: 1, TegoVersion: "0.1.0-dev", Tier: "landlock", Capture: "forwarder",
		Kernel: "6.17", ContractHash: strings.Repeat("7a", 32), Parsers: map[string]string{"anthropic": "1"}, StopGrace: "10s",
		Command: []string{"agent"}, Cwd: "/w", RecordMinor: record.MinorAskResolverPath, ContractSource: s.source}); err != nil {
		f.t.Fatalf("WriteRunStart: %v", err)
	}
	switch {
	case s.lost:
		if err := w.Abandon(); err != nil {
			f.t.Fatalf("Abandon: %v", err)
		}
	case s.open:
		f.t.Cleanup(func() { _ = w.Abandon() })
	default:
		if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit, Standing: s.standing}); err != nil {
			f.t.Fatalf("Close: %v", err)
		}
	}
	if !s.lost && !s.open && s.source != nil && s.source == sourceA {
		lines, err := ledger.AnchorLines(f.anchor)
		if err != nil {
			f.t.Fatal(err)
		}
		for _, l := range lines {
			if l.Run == s.id {
				f.ended = append(f.ended, endedRun{l.Run, l.Head})
			}
		}
	}
	if s.after != "" {
		fh, err := os.OpenFile(filepath.Join(dir, ledger.EventsFile), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			f.t.Fatal(err)
		}
		if _, err := fh.WriteString(s.after); err != nil {
			f.t.Fatal(err)
		}
		_ = fh.Close()
	}
	return s.id
}

func (f *fixture) read(self string, mod ...func(*Request)) Result {
	req := Request{Root: f.root, AnchorPath: f.anchor, Self: self, Facts: facts(), Now: now, Remember: 7 * 24 * time.Hour}
	for _, m := range mod {
		m(&req)
	}
	return Read(context.Background(), req)
}

// keys is the set of "op target" the entries are for.
func keys(es []record.StandingEntry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Op+" "+e.Target)
	}
	return out
}

func wantNothing(t *testing.T, res Result, why string) {
	t.Helper()
	if res.Carried() || len(res.Entries) != 0 || res.Why != why {
		t.Fatalf("carried %v, why %q (%s); want nothing, why %q", keys(res.Entries), res.Why, res.Detail, why)
	}
}

func TestCarriesWhatTheNewestRunPassesOn(t *testing.T) {
	f := newFixture(t)
	older := f.runID(now.Add(-5 * time.Hour))
	f.run(spec{source: sourceA, id: older, standing: summary(facts(), entry(1, older, now.Add(-5*time.Hour), true, "open", "/old"))})
	newest := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: newest, standing: summary(facts(),
		entry(2, newest, now.Add(-time.Hour), true, "open", "/srv/in/a.md"), entry(3, newest, now.Add(-time.Hour), false, "connect", "203.0.113.7:443"))})
	res := f.read(f.runID(now))
	if !res.Carried() || res.From != newest || len(res.Head) != 64 {
		t.Fatalf("why %q (%s), from %q; want the newest run's answers", res.Why, res.Detail, res.From)
	}
	if got := strings.Join(keys(res.Entries), ","); got != "open /srv/in/a.md,connect 203.0.113.7:443" {
		t.Fatalf("carried %s, want exactly what the newest run held: nothing of the older run", got)
	}
}

// TestFirstRunHasNothingToCarry: an agent that never ran, and another agent's runs, are no reason for a gap line.
func TestFirstRunHasNothingToCarry(t *testing.T) {
	f := newFixture(t)
	f.run(spec{source: sourceB, standing: summary(facts(), entry(1, "r-0123abcd-0123456789abc-abc123", now.Add(-time.Hour), true, "open", "/x"))})
	wantNothing(t, f.read(f.runID(now)), WhyFirstRun)
}

// TestEachFactThatChangedCarriesNothing: one row for each fact the summary is held to.
func TestEachFactThatChangedCarriesNothing(t *testing.T) {
	for _, c := range []struct {
		name   string
		change func(*Facts)
	}{
		{"contract", func(f *Facts) { f.Contract = strings.Repeat("ee", 32) }},
		{"effective", func(f *Facts) { f.Effective = strings.Repeat("ee", 32) }},
		{"effective absent here", func(f *Facts) { f.Effective = "" }},
		{"commit", func(f *Facts) { f.Commit = "ffffff0" }},
		{"tier", func(f *Facts) { f.Tier = "cgroup" }},
		{"uid", func(f *Facts) { f.UID = 1001 }},
		{"host", func(f *Facts) { f.Host = "other" }},
		{"command", func(f *Facts) { f.CommandSHA256 = strings.Repeat("ee", 32) }},
		{"cwd", func(f *Facts) { f.Cwd = "/elsewhere" }},
		{"run_command_grant", func(f *Facts) { f.RunCommandGrant = "/usr/bin/other" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.runID(now.Add(-time.Hour))
			f.run(spec{source: sourceA, id: id, standing: summary(facts(), entry(1, id, now.Add(-time.Hour), true, "open", "/srv/in/a.md"))})
			res := f.read(f.runID(now), func(r *Request) { c.change(&r.Facts) })
			wantNothing(t, res, WhyBinding)
			if !strings.Contains(res.Detail, strings.Fields(c.name)[0]) && !strings.Contains(res.Detail, "command") {
				t.Fatalf("the detail %q does not name %s", res.Detail, c.name)
			}
		})
	}
	t.Run("the summary's key version", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-time.Hour))
		s := summary(facts(), entry(1, id, now.Add(-time.Hour), true, "open", "/srv/in/a.md"))
		s.KeyV = record.StandingKeyVersion + 1
		f.run(spec{source: sourceA, id: id, standing: s})
		wantNothing(t, f.read(f.runID(now)), WhyBinding)
	})
}

// TestAnEarlierRunThatCannotBeProvedCarriesNothing: the newest run of the agent must end with its run_end, the line
// chain.log anchors, holding the member.
func TestAnEarlierRunThatCannotBeProvedCarriesNothing(t *testing.T) {
	one := func(id string) *record.StandingSummary {
		return summary(facts(), entry(1, id, now.Add(-time.Hour), true, "open", "/srv/in/a.md"))
	}
	t.Run("a line after run_end", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: id, standing: one(id), after: `{"v":1}` + "\n"})
		wantNothing(t, f.read(f.runID(now)), WhyLastRun)
	})
	t.Run("a run_end edited after it was anchored", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: id, standing: one(id)})
		path := filepath.Join(f.root, id, ledger.EventsFile)
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(b), "/srv/in/a.md", "/srv/in/b.md", 1)
		if edited == string(b) {
			t.Fatal("the run_end does not hold the target the test edits")
		}
		if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		wantNothing(t, f.read(f.runID(now)), WhyLastRun)
	})
	t.Run("a run that kept no summary", func(t *testing.T) {
		f := newFixture(t)
		f.run(spec{source: sourceA})
		wantNothing(t, f.read(f.runID(now)), WhyNoSummary)
	})
	t.Run("a run lost with its launcher has no line in chain.log", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-2 * time.Hour))
		f.run(spec{source: sourceA, id: id, standing: one(id)})
		f.run(spec{source: sourceA, lost: true})
		wantNothing(t, f.read(f.runID(now)), WhyUnanchored)
	})
	t.Run("a run of the agent still running", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-2 * time.Hour))
		f.run(spec{source: sourceA, id: id, standing: one(id)})
		f.run(spec{source: sourceA, open: true})
		wantNothing(t, f.read(f.runID(now)), WhyUnanchored)
	})
	t.Run("a run of another agent still running is passed over", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-2 * time.Hour))
		f.run(spec{source: sourceA, id: id, standing: one(id)})
		f.run(spec{source: sourceB, open: true})
		if res := f.read(f.runID(now)); !res.Carried() {
			t.Fatalf("another agent's live run stopped the carry: %s %s", res.Why, res.Detail)
		}
	})
}

// TestTheNewestRunIsTheLastToEnd is the clock-step case: a run's id is the wall clock's at its start, and a clock that
// stepped back mints a later run an earlier id. The agent's runs ended A, then B; B started carrying A's answer, the person
// took it back, and B's summary lacks it. Chosen by id, A would be the newest run and the answer would come back.
func TestTheNewestRunIsTheLastToEnd(t *testing.T) {
	f := newFixture(t)
	a := f.runID(now.Add(3 * time.Hour)) // minted while the clock ran fast
	f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-4*time.Hour), true, "open", "/forgotten"), entry(2, a, now.Add(-4*time.Hour), true, "open", "/kept"))})
	b := f.runID(now.Add(-time.Hour)) // minted after the clock stepped back: sorts before a
	f.run(spec{source: sourceA, id: b, standing: summary(facts(), entry(2, a, now.Add(-4*time.Hour), true, "open", "/kept"))})
	res := f.read(f.runID(now))
	if !res.Carried() || res.From != b {
		t.Fatalf("why %q (%s), from %q; want the answers of %s, the run that ended last", res.Why, res.Detail, res.From, b)
	}
	if got := strings.Join(keys(res.Entries), ","); got != "open /kept" {
		t.Fatalf("carried %q, want only what the last run to end passes on", got)
	}
}

// TestALaterRunWhoseRecordIsGoneStopsTheCarry: the run that ended last forgot an answer, then its directory went away
// (deleted by hand, or the ledger root moved and moved back), while chain.log keeps its line. An older run still holds the
// answer; reading it would bring the answer back, so nothing carries.
func TestALaterRunWhoseRecordIsGoneStopsTheCarry(t *testing.T) {
	setup := func(t *testing.T) (*fixture, string) {
		f := newFixture(t)
		a := f.runID(now.Add(-3 * time.Hour))
		f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-3*time.Hour), true, "open", "/forgotten"))})
		b := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: b, standing: summary(facts())})
		return f, b
	}
	t.Run("the directory is deleted", func(t *testing.T) {
		f, b := setup(t)
		if err := os.Rename(filepath.Join(f.root, b), filepath.Join(filepath.Dir(f.root), "moved-"+b)); err != nil {
			t.Fatal(err)
		}
		wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
	})
	t.Run("the ledger root was another folder meanwhile", func(t *testing.T) {
		f, _ := setup(t)
		// Runs of another root, anchored in the same chain.log, are lines with no directory here.
		other := &fixture{t: t, root: filepath.Join(filepath.Dir(f.root), "other"), anchor: f.anchor, n: 40}
		other.run(spec{source: sourceB})
		wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
	})
	t.Run("a later run of another agent whose directory is gone", func(t *testing.T) {
		f, _ := setup(t)
		c := f.run(spec{source: sourceB})
		if err := os.Rename(filepath.Join(f.root, c), filepath.Join(filepath.Dir(f.root), "moved-"+c)); err != nil {
			t.Fatal(err)
		}
		wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
	})
	t.Run("a later run whose first line is garbled", func(t *testing.T) {
		f, b := setup(t)
		if err := os.WriteFile(filepath.Join(f.root, b, ledger.EventsFile), []byte("not a line\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
	})
}

// TestAnUnreadableLaterRunStopsTheCarry: the one thing a held agent can do to its own record is take its mode, and an older
// run must not become the newest by that.
func TestAnUnreadableLaterRunStopsTheCarry(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 000")
	}
	f := newFixture(t)
	a := f.runID(now.Add(-3 * time.Hour))
	f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-3*time.Hour), true, "open", "/forgotten"))})
	b := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: b, standing: summary(facts())})
	if err := os.Chmod(filepath.Join(f.root, b), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(f.root, b), 0o700) })
	wantNothing(t, f.read(f.runID(now)), WhyLaterRun)
	if err := os.Chmod(filepath.Join(f.root, b), 0o700); err != nil {
		t.Fatal(err)
	}
	if res := f.read(f.runID(now)); !res.Carried() || res.From != b || len(res.Entries) != 0 {
		t.Fatalf("with the mode back: why %q (%s), from %q, %v; want b's own empty summary", res.Why, res.Detail, res.From, keys(res.Entries))
	}
}

// TestRunsToPassOver: another agent's later runs, and a later run of another agent that was abandoned, are no reason to
// stop.
func TestRunsToPassOver(t *testing.T) {
	f := newFixture(t)
	a := f.runID(now.Add(-3 * time.Hour))
	f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-3*time.Hour), true, "open", "/srv/in/a.md"))})
	f.run(spec{source: sourceB, standing: summary(facts())})
	f.run(spec{source: nil})
	f.run(spec{source: sourceB, lost: true})
	res := f.read(f.runID(now))
	if !res.Carried() || res.From != a || len(res.Entries) != 1 {
		t.Fatalf("why %q (%s), from %q, %v; want a's one answer", res.Why, res.Detail, res.From, keys(res.Entries))
	}
}

func TestAnAnswerPastItsTimeIsDropped(t *testing.T) {
	f := newFixture(t)
	id := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: id, standing: summary(facts(),
		entry(1, id, now.Add(-8*24*time.Hour), true, "open", "/old"), entry(2, id, now.Add(-time.Hour), true, "open", "/new"))})
	res := f.read(f.runID(now))
	if !res.Carried() || strings.Join(keys(res.Entries), ",") != "open /new" || res.Expired != 1 {
		t.Fatalf("carried %v, expired %d, why %q; want only /new and one expired", keys(res.Entries), res.Expired, res.Why)
	}
}

// TestASummaryThatBreaksARuleIsRefusedWhole: an entry no broker would have kept makes the whole member untrusted, since
// no launcher writes one.
func TestASummaryThatBreaksARuleIsRefusedWhole(t *testing.T) {
	good := func(id string) record.StandingEntry {
		return entry(1, id, now.Add(-time.Hour), true, "open", "/srv/in/a.md")
	}
	for _, c := range []struct {
		name  string
		bad   func(id string) record.StandingEntry
		relax func(string) bool
	}{
		{"an operation no standing answer is kept for", func(id string) record.StandingEntry {
			return entry(2, id, now.Add(-time.Hour), true, "exec", "/usr/bin/curl")
		}, nil},
		{"a second target on an open", func(id string) record.StandingEntry {
			e := entry(2, id, now.Add(-time.Hour), true, "open", "/b")
			e.Target2 = "/c"
			return e
		}, nil},
		{"an answer given after this run began", func(id string) record.StandingEntry {
			return entry(2, id, now.Add(time.Hour), true, "open", "/b")
		}, nil},
		{"an approval under a rule that relaxes a credential entry", func(id string) record.StandingEntry {
			return entry(2, id, now.Add(-time.Hour), true, "read", "/home/u/.ssh/id")
		}, func(rule string) bool { return rule == "fs.ask[0]" }},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.runID(now.Add(-time.Hour))
			f.run(spec{source: sourceA, id: id, standing: summary(facts(), good(id), c.bad(id))})
			wantNothing(t, f.read(f.runID(now), func(r *Request) { r.Relaxed = c.relax }), WhyInvalid)
		})
	}
	t.Run("a credential rule's refusal is carried", func(t *testing.T) {
		f := newFixture(t)
		id := f.runID(now.Add(-time.Hour))
		f.run(spec{source: sourceA, id: id, standing: summary(facts(), entry(1, id, now.Add(-time.Hour), false, "read", "/home/u/.ssh/id"))})
		res := f.read(f.runID(now), func(r *Request) { r.Relaxed = func(string) bool { return true } })
		if !res.Carried() || len(res.Entries) != 1 {
			t.Fatalf("a refusal under a relaxing rule: why %q (%s)", res.Why, res.Detail)
		}
	})
}

func TestTooManyRunsToLookAtCarryNothing(t *testing.T) {
	f := newFixture(t)
	a := f.runID(now.Add(-3 * time.Hour))
	f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-3*time.Hour), true, "open", "/x"))})
	for range 4 {
		f.run(spec{source: sourceB})
	}
	wantNothing(t, f.read(f.runID(now), func(r *Request) { r.MaxRuns = 3 }), WhyTooManyRuns)
	if res := f.read(f.runID(now), func(r *Request) { r.MaxRuns = 4 }); !res.Carried() {
		t.Fatalf("four later runs with room for four: why %q (%s)", res.Why, res.Detail)
	}
}

func TestAnUnreadableChainLogCarriesNothing(t *testing.T) {
	f := newFixture(t)
	a := f.runID(now.Add(-time.Hour))
	f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-time.Hour), true, "open", "/x"))})
	if err := os.WriteFile(f.anchor, []byte("not an anchor line\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	wantNothing(t, f.read(f.runID(now)), WhyChainUnreadable)
}

// TestALaterRunThatLeftNoProofStopsTheCarry: a later run of this agent that ended with no summary, was lost with its launcher,
// or left a record that names no agent (a run cut short by a power loss keeps an empty or no events file) is a run the
// carry cannot see past: the answers of the run before it may have been forgotten or refused in it.
func TestALaterRunThatLeftNoProofStopsTheCarry(t *testing.T) {
	for _, c := range []struct {
		name string
		make func(f *fixture)
		why  string
	}{
		{"an own run lost with its launcher", func(f *fixture) { f.run(spec{source: sourceA, lost: true}) }, WhyUnanchored},
		{"an own run with no summary", func(f *fixture) { f.run(spec{source: sourceA}) }, WhyNoSummary},
		{"a directory with no events file", func(f *fixture) {
			if err := os.MkdirAll(filepath.Join(f.root, f.runID(now.Add(-time.Minute))), 0o700); err != nil {
				f.t.Fatal(err)
			}
		}, WhyLaterRun},
		{"a directory with an empty events file", func(f *fixture) {
			dir := filepath.Join(f.root, f.runID(now.Add(-time.Minute)))
			if err := os.MkdirAll(dir, 0o700); err != nil {
				f.t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, ledger.EventsFile), nil, 0o600); err != nil {
				f.t.Fatal(err)
			}
		}, WhyLaterRun},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			a := f.runID(now.Add(-3 * time.Hour))
			f.run(spec{source: sourceA, id: a, standing: summary(facts(), entry(1, a, now.Add(-3*time.Hour), true, "open", "/forgotten"))})
			c.make(f)
			wantNothing(t, f.read(f.runID(now)), c.why)
		})
	}
}

// TestTheSlackForAClockSteppedBackIsOneMinute: an answer dated up to a minute after this start is kept, one past it refuses
// the whole summary.
func TestTheSlackForAClockSteppedBackIsOneMinute(t *testing.T) {
	for _, c := range []struct {
		name string
		at   time.Duration
		ok   bool
	}{
		{"at the edge", slack, true},
		{"a second past the edge", slack + time.Second, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			id := f.runID(now.Add(-time.Hour))
			f.run(spec{source: sourceA, id: id, standing: summary(facts(), entry(1, id, now.Add(c.at), true, "open", "/b"))})
			res := f.read(f.runID(now))
			if c.ok && (!res.Carried() || len(res.Entries) != 1) {
				t.Fatalf("an answer dated %s after the start: why %q (%s), want it carried", c.at, res.Why, res.Detail)
			}
			if !c.ok {
				wantNothing(t, res, WhyInvalid)
			}
		})
	}
}
