// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	"github.com/attention-span-ai/tego/internal/ledger"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// The three runs of public issue 97: a tier's declared blind spot alone (the first demonstration run, at tier landlock
// under record: summary), a real loss alone, and both.
var (
	tierBlindGap = record.GapPayload{What: record.GapRecord, Why: record.GapUnprivilegedTier}
	realLossGap  = record.GapPayload{What: record.GapRecord, Why: "channel-full", Count: 12}
)

// gapsRun writes an ended run at tier landlock that did not notify its reads (the reasons-off line) and wrote the gap
// lines given, and returns its id.
func gapsRun(t *testing.T, root, anchor string, written []record.GapPayload) string {
	t.Helper()
	rid, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(rid)
	w, err := ledger.Open(filepath.Join(root, id), record.RunRef{ID: id, Agent: "bot"}, ledger.WithAnchor(ledger.NewFileChainAnchor(anchor)))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"python3", "bot.py"}, Cwd: "/w", Tier: "landlock", Capture: "off",
		Capabilities:  map[string]bool{string(backend.CapRecordExecOpenNet): true},
		ReadsNotified: &record.ReadsNotified{Notified: false, Why: record.ReadsNotifiedWhyReasonOff}}); err != nil {
		t.Fatal(err)
	}
	for _, g := range written {
		e := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor, PID: 1, TID: 1}
		if err := e.SetPayload(g); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestTheTierBlindSpotIsOneCalmSentenceOnEverySurface: for each of the three runs, tego run's closing lines, tego
// session show, tego receipt (text and JSON) and tego status (text and JSON) say the same words. The declared class alone
// never reads "gap", "partial" or "minimum"; a real loss keeps today's words; with both the loss comes first.
func TestTheTierBlindSpotIsOneCalmSentenceOnEverySurface(t *testing.T) {
	root, _ := summaryHarness(t)
	hintsAt(t, false, "on")
	contract := filepath.Join("testdata", "minimal.yaml")
	const lossWords = "1 gap in the record (counts are a minimum, 12 events lost)"
	tier := gaps.TierBlindWordsFor(false)
	for _, tc := range []struct {
		name    string
		written []record.GapPayload
		decl    bool // says the tier's sentence
		loss    bool // says the loss
	}{
		{"only the declared class", []record.GapPayload{tierBlindGap}, true, false},
		{"only a real loss", []record.GapPayload{realLossGap}, false, true},
		{"both", []record.GapPayload{tierBlindGap, realLossGap}, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var id string
			startRun = func(_ context.Context, _ *agent.RuleTable, _ []string, d tegoruntime.Deps) (tegoruntime.Result, error) {
				id = gapsRun(t, root, d.AnchorPath, tc.written)
				return tegoruntime.Result{RunID: id, Reason: record.RunEndExit}, nil
			}
			var stderr bytes.Buffer
			argv := []string{"tego", "run", contract, "--offline", "--", "true"}
			if code := mainWith(t.Context(), argv, io.Discard, &stderr, []Command{cmdRun()}); code != identity.ExitOK {
				t.Fatalf("exit %d:\n%s", code, stderr.String())
			}
			closing := stderr.String()
			code, show, errs := run(t, "session", "show", id)
			if code != identity.ExitOK {
				t.Fatalf("session show: exit %d: %s", code, errs)
			}
			_, rcpt, _ := run(t, "receipt", id)
			_, status, _ := run(t, "status", id)
			for name, out := range map[string]string{"tego run": closing, "tego session show": show, "tego receipt": rcpt, "tego status": status} {
				if got := strings.Contains(out, tier); got != tc.decl {
					t.Errorf("%s says the tier's sentence: %v, want %v:\n%s", name, got, tc.decl, out)
				}
				if got := strings.Contains(out, lossWords); got != tc.loss && name != "tego status" {
					t.Errorf("%s says the loss: %v, want %v:\n%s", name, got, tc.loss, out)
				}
				if tc.decl && tc.loss && strings.Index(out, tier) < strings.Index(out, "1 gap in the record") {
					t.Errorf("%s names the tier's blind spot before the real loss:\n%s", name, out)
				}
			}
			if !tc.loss {
				// The declared class alone reads as no fault: no gap, no partial, no minimum.
				for name, out := range map[string]string{"tego run": closing, "tego session show": show, "tego receipt": rcpt} {
					for _, bad := range []string{"record (partial)", "counts are a minimum", "gap in the record"} {
						if strings.Contains(out, bad) {
							t.Errorf("%s reads the declared class as a fault (%q):\n%s", name, bad, out)
						}
					}
				}
			}
			// The reads line says the same thing as the tier's sentence, so it is not printed twice.
			if tc.decl && strings.Contains(closing, readsLineReasonOff) {
				t.Errorf("the closing lines tell the reads fact twice:\n%s", closing)
			}
			if !tc.decl && !strings.Contains(closing, readsLineReasonOff) {
				t.Errorf("the reads line was dropped where nothing says it:\n%s", closing)
			}
			if tc.decl && !strings.Contains(closing, "\n  record: "+tier+"\n") {
				t.Errorf("the closing's record line is not the tier's sentence:\n%s", closing)
			}

			// The machine-readable views keep every field and value and add the class.
			_, js, _ := run(t, "status", id, "--json")
			var st statusJSON
			if err := json.Unmarshal([]byte(js), &st); err != nil {
				t.Fatal(err)
			}
			classes := map[string]string{}
			for _, g := range st.Gaps {
				classes[g.What+"/"+g.Why] = g.Class
				if g.Events != 1 {
					t.Errorf("status --json counts %d lines for %s/%s", g.Events, g.What, g.Why)
				}
			}
			if got, ok := classes["record/unprivileged-tier"]; ok != tc.decl || (ok && got != gaps.TierBlindClass) {
				t.Errorf("status --json: the tier's gap has class %q (present %v), want it present %v with class %q", got, ok, tc.decl, gaps.TierBlindClass)
			}
			if c := classes["record/channel-full"]; c != "" {
				t.Errorf("status --json gives a real loss the class %q", c)
			}
			if st.GapWords == "" || strings.Contains(st.GapWords, tier) != tc.decl {
				t.Errorf("gap_words = %q", st.GapWords)
			}
			_, rjs, _ := run(t, "receipt", id, "--json")
			var rc struct {
				Coverage struct {
					Complete bool `json:"complete"`
					Gaps     []struct {
						Field, Code, Level, Class, Why string
					}
				}
			}
			if err := json.Unmarshal([]byte(rjs), &rc); err != nil {
				t.Fatal(err)
			}
			if rc.Coverage.Complete {
				t.Error("the receipt's coverage is complete with a gap line in the record")
			}
			var codes []string
			for _, g := range rc.Coverage.Gaps {
				if g.Field == "record" {
					codes = append(codes, g.Code+"/"+g.Class+"/"+g.Level)
				}
			}
			want := []string{}
			if tc.loss {
				want = append(want, "missed-actions//partial")
			}
			if tc.decl {
				want = append(want, "missed-actions/declared-tier-limit/partial")
			}
			if strings.Join(codes, ",") != strings.Join(want, ",") {
				t.Errorf("receipt coverage codes %v, want %v", codes, want)
			}
		})
	}
}

// TestWatchFooterNeverCallsTheTierBlindSpotAGap: tego watch's footer prints no gap line at all (its "seen:" line and the
// reads line are all it says of the record), so the declared class cannot read as one there; the end summary of the same
// run says it in the tier's sentence.
func TestWatchFooterNeverCallsTheTierBlindSpotAGap(t *testing.T) {
	root, anchor := summaryHarness(t)
	id := gapsRun(t, root, anchor, []record.GapPayload{tierBlindGap})
	prevRoot := ledgerRootOf
	t.Cleanup(func() { ledgerRootOf = prevRoot })
	ledgerRootOf = func(*config.Machine) (string, error) { return root, nil }
	res := tegoruntime.Result{RunID: id, Reason: record.RunEndExit}
	sum := summarizeRun(t.Context(), &config.Machine{}, anchor, res, agent.RecordSummary)
	footer := watchFooter(res, sum)
	for _, bad := range []string{"gap", "partial", "minimum"} {
		if strings.Contains(footer, bad) {
			t.Errorf("the watch footer says %q:\n%s", bad, footer)
		}
	}
	if text := sum.text(); !strings.Contains(text, "\n  record: "+gaps.TierBlindWordsFor(false)+"\n") || strings.Contains(text, "gap in the record") {
		t.Errorf("the end summary does not say the tier's sentence:\n%s", text)
	}
}

// driftRun writes an ended run of tier at that tier, with a contract, that wrote the gap lines given, and returns its folder.
func driftRun(t *testing.T, tier string, written []record.GapPayload) string {
	t.Helper()
	root := gcRoot(t)
	rid, err := identity.NewRunID([32]byte{}, time.Now(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := string(rid)
	dir := filepath.Join(root, id)
	w, err := ledger.Open(dir, record.RunRef{ID: id, Agent: "tester"},
		ledger.WithContract([]byte("version: 0\nname: tester\ncommand: [\"/bin/true\"]\n")), ledger.WithAnchor(nopAnchor{}))
	if err != nil {
		t.Fatal(err)
	}
	if err := w.WriteRunStart(record.RunStartPayload{Command: []string{"/bin/true"}, Cwd: "/", Tier: tier}); err != nil {
		t.Fatal(err)
	}
	for _, g := range written {
		e := &record.Event{Kind: record.KindGap, Source: record.SourceSupervisor, PID: 1, TID: 1}
		if err := e.SetPayload(g); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(e); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(record.RunEndPayload{Reason: record.RunEndExit}); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestDriftSaysTheTierBlindSpotAsItIs: tego drift, in text and in --json, over the three runs (the declared class alone, a real
// loss alone, both) and the shapes that are not the line tego writes. The calm sentence is the declared class's alone, a
// loss keeps its words and comes first, the JSON gap carries the class only for the exact line, and an observe run says a
// read the rules would refuse.
func TestDriftSaysTheTierBlindSpotAsItIs(t *testing.T) {
	const lossWords = "1 gap in the record (counts are a minimum, 12 events lost)"
	tier := gaps.TierBlindWordsFor(false)
	for _, tc := range []struct {
		name    string
		tier    string
		written []record.GapPayload
		want    string // the "in words" line
		class   bool   // the unprivileged-tier gap carries the class in --json
	}{
		{"only the declared class", "landlock", []record.GapPayload{tierBlindGap}, tier, true},
		{"only a real loss", "landlock", []record.GapPayload{realLossGap}, lossWords, false},
		{"both", "landlock", []record.GapPayload{tierBlindGap, realLossGap}, lossWords + "; " + tier, true},
		{"an observe run", "observe", []record.GapPayload{tierBlindGap}, gaps.TierBlindWordsFor(true), true},
		{"the same why with a count", "landlock", []record.GapPayload{{What: record.GapRecord, Why: record.GapUnprivilegedTier, Count: 5}},
			"1 gap in the record (counts are a minimum, 5 events lost)", false},
		{"the same why at a root tier", "cgroup", []record.GapPayload{tierBlindGap}, "1 gap in the record (counts are a minimum)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := driftRun(t, tc.tier, tc.written)
			_, out, errs := run(t, "drift", dir)
			if !strings.Contains(columns(out), "in words: "+tc.want) {
				t.Errorf("drift text lacks %q:\n%s\n%s", tc.want, out, errs)
			}
			if strings.Contains(out, "partial") {
				t.Errorf("drift says partial:\n%s", out)
			}
			_, js, _ := run(t, "drift", dir, "--json")
			var got driftJSON
			if err := json.Unmarshal([]byte(js), &got); err != nil {
				t.Fatalf("%v\n%s", err, js)
			}
			if got.GapWords != tc.want {
				t.Errorf("gap_words = %q, want %q", got.GapWords, tc.want)
			}
			for _, g := range got.Gaps {
				if g.Why == record.GapUnprivilegedTier && (g.Class == gaps.TierBlindClass) != tc.class {
					t.Errorf("--json gap %s/%s has class %q, want class %v", g.What, g.Why, g.Class, tc.class)
				}
				if g.Why == "channel-full" && g.Class != "" {
					t.Errorf("a loss has class %q", g.Class)
				}
			}
		})
	}
}
