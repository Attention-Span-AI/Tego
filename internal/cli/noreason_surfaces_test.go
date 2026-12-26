// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/gaps"
	tegoruntime "github.com/attention-span-ai/tego/internal/runtime"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

var noReasonGap = record.GapPayload{What: record.GapRecord, Why: record.GapReasonUnavailable}

// TestAMissingReasonFileIsOneSentenceOnEverySurfaceAndNeverALoss: a run of a root launcher writes gap record/reason-unavailable
// and lost nothing. tego run's closing lines, tego session show, tego receipt (text and JSON), tego status and tego drift say
// the one sentence (gaps.ReasonUnavailableWords) and never "counts are a minimum" for it; with a real loss beside it the
// loss keeps its words and its count of one gap, and the sentence follows it; the JSON receipt's coverage lists the
// loss alone.
func TestAMissingReasonFileIsOneSentenceOnEverySurfaceAndNeverALoss(t *testing.T) {
	root, _ := summaryHarness(t)
	hintsAt(t, false, "on")
	contract := filepath.Join("testdata", "minimal.yaml")
	const lossWords = "1 gap in the record (counts are a minimum, 12 events lost)"
	sentence := gaps.ReasonUnavailableWords(1)
	for _, tc := range []struct {
		name    string
		written []record.GapPayload
		loss    bool
	}{
		{"only the missing reason file", []record.GapPayload{noReasonGap}, false},
		{"both", []record.GapPayload{noReasonGap, realLossGap}, true},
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
				if !strings.Contains(out, sentence) {
					t.Errorf("%s lacks the sentence %q:\n%s", name, sentence, out)
				}
				if got := strings.Contains(out, lossWords); got != tc.loss && name != "tego status" {
					t.Errorf("%s says the loss: %v, want %v:\n%s", name, got, tc.loss, out)
				}
				if !tc.loss && strings.Contains(out, "counts are a minimum") && name != "tego status" {
					t.Errorf("%s calls the missing reason file a loss:\n%s", name, out)
				}
				if tc.loss && strings.Index(out, sentence) < strings.Index(out, "1 gap in the record") && name != "tego status" {
					t.Errorf("%s names the missing reason file before the real loss:\n%s", name, out)
				}
			}
			if !tc.loss && strings.Contains(status, "gap in the record") {
				t.Errorf("tego status calls the missing reason file a gap in the record:\n%s", status)
			}
			if !tc.loss && !strings.Contains(columns(status), "in words: no action known to be missing; "+sentence) {
				t.Errorf("tego status lacks its in-words line for the missing reason file:\n%s", status)
			}
			if tc.loss && !strings.Contains(columns(status), "in words: "+lossWords+"; "+sentence) {
				t.Errorf("tego status lacks the loss and then the sentence:\n%s", status)
			}
			// The JSON views keep the gap line as the record spells it, with no class of its own.
			_, js, _ := run(t, "status", id, "--json")
			var st statusJSON
			if err := json.Unmarshal([]byte(js), &st); err != nil {
				t.Fatal(err)
			}
			seen := false
			for _, g := range st.Gaps {
				if g.Why == record.GapReasonUnavailable {
					seen = g.What == record.GapRecord && g.Events == 1 && g.Class == ""
				}
			}
			if !seen {
				t.Errorf("status --json does not carry the gap line as written: %+v", st.Gaps)
			}
			_, rjs, _ := run(t, "receipt", id, "--json")
			var rc struct {
				Notes    []string
				Coverage struct {
					Gaps []struct{ Field, Code, Level, Class string }
				}
			}
			if err := json.Unmarshal([]byte(rjs), &rc); err != nil {
				t.Fatal(err)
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
			if strings.Join(codes, ",") != strings.Join(want, ",") {
				t.Errorf("receipt coverage codes %v, want %v", codes, want)
			}
			if len(rc.Notes) != 1 || rc.Notes[0] != sentence {
				t.Errorf("receipt notes %q, want [%q]", rc.Notes, sentence)
			}
		})
	}
}

// TestDriftSaysAMissingReasonFileAsItIs: tego drift over runs that held the gap says how many runs lacked the reason file and
// calls none of them a loss; a real loss beside it comes first with its own count.
func TestDriftSaysAMissingReasonFileAsItIs(t *testing.T) {
	const lossWords = "1 gap in the record (counts are a minimum, 12 events lost)"
	for _, tc := range []struct {
		name    string
		written []record.GapPayload
		want    string
	}{
		{"only the missing reason file", []record.GapPayload{noReasonGap}, "no action known to be missing; " + gaps.ReasonUnavailableWords(1)},
		{"both", []record.GapPayload{noReasonGap, realLossGap}, lossWords + "; " + gaps.ReasonUnavailableWords(1)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := driftRun(t, "cgroup", tc.written)
			_, out, errs := run(t, "drift", dir)
			if !strings.Contains(columns(out), "in words: "+tc.want) {
				t.Errorf("drift text lacks %q:\n%s\n%s", tc.want, out, errs)
			}
			_, js, _ := run(t, "drift", dir, "--json")
			var got driftJSON
			if err := json.Unmarshal([]byte(js), &got); err != nil {
				t.Fatalf("%v\n%s", err, js)
			}
			if got.GapWords != tc.want {
				t.Errorf("gap_words = %q, want %q", got.GapWords, tc.want)
			}
		})
	}
}
