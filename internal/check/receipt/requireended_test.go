// SPDX-License-Identifier: AGPL-3.0-only

package receipt

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// TestRequireEndedOfAJobWithNoModel: a build or test job, whose contract declares no models[], passes --require-ended
// when its record is whole, and what still fails is named.
func TestRequireEndedOfAJobWithNoModel(t *testing.T) {
	gap := func(what, why, binary string) line {
		return line{kind: record.KindGap, payload: record.GapPayload{What: what, Why: why, Binary: binary}}
	}
	noModels := gap(record.GapCapture, "no-models", "forwarder")
	write := line{kind: record.KindFS, at: time.Second, verdict: record.VerdictAllow, rule: "w",
		payload: record.FSPayload{Op: record.FSOpen, Path: "/p/out.o", Flags: oWronly | oCreat}}
	for _, tc := range []struct {
		name  string
		extra []line
		want  string
		says  []string
	}{
		{"the whole record of a job with no model", []line{noModels}, CheckMatch, []string{"match"}},
		{"capture switched off, so whether tokens were lost is not known", nil, CheckIncomplete,
			[]string{"tokens (capture-off)", "models:"}},
		{"a lost action counts whatever the contract declares", []line{noModels, gap("exec", "ringbuf-drop", "")}, CheckIncomplete,
			[]string{"record (missed-actions)"}},
		{"a capture mechanism that did not run counts", []line{noModels, gap(record.GapCapture, "mechanism-unavailable", "uprobe")}, CheckIncomplete,
			[]string{"tokens (capture-off)"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines := append(append([]line{start("off", true)}, tc.extra...), write, end(2*time.Second, 0))
			for i := range lines {
				lines[i].cgroup = 42
			}
			p := boundPair(t, lines, BindingVersion)
			status := `{"schema":"tego.run-status/1","run":"r-3f9c2a1b-0dllq06ts7400-k7m2pq","scope":"/sys/fs/cgroup/tego/x","cgroup_id":"42","removed":true,"deferred":false}`
			if err := os.WriteFile(filepath.Join(p.dir, "run-status.json"), []byte(status), 0o600); err != nil {
				t.Fatal(err)
			}
			res := Check(context.Background(), CheckInput{Receipt: p.receipt, Record: p.dir, By: testBy, RequireEnded: true})
			var text bytes.Buffer
			if err := res.Text(&text); err != nil {
				t.Fatal(err)
			}
			if res.Result != tc.want {
				t.Fatalf("result = %s, want %s:\n%s", res.Result, tc.want, &text)
			}
			for _, s := range tc.says {
				if !strings.Contains(text.String(), s) {
					t.Errorf("the text lacks %q:\n%s", s, &text)
				}
			}
			// The receipt's own field is as it was: complete stays false while coverage.complete is false.
			if res.CoverageComplete || res.Complete {
				t.Errorf("coverage_complete = %v, complete = %v", res.CoverageComplete, res.Complete)
			}
			if tc.want == CheckMatch && strings.HasPrefix(text.String(), "Incomplete") {
				t.Errorf("a passing check starts with Incomplete:\n%s", &text)
			}
		})
	}
}
