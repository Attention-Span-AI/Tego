// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
)

// TestADraftNotCheckedYetIsStillChecking: a check that did not finish (a busy machine) is no verdict on the draft. The
// plan says it is still checking, offers no Save and shows no error; only after CheckCeiling of asking is it a
// failure, in the check's own words. A real compile error is a failure at once.
func TestADraftNotCheckedYetIsStillChecking(t *testing.T) {
	unfinished := contracts.CompileNotFinished(context.DeadlineExceeded)
	for _, tc := range []struct {
		name         string
		compile      func(context.Context, CheckContext, []byte) error
		directory    func(context.Context, draftcompile.DirectoryRequest) (string, error)
		waited       time.Duration
		checking     bool
		wantDiagLine string
	}{
		{name: "the draft check did not finish", compile: func(context.Context, CheckContext, []byte) error { return unfinished }, checking: true},
		{name: "the folder check did not finish", directory: func(context.Context, draftcompile.DirectoryRequest) (string, error) { return "", unfinished }, checking: true},
		{name: "still unfinished at the ceiling", compile: func(context.Context, CheckContext, []byte) error { return unfinished }, waited: CheckCeiling, wantDiagLine: "error: "},
		{name: "a compile error", compile: func(context.Context, CheckContext, []byte) error { return errors.New("fs.write: no such key") }, wantDiagLine: "error: "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.s.Compile, f.s.directory = tc.compile, tc.directory
			req := NewReq{Dir: f.newProject(t, "checking"), Name: "checking", Blank: true, Waited: tc.waited}
			p, err := f.s.PlanNew(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			if p.Checking != tc.checking {
				t.Errorf("Checking = %v, want %v (diagnostics %q, problems %q)", p.Checking, tc.checking, p.Diagnostics, p.Problems)
			}
			if p.OK || p.Base != "" || p.ReviewID != "" {
				t.Errorf("an unchecked draft is saveable: OK %v, base %q, review %q", p.OK, p.Base, p.ReviewID)
			}
			failed := len(p.Problems) > 0 || len(p.Diagnostics) > 0
			if failed == tc.checking {
				t.Errorf("failure shown while checking, or none shown at the end: problems %q, diagnostics %q", p.Problems, p.Diagnostics)
			}
			if tc.wantDiagLine != "" && !strings.HasPrefix(strings.Join(p.Diagnostics, "\n")+strings.Join(p.Problems, "\n"), tc.wantDiagLine) && len(p.Diagnostics) > 0 && !strings.HasPrefix(p.Diagnostics[0], tc.wantDiagLine) {
				t.Errorf("the failure is not an error line: %q", p.Diagnostics)
			}
		})
	}
}
