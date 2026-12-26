// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
)

// A request that retains nothing (PreviewOnly, a governed program's) never takes the reviews out of the service while
// its check runs in the helper: they are neither sent to it nor missing meanwhile, so a check that does not finish, in
// any of the ways one can, loses none. The person's own request hands the whole store over for its length and loses it
// with an abandoned exchange (draftTransfer), which is why the difference matters. The helper is a stand-in that says
// what it was given and answers at once.
func TestPreviewOnlyLeavesTheReviewsInTheService(t *testing.T) {
	id := strings.Repeat("a", 48)
	asked := map[string]func(*Service, context.Context, bool) error{
		"PlanChange": func(s *Service, ctx context.Context, only bool) error {
			_, err := s.PlanChange(ctx, ChangeReq{PreviewOnly: only, Ref: "x", Edits: []Edit{{"add", "exec.allow", "cat"}}})
			return err
		},
		"PlanNew": func(s *Service, ctx context.Context, only bool) error {
			_, err := s.PlanNew(ctx, NewReq{PreviewOnly: only, Dir: "/x", Blank: true})
			return err
		},
	}
	unfinished := map[string]error{
		"location":          contracts.CheckUnavailable(context.DeadlineExceeded),
		"not started":       &pathcheck.RemoteError{Message: pathcheck.Busy + ": context deadline exceeded"},
		"could not start":   &pathcheck.RemoteError{Message: pathcheck.StartFailed + ": fork: resource temporarily unavailable"},
		"too slow":          &pathcheck.RemoteError{Message: pathcheck.TooSlow + ": context deadline exceeded"},
		"working":           &pathcheck.RemoteError{Message: pathcheck.Working + ": context deadline exceeded"},
		"disk":              &pathcheck.RemoteError{Message: pathcheck.Disk + ": context deadline exceeded"},
		"unclear":           &pathcheck.RemoteError{Message: pathcheck.Unclear + ": context deadline exceeded"},
		"cancelled":         contracts.CheckUnavailable(context.Canceled),
		"compile":           contracts.CompileNotFinished(context.DeadlineExceeded),
		"compile cancelled": contracts.CompileNotFinished(context.Canceled),
		"compiler busy":     contracts.CompileUnavailable(true, errors.New("both slots are taken")),
	}
	for method, ask := range asked {
		for name, answer := range unfinished {
			t.Run(method+"/"+name, func(t *testing.T) {
				s := &Service{Ledger: t.TempDir(), Home: t.TempDir()}
				if !s.remote() {
					t.Fatal("the service does not ask the helper: this test sees nothing")
				}
				s.drafts.put(id, draftState{payload: []byte("the person's review"), session: "s", at: time.Now()})
				held := s.drafts.entries[id]
				var given *draftTransfer
				left, calls := 0, 0
				s.Exchange = func(_ context.Context, _ string, in, _ any) error {
					req := in.(serviceRequest)
					if req.Method != method {
						t.Errorf("the helper was asked for %s, want %s", req.Method, method)
					}
					calls, given, left = calls+1, req.State.Drafts, len(s.drafts.entries)
					return answer
				}
				if err := ask(s, t.Context(), true); !pathcheck.IsNotFinished(err) {
					t.Fatalf("an unfinished check was answered as %v", err)
				}
				if calls != 1 || given != nil || left != 1 {
					t.Errorf("a preview that retains nothing: %d calls, reviews handed over: %v, %d left in the service; want one call, none, 1", calls, given != nil, left)
				}
				if got := s.drafts.entries[id]; len(s.drafts.entries) != 1 || !reflect.DeepEqual(got, held) {
					t.Errorf("the unfinished check changed the person's review: %d entries", len(s.drafts.entries))
				}
				if err := ask(s, t.Context(), false); err == nil || given == nil || left != 0 {
					t.Errorf("the person's own request (%v) did not hand the reviews over: the stand-in sees nothing", err)
				}
			})
		}
	}
}
