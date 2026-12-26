// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"html"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/control/rulesview"
	"github.com/attention-span-ai/tego/internal/platform/peer"
	"github.com/attention-span-ai/tego/internal/runscope"
	"github.com/attention-span-ai/tego/internal/testutil"
)

// What a governed program's Previews and Saves may do to a person's review, one property a test. The check of a
// contract is answered at once by a stand-in compiler (rules.Service.Compile, which keeps the whole service in this
// process), so no test here waits for a CPU, but for the last one, which makes one real governed Preview a route.
// What needs the real pools and processes is held where they are, in internal/contracts: the slots kept for a person
// (process_reserve_test.go) and the priority of a governed request's helper (process_priority_test.go).

// envBesideExec is a rules file whose env value stands on the line above the list the tests change, so the change's
// diff has the value in its context and must hide it.
const envBesideExec = `version: 0
name: rules-demo
command: [sh]
capture: off
env:
  pass: [PATH]
  set:
    DEMO_TOKEN: ` + rulesCanary + `
exec:
  allow: [sh, git]
`

// reviewFix is a dashboard with one Preview of a person's own, kept for their Save (form), and the address of a
// governed program's Preview (target) on the route under test.
type reviewFix struct {
	*changeFix
	form   url.Values
	target string
}

// governedRoutes are the two builder routes a governed program may preview on.
var governedRoutes = []string{"structured", "new"}

// newReviewFix makes the person's Preview with the compiler compile (nil: the real one, in its helper).
func newReviewFix(t *testing.T, route string, compile func(context.Context, rules.CheckContext, []byte) error) *reviewFix {
	t.Helper()
	f := &reviewFix{changeFix: newChangeFix(t)}
	f.svc.Compile = compile
	f.s.cfg.Setup = f.svc
	if err := os.WriteFile(f.source, []byte(envBesideExec), 0o600); err != nil {
		t.Fatal(err)
	}
	c := f.ref(t, f.source)
	f.target = "/rules/change/preview?" + url.Values{"c": {c.Ref}, "base": {c.Base}, "op": {"add"}, "key": {"exec.allow"}, "v": {"/bin/echo"}}.Encode()
	before := len(f.reviews())
	code, body := f.get(t, f.target)
	if code != http.StatusOK {
		t.Fatalf("the person's Preview: %d %s", code, body)
	}
	f.form = builderLostStructuredForm(t, body)
	if got := len(f.reviews()); got != before+1 {
		t.Fatalf("the person's Preview left %d reviews, want %d", got, before+1)
	}
	if route == "new" {
		dir := filepath.Join(filepath.Dir(f.proj), "readonly-new")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		f.target = "/rules/new?" + url.Values{"mode": {"blank"}, "dir": {dir}, "name": {"readonly-new"}, "cmd": {"/bin/echo"}, "preview": {"1"}, "to": {"project"}}.Encode()
	}
	return f
}

// reviews are the reviews the service holds, each by its id with a digest of what it holds. The store is read here by
// reflection: the service has no way to list it.
func (f *reviewFix) reviews() map[string]string {
	out := map[string]string{}
	entries := reflect.ValueOf(f.svc).Elem().FieldByName("drafts").FieldByName("entries")
	for it := entries.MapRange(); it.Next(); {
		out[it.Key().String()] = fmt.Sprintf("%x", sha256.Sum256(it.Value().FieldByName("payload").Bytes()))
	}
	return out
}

// asGoverned makes every request from here on a governed program's; asPerson the person's again.
func (f *reviewFix) asGoverned() {
	f.s.governed = func(*http.Request) error { return &governedError{Run: rulesRunB} }
}
func (f *reviewFix) asPerson() { trustPeer(f.s) }

// saves is the person's Save of the review, which must write it and use up exactly that review.
func (f *reviewFix) saves(t *testing.T) {
	t.Helper()
	held := len(f.reviews())
	w := post(f.s, "/rules/change", f.form, own, "", f.c)
	if w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/rules/change/saved") {
		t.Fatalf("the person's Save of the review: %d %q %s", w.Code, w.Header().Get("Location"), w.Body.String())
	}
	if !strings.Contains(readText(t, f.source), "/bin/echo") {
		t.Error("the person's Save did not write the change")
	}
	if got := len(f.reviews()); got != held-1 {
		t.Errorf("the person's Save left %d reviews, want %d: it uses up its own and no other", got, held-1)
	}
}

// checked answers every check at once: the contract compiles.
func checked(context.Context, rules.CheckContext, []byte) error { return nil }

// handsOutNothing holds what every answer to a governed program keeps: no acknowledgement, no form that saves the
// change or creates the contract, no value a page hides.
func handsOutNothing(t *testing.T, what, body string) {
	t.Helper()
	for _, bad := range []string{`name="ack"`, `rc-confirm`, "Create agent.yaml", rulesCanary} {
		if strings.Contains(body, bad) {
			t.Errorf("%s hands out %q: %s", what, bad, body)
		}
	}
}

// A person's review is kept for their Save however many Previews a governed program asks for: three times as many as
// the store holds in all (rules maxDrafts, 64) leave the same reviews in it, each unchanged, and the Save works.
func TestGovernedPreviewsNeverTouchAPersonsReview(t *testing.T) {
	t.Parallel()
	for _, route := range governedRoutes {
		t.Run(route, func(t *testing.T) {
			f := newReviewFix(t, route, checked)
			before := f.reviews()
			f.asGoverned()
			for i := range 200 {
				if code, body := f.get(t, f.target); code != http.StatusOK || !strings.Contains(body, "Saving is not available") {
					t.Fatalf("governed Preview %d was not checked: %d %s", i, code, body)
				}
				if after := f.reviews(); !maps.Equal(before, after) {
					t.Fatalf("governed Preview %d changed the reviews the service holds: %d before, %d after", i, len(before), len(after))
				}
			}
			f.asPerson()
			f.saves(t)
		})
	}
}

// A governed program's Preview shows the change with its hidden values hidden, says that saving is not available, and
// carries nothing a Save needs.
func TestGovernedPreviewShowsTheChangeAndOffersNoSave(t *testing.T) {
	t.Parallel()
	shown := map[string][]string{
		"structured": {"What changes", "+    - /bin/echo", "DEMO_TOKEN: " + rulesview.Hidden},
		"new":        {"Preview: readonly-new", "- /bin/echo"},
	}
	for _, route := range governedRoutes {
		t.Run(route, func(t *testing.T) {
			f := newReviewFix(t, route, checked)
			f.asGoverned()
			code, body := f.get(t, f.target)
			if code != http.StatusOK {
				t.Fatalf("governed Preview: %d %s", code, body)
			}
			for _, want := range append(shown[route], "Saving is not available from this connection") {
				if !strings.Contains(html.UnescapeString(body), want) {
					t.Errorf("the governed Preview lacks %q: %s", want, body)
				}
			}
			handsOutNothing(t, "the governed Preview", body)
			for _, bad := range []string{`action="/rules/change"`, `name="base"`} {
				if strings.Contains(body, bad) {
					t.Errorf("the governed Preview carries %q, which a Save needs", bad)
				}
			}
		})
	}
}

// unfinishedPlans is the rule service whose plans end as err says: a helper that did not answer.
type unfinishedPlans struct {
	*rules.Service
	err error
}

func (s *unfinishedPlans) PlanChange(context.Context, rules.ChangeReq) (*rules.ChangePlan, error) {
	return nil, s.err
}
func (s *unfinishedPlans) PlanNew(context.Context, rules.NewReq) (*rules.NewPlan, error) {
	return nil, s.err
}

// A governed program's check that did not finish, in each way the product says one can, hands out nothing, leaves the
// person's review as it was, and is not shown as a change that was checked. The refusals of the helper reach the page
// as the service's error, those of the compiler through the plan; that the service itself keeps the reviews while a
// helper does not answer is held in internal/control/rules (TestPreviewOnlyLeavesTheReviewsInTheService).
func TestUnfinishedGovernedCheckHandsOutNothing(t *testing.T) {
	t.Parallel()
	timedOut := context.DeadlineExceeded
	remote := func(words string) error {
		return &pathcheck.RemoteError{Message: words + ": " + timedOut.Error()}
	}
	helper := map[string]error{
		"location does not answer": contracts.CheckUnavailable(timedOut),
		"location, from a helper":  remote(pathcheck.Unavailable),
		"checker did not start":    remote(pathcheck.Busy),
		"checker could not start":  remote(pathcheck.StartFailed),
		"checker too slow":         remote(pathcheck.TooSlow),
		"checker still working":    remote(pathcheck.Working),
		"disk":                     remote(pathcheck.Disk),
		"unclear":                  remote(pathcheck.Unclear),
		"stuck helpers":            contracts.CheckUnavailable(fmt.Errorf("every slot is held: %w", contracts.ErrHelpersStuck)),
		"cancelled":                contracts.CheckUnavailable(context.Canceled),
	}
	compiler := map[string]error{
		"compile not finished":  contracts.CompileNotFinished(timedOut),
		"compile, no cause":     contracts.CompileNotFinishedUnclear(timedOut),
		"compile still working": contracts.CompileNotFinishedWorking(timedOut),
		"compile cancelled":     contracts.CompileNotFinished(context.Canceled),
		"compiler busy":         contracts.CompileUnavailable(true, errors.New("busy, try again")),
		"compiler not run":      contracts.CompileUnavailable(false, errors.New("fork refused")),
	}
	for _, route := range governedRoutes {
		f := newReviewFix(t, route, checked)
		f.asGoverned()
		before := f.reviews()
		holds := func(t *testing.T, name string, wantCode int) {
			t.Helper()
			code, body := f.get(t, f.target)
			if route == "structured" && code != wantCode {
				t.Errorf("%s: %d, want %d", name, code, wantCode)
			}
			if strings.Contains(body, "What changes") {
				t.Errorf("%s: the page shows a change nobody checked", name)
			}
			handsOutNothing(t, name, body)
			if !maps.Equal(before, f.reviews()) {
				t.Errorf("%s: the reviews the service holds changed", name)
			}
		}
		for name, err := range helper {
			t.Run(route+"/"+name, func(t *testing.T) {
				if !pathcheck.IsNotFinished(err) {
					t.Fatalf("%v is no check that did not finish: this case holds nothing", err)
				}
				f.s.cfg.Rules, f.s.cfg.Setup = &unfinishedPlans{f.svc, err}, &unfinishedPlans{f.svc, err}
				defer func() { f.s.cfg.Rules, f.s.cfg.Setup = f.svc, f.svc }()
				holds(t, name, http.StatusServiceUnavailable)
			})
		}
		for name, err := range compiler {
			t.Run(route+"/"+name, func(t *testing.T) {
				if !contracts.IsCompileUnfinished(err) {
					t.Fatalf("%v is no compile that did not finish: this case holds nothing", err)
				}
				f.svc.Compile = func(context.Context, rules.CheckContext, []byte) error { return err }
				defer func() { f.svc.Compile = checked }()
				holds(t, name, http.StatusUnprocessableEntity)
			})
		}
	}
}

// A governed program that posts the person's own review is refused, and neither the contract nor the reviews change.
func TestGovernedSaveChangesNothing(t *testing.T) {
	t.Parallel()
	f := newReviewFix(t, "structured", checked)
	before := f.reviews()
	f.asGoverned()
	w := post(f.s, "/rules/change", f.form, own, "", f.c)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), rulesRunB) {
		t.Errorf("governed Save: %d %s, want 403 naming the run", w.Code, w.Body.String())
	}
	if readText(t, f.source) != envBesideExec || journalLen(t, f.root) != 0 {
		t.Error("the governed Save wrote the contract or its history")
	}
	if !maps.Equal(before, f.reviews()) {
		t.Error("the governed Save changed the reviews the service holds")
	}
	f.asPerson()
	f.saves(t)
}

// governedSeen records whether each Preview's helper checks run as a governed caller's.
type governedSeen struct {
	*rules.Service
	seen []bool
}

func (s *governedSeen) PlanChange(ctx context.Context, req rules.ChangeReq) (*rules.ChangePlan, error) {
	s.seen = append(s.seen, contracts.GovernedCaller(ctx))
	return s.Service.PlanChange(ctx, req)
}

// A request from inside a run, or one the dashboard cannot show comes from outside every run, makes its helper
// checks as a governed caller's, which never take the helper slots kept for the person's own checks
// (contracts.personHelperReserve); the person's request makes them as its own.
func TestGovernedRequestsCheckAsGovernedCallers(t *testing.T) {
	t.Parallel()
	outsideEveryRun(t)
	f := newReviewFix(t, "structured", checked)
	seen := &governedSeen{Service: f.svc}
	f.s.cfg.Rules = seen
	for _, who := range []error{nil, &governedError{Run: rulesRunB}, errGovernedUnknown} {
		f.s.governed = func(*http.Request) error { return who }
		if code, body := f.get(t, f.target); code != http.StatusOK {
			t.Fatalf("Preview as %v: %d %s", who, code, body)
		}
	}
	if want := []bool{false, true, true}; !reflect.DeepEqual(seen.seen, want) {
		t.Fatalf("governed callers per Preview (person, governed, unknown) = %v, want %v", seen.seen, want)
	}
}

// outsideEveryRun skips a test that tells a person's helpers from a governed program's when this test process is
// itself inside a run, or cannot tell: the dashboard's own membership comes first (contracts.GovernedCaller), so then
// every helper it starts is governed, the person's too.
func outsideEveryRun(t *testing.T) {
	t.Helper()
	if a := peer.Self(); !a.Outside() {
		t.Skipf("this test process is inside a run or cannot tell (%s): every helper request it makes is governed", runscope.Describe(a).Verdict)
	}
}

// End to end, with the real helper and compiler: a governed Preview starts only governed helpers (the lowest
// priority, the shared slots), hands out nothing whatever its check came to, and the person's Save, made with their
// own helpers, then writes their review. Whether the governed check finishes is not judged: at the lowest priority
// that is the host's to say, and each of the answers it can have is held above.
func TestRealGovernedPreviewThenThePersonsSave(t *testing.T) {
	outsideEveryRun(t)
	for _, route := range governedRoutes {
		t.Run(route, func(t *testing.T) {
			f := newReviewFix(t, route, nil)
			before := f.reviews()
			roles := helperRoles(t)
			f.asGoverned()
			code, body := f.get(t, f.target)
			t.Logf("the governed Preview was answered %d", code)
			handsOutNothing(t, "the governed Preview", body)
			if got := roles(); got["idle-launcher"] == 0 || got["launcher"] != 0 || got["worker"] != 0 {
				t.Errorf("a governed Preview started the helpers %v, want governed ones only", got)
			}
			if !maps.Equal(before, f.reviews()) {
				t.Error("the governed Preview changed the reviews the service holds")
			}
			governed := roles()["idle-launcher"]
			f.asPerson()
			f.saves(t)
			if got := roles(); got["launcher"] == 0 || got["idle-launcher"] != governed {
				t.Errorf("after the person's Save the helpers are %v, want %d governed launchers as before it and one of the person's", got, governed)
			}
			// A governed worker whose Preview was given up ends when it next gets a CPU: wait for it here, so TestMain's
			// check for helpers left behind finds none.
			if left, err := contracts.OwnHelpersLeft(testutil.TimeLeft(t)); err != nil || len(left) != 0 {
				t.Errorf("helpers %v are still there (%v)", left, err)
			}
		})
	}
}
