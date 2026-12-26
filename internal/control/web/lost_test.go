// SPDX-License-Identifier: AGPL-3.0-only

package web

import (
	"context"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/contracts"
	"github.com/attention-span-ai/tego/internal/control/pathcheck"
	"github.com/attention-span-ai/tego/internal/control/rules"
	"github.com/attention-span-ai/tego/internal/control/runact"
	"github.com/attention-span-ai/tego/internal/liveblock"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// loseAnswers loses the helper's answer to each of methods on svc, and returns a switch: whether the helper did the
// work first (as on a disk that finished the write after the time was up) or nothing. An ActOn that shows a page
// writes nothing, and keeps its answer.
func loseAnswers(t *testing.T, svc *rules.Service, methods ...string) *bool {
	t.Helper()
	made := false
	svc.Exchange = func(ctx context.Context, op string, in, out any) error {
		req := reflect.ValueOf(in)
		method := req.FieldByName("Method").String()
		var act struct{ R rules.ActReq }
		if method == "ActOn" {
			if err := pathcheck.Decode(req.FieldByName("Args").Bytes(), &act); err != nil {
				t.Errorf("the ActOn asked for: %v", err)
			}
		}
		if !slices.Contains(methods, method) || method == "ActOn" && !act.R.Write {
			return pathcheck.Call(ctx, op, in, out)
		}
		if made {
			err := pathcheck.Call(ctx, op, in, out)
			if refused := reflect.ValueOf(out).Elem().FieldByName("Error").String(); err != nil || refused != "" {
				t.Errorf("the write whose answer is lost: %v %s", err, refused)
			}
		}
		return contracts.CheckUnavailable(context.DeadlineExceeded)
	}
	return &made
}

// saysNoFailure fails when page says that a write whose answer was lost failed.
func saysNoFailure(t *testing.T, what, page string) {
	t.Helper()
	for _, no := range []string{"Not saved", "Nothing was undone", "Not undone", "Not created", "Not done", "Nothing was applied", "no change was saved"} {
		if strings.Contains(page, no) {
			t.Errorf("%s says %q of a write whose answer was lost", what, no)
		}
	}
}

// TestLostSaveIsSaidByWhatTheFileHolds: a Save whose answer was lost goes to a page that asks the file and its history
// in its own request. Not there: it says so, offers to look again and the way back to the change, and no second save.
// There: it is the Saved page with its Undo. The same for the Undo. A file that cannot be read is "Not known".
func TestLostSaveIsSaidByWhatTheFileHolds(t *testing.T) {
	t.Parallel()
	f := newChangeFix(t)
	made := loseAnswers(t, f.svc, "ApplyChange", "Revert")
	ref := f.ref(t, f.source)
	before := readText(t, f.source)
	save := func() (string, string) {
		form := url.Values{"c": {ref.Ref}, "base": {ref.Base}, "op": {"remove"}, "key": {"exec.allow"}, "v": {"git"}}
		_, preview := f.get(t, "/rules/change/preview?"+form.Encode())
		form.Set("ack", hiddenAckIn(t, preview))
		return f.save(t, "/rules/change", form)
	}

	lostAt, page := save()
	if !strings.HasPrefix(lostAt, "/rules/change/saved?") {
		t.Fatalf("a Save whose answer was lost went to %q", lostAt)
	}
	mustContain(t, "a lost save that is not there", page, "No answer came in time", "The contract file does not hold the change now.",
		"look again before you save it a second time", "Look again", `href="/rules/change/preview?`)
	saysNoFailure(t, "the page of a lost save", page)
	if strings.Contains(page, "Change saved") || strings.Contains(page, "Undo this change") || readText(t, f.source) != before {
		t.Error("the page of a save that is not there says it is saved, or offers its Undo")
	}
	if err := os.Rename(f.source, f.source+".aside"); err != nil {
		t.Fatal(err)
	}
	again, _, _ := strings.Cut(lostAt, "&flash=")
	_, page = f.get(t, again)
	mustContain(t, "a lost save whose file cannot be read", page, "The answer did not come in time", "Not known: no answer came in time")
	saysNoFailure(t, "the page of a file that cannot be read", page)
	if err := os.Rename(f.source+".aside", f.source); err != nil {
		t.Fatal(err)
	}

	*made = true
	_, page = save()
	after := readText(t, f.source)
	mustContain(t, "a lost save that is there", page, "Change saved", "Saved · applies from the next run", "May run git", ".bak",
		"Undo this change", "History")
	saysNoFailure(t, "the page of a lost save that is there", page)
	if after == before || journalLen(t, f.root) != 1 {
		t.Fatal("the change was not written once")
	}

	undo := builderLostStructuredForm(t, page)
	undo.Set("ack", ackIn(t, page))
	*made = false
	_, notUndone := f.save(t, "/rules/revert", undo)
	mustContain(t, "a lost undo that is not there", notUndone, "No answer came in time", "The contract file does not have its old text back now.")
	saysNoFailure(t, "the page of a lost undo", notUndone)
	*made = true
	_, undone := f.save(t, "/rules/revert", undo)
	mustContain(t, "a lost undo that is there", undone, "Change undone", "Undone · previous text restored")
	saysNoFailure(t, "the page of a lost undo that is there", undone)
	if readText(t, f.source) != before || journalLen(t, f.root) != 2 {
		t.Error("the undo was not written once")
	}
}

// TestLostRawSave: the same for a free edit of the whole file, posted by the script too: its answer is not ok and names
// the page to open.
func TestLostRawSave(t *testing.T) {
	t.Parallel()
	f := newChangeFix(t)
	made := loseAnswers(t, f.svc, "ApplyRaw")
	*made = true
	ref := f.ref(t, f.other)
	form := url.Values{"csrf": {f.s.csrf}, "mode": {"raw"}, "c": {ref.Ref}, "base": {ref.Base}, "step": {"check"},
		"text": {strings.Replace(readText(t, f.other), "allow: [sh]", "allow: [sh, git]", 1)}}
	_, page := f.post(t, "/rules/change", form)
	form.Set("step", "save")
	form.Set("ack", ackIn(t, page))
	a := inline(t, f.s, "/rules/change", form, f.c)
	if a.OK || !strings.HasPrefix(a.Text, "No answer came in time") || !strings.HasPrefix(a.Go, "/rules/change/saved?") {
		t.Fatalf("the answer to a lost free edit: %+v", a)
	}
	_, page = f.get(t, a.Go)
	mustContain(t, "a lost free edit that is there", page, "Change saved", "Whole file replaced", "Undo this change")
	saysNoFailure(t, "the page of a lost free edit", page)
}

// actionServer is askServer with the rule service in its real helper.
func actionServer(t *testing.T) (*Server, *http.Cookie, *rules.Service, string) {
	t.Helper()
	root, contract, _ := askFixture(t)
	s := newServer(t, root)
	home := t.TempDir()
	svc := &rules.Service{Ledger: root, Home: home, Machine: &config.Machine{Home: home}, Now: s.cfg.Now}
	s.cfg.Rules = svc
	return s, login(t, s), svc, contract
}

// TestLostRuleFromALine: Never allow on a line, with "Also apply now" ticked, whose answer was lost: the page says the
// change is saved, with its Undo and what the run holds; where it was not made, that it is not there, with the way back
// to the line's own check.
func TestLostRuleFromALine(t *testing.T) {
	t.Parallel()
	s, c, svc, contract := actionServer(t)
	made := loseAnswers(t, svc, "ActOn")
	holdLock(t, filepath.Join(s.cfg.Ledger, actRun))
	line := "/runs/" + actRun + "/lines/4"
	before := readText(t, contract)
	preview := do(s, "GET", line+"?a=block&level=0", "127.0.0.1:8484", c).Body.String()
	form := url.Values{"csrf": {s.csrf}, "a": {"block"}, "level": {"0"}, "base": {baseOf(t, preview)}, "now": {actRun}}

	page := follow(t, s, c, post(s, line, form, own, "", c))
	mustContain(t, "a lost rule that is not there", page, "The contract file does not hold the change now.", `href="`+line+`?a=block`)
	saysNoFailure(t, "the page of a lost rule", page)
	if readText(t, contract) != before {
		t.Fatal("the file changed")
	}

	*made = true
	w := post(s, line, form, own, "", c)
	page = follow(t, s, c, w)
	mustContain(t, "a lost rule that is there", page, "Change saved", "May run git", "Undo this change", "Running now", "Putting it in force")
	saysNoFailure(t, "the page of a lost rule that is there", page)
	if readText(t, contract) == before || journalLen(t, s.cfg.Ledger) == 0 {
		t.Fatal("the rule was not written")
	}

	at := lostAt(t, w)
	cutJournal(t, s.cfg.Ledger, 1)
	mustContain(t, "a lost rule whose live block is not begun", do(s, "GET", at, "127.0.0.1:8484", c).Body.String(), "Change saved",
		"Apply now was ticked, and no answer came in time. The history shows no live block for this run")
	cutJournal(t, s.cfg.Ledger, 0)
	page = do(s, "GET", at, "127.0.0.1:8484", c).Body.String()
	mustContain(t, "a lost rule the history does not have yet", page, "Change saved",
		`Written, but: its history has no line for this, so there is no Undo here. <a class="link" href="/rules/change/saved?`, "Look again")
	if strings.Contains(page, "Undo this change") {
		t.Error("the page offers the Undo of a change that has no journal line")
	}
}

// lostAt is the page the answer w sends the person to, without its flash line.
func lostAt(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	at, _, _ := strings.Cut(w.Header().Get("Location"), "&flash=")
	if !strings.HasPrefix(at, "/rules/change/saved?") {
		t.Fatalf("a write whose answer was lost went to %q", at)
	}
	return at
}

// cutJournal leaves the journal of root its first n lines, as a helper leaves it that ended before it wrote the rest.
func cutJournal(t *testing.T, root string, n int) {
	t.Helper()
	path := filepath.Join(root, rulefile.JournalDirName, rulefile.JournalFile)
	lines := strings.SplitAfter(readText(t, path), "\n")
	if len(lines) <= n+1 { // the last one is the empty text after the last newline
		t.Fatalf("the journal has %d lines, so none is after line %d", len(lines)-1, n)
	}
	if err := os.WriteFile(path, []byte(strings.Join(lines[:n], "")), 0o600); err != nil {
		t.Fatal(err)
	}
}

// savedRuleWithBlock saves "Cannot run git" on the live run's line #4 with Also apply now, through the real helper, and
// returns the line's page, and its Undo form's fields with the lift box ticked.
func savedRuleWithBlock(t *testing.T) (*Server, *http.Cookie, *rules.Service, string, url.Values) {
	t.Helper()
	s, c, svc, _ := actionServer(t)
	holdLock(t, filepath.Join(s.cfg.Ledger, actRun))
	line := "/runs/" + actRun + "/lines/4"
	preview := do(s, "GET", line+"?a=block&level=0", "127.0.0.1:8484", c).Body.String()
	saved := follow(t, s, c, post(s, line, url.Values{"csrf": {s.csrf}, "a": {"block"}, "level": {"0"}, "base": {baseOf(t, preview)}, "now": {actRun}}, own, "", c))
	undo, _ := undoFields(t, saved)
	undo.Set("csrf", s.csrf)
	undo.Set("lift", "1")
	return s, c, svc, line, undo
}

// undoneSentence is the Undone page's paragraph after the next run's rules, as a person reads it.
func undoneSentence(t *testing.T, page string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<p>The next run gets the old rules again (.*?)</p>`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("the page is not the Undone page:\n%s", page)
	}
	_, said, _ := strings.Cut(m[1], "</span>.")
	return html.UnescapeString(strings.TrimSpace(said))
}

// TestLostUndoSaysItsLiveBlocks: the Undone page of an Undo, and of a Redo, whose answer was lost after its journal said
// that the lift or the return was begun. Each sentence is asserted whole, for each thing the run can hold.
func TestLostUndoSaysItsLiveBlocks(t *testing.T) {
	t.Parallel()
	s, c, svc, line, undo := savedRuleWithBlock(t)
	*loseAnswers(t, svc, "Revert") = true
	show := func(at string) string { return do(s, "GET", at, "127.0.0.1:8484", c).Body.String() }
	want := func(what, page, sentence string) {
		t.Helper()
		if got := undoneSentence(t, page); got != sentence {
			t.Errorf("%s:\n got %q\nwant %q", what, got, sentence)
		}
	}

	at := lostAt(t, post(s, line, undo, own, "", c))
	page := show(at)
	want("a lost Undo that lifted", page, "The live block it placed is being lifted: within about a second its run may do that again.")
	form := regexp.MustCompile(`(?s)<form class="panel rc-confirm" method="post" action="/rules/revert".*?</form>`).FindString(page)
	mustContain(t, "the Undone page's form", form, "Undo the undo")
	redo := url.Values{"csrf": {s.csrf}}
	for _, m := range regexp.MustCompile(`name="(c|id|base)" value="([^"]*)"`).FindAllStringSubmatch(form, -1) {
		redo.Set(m[1], html.UnescapeString(m[2]))
	}
	journal := filepath.Join(s.cfg.Ledger, rulefile.JournalDirName, rulefile.JournalFile)
	whole := readText(t, journal)
	cutJournal(t, s.cfg.Ledger, journalLen(t, s.cfg.Ledger)-1)
	page = show(at)
	want("a lost Undo whose lift was begun", page,
		"It is not known whether a live block it placed was lifted: no answer came in time. If the run's page still shows it, remove it there.")
	mustContain(t, "the history of a lift that was begun", page, "not known whether exec:git was lifted on "+shortRun(actRun)+": its end was not recorded")
	if strings.Contains(page, "not lifted") {
		t.Error("the page says not lifted of a lift that is not known")
	}
	if err := os.WriteFile(journal, []byte(whole), 0o600); err != nil {
		t.Fatal(err)
	}

	at = lostAt(t, post(s, "/rules/revert", redo, own, "", c))
	cutJournal(t, s.cfg.Ledger, journalLen(t, s.cfg.Ledger)-1)
	want("a lost Redo whose run holds the block", show(at), "The live block the Undo had lifted is back on its run, as it was.")
	if _, err := runact.Block(t.Context(), s.cfg.Ledger, actRun, "exec", "git", false); err != nil {
		t.Fatal(err)
	}
	want("a lost Redo whose run does not hold the block", show(at),
		"The live block exec:git was not confirmed as put back: no answer came in time, and its run does not hold it now; place it again on the run's page.")
	if err := os.WriteFile(filepath.Join(s.cfg.Ledger, actRun, liveblock.FileName), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	want("a lost Redo whose run's live blocks cannot be read", show(at),
		"It is not known whether the live block exec:git was put back: no answer came in time. If the run's page does not show it, place it again there.")
}

// TestLostUndoWhoseLiftIsNotBegun: "Also lift" was ticked and the helper gave the file its old text and no more. The page
// does not say that the block stays, as it does when the box was not ticked: the lift was asked for.
func TestLostUndoWhoseLiftIsNotBegun(t *testing.T) {
	t.Parallel()
	s, c, svc, line, undo := savedRuleWithBlock(t)
	svc.Exchange = func(ctx context.Context, op string, in, out any) error {
		req := reflect.New(reflect.TypeOf(in)).Elem()
		req.Set(reflect.ValueOf(in))
		if req.FieldByName("Method").String() != "Revert" {
			return pathcheck.Call(ctx, op, in, out)
		}
		var args struct{ Req rules.RevertReq }
		if err := pathcheck.Decode(req.FieldByName("Args").Bytes(), &args); err != nil || !args.Req.Lift {
			t.Errorf("the Undo asked for: %+v %v", args, err)
		}
		args.Req.Lift = false
		b, err := pathcheck.Encode(args)
		if err != nil {
			t.Error(err)
		}
		req.FieldByName("Args").SetBytes(b)
		if err := pathcheck.Call(ctx, op, req.Interface(), out); err != nil {
			t.Errorf("the Undo whose answer is lost: %v", err)
		}
		return contracts.CheckUnavailable(context.DeadlineExceeded)
	}
	page := follow(t, s, c, post(s, line, undo, own, "", c))
	const want = "It is not known whether a live block it placed was lifted: no answer came in time. If the run's page still shows it, remove it there."
	if got := undoneSentence(t, page); got != want {
		t.Errorf("a lost Undo whose lift was not begun:\n got %q\nwant %q", got, want)
	}
}

// TestLostNewContract: a new agent's contract whose answer was lost is shown as the contract written when it is there,
// and as not there, with the way back to the form, when it is not.
func TestLostNewContract(t *testing.T) {
	t.Parallel()
	f := newChangeFix(t)
	f.s.cfg.Setup = f.svc
	made := loseAnswers(t, f.svc, "CreateNew")
	dir := filepath.Join(filepath.Dir(f.proj), "fresh-proj")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	q := url.Values{"dir": {dir}, "preset": {"no-secrets"}, "cmd": {"sh"}, "to": {"project"}, "preview": {"1"}}
	create := func() (string, string) {
		_, preview := f.get(t, "/rules/new?"+q.Encode())
		return f.save(t, "/rules/new", builderRenderedSaveForm(t, preview))
	}
	loc, page := create()
	if !strings.HasPrefix(loc, "/rules/new?created=") {
		t.Fatalf("a Create whose answer was lost went to %q", loc)
	}
	mustContain(t, "a lost contract that is not there", page, "No answer came in time", "The contract is not there now.", "Look again",
		"Back to the form", "The contract that was to be saved")
	saysNoFailure(t, "the page of a lost contract", page)

	*made = true
	_, page = create()
	mustContain(t, "a lost contract that is there", page, "fresh-proj · contract written", "Next: start the agent", "tego run agent.yaml")
	saysNoFailure(t, "the page of a lost contract that is there", page)
	if _, err := os.Stat(filepath.Join(dir, "agent.yaml")); err != nil {
		t.Fatal(err)
	}
}

// TestLostApplyNow: Apply now whose answer was lost says so, and the panel under it shows what the run holds.
func TestLostApplyNow(t *testing.T) {
	t.Parallel()
	s, c, svc, _ := actionServer(t)
	holdLock(t, filepath.Join(s.cfg.Ledger, actRun))
	refs, err := svc.Contracts()
	if err != nil || len(refs) != 1 {
		t.Fatalf("contracts %+v %v", refs, err)
	}
	req := rules.ChangeReq{Ref: refs[0].Ref, Base: refs[0].Base, Edits: []rules.Edit{{Op: "remove", Key: "exec.allow", Entry: "git"}}}
	plan, err := svc.PlanChange(t.Context(), req)
	if err != nil || plan.Err != "" {
		t.Fatalf("review: %+v %v", plan, err)
	}
	req.Ack = plan.Ack
	a, err := svc.ApplyChange(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	made := loseAnswers(t, svc, "ApplyNow")
	*made = true
	page := follow(t, s, c, post(s, "/rules/change", url.Values{"csrf": {s.csrf}, "do": {"applynow"}, "id": {a.ID}, "run": {actRun}}, own, "", c))
	mustContain(t, "after a lost Apply now", page, noAnswerLine, `data-state="requested"`, "Requested")
	saysNoFailure(t, "the page of a lost Apply now", page)
	if strings.Contains(page, `value="applynow"`) {
		t.Error("the page offers to place the block a second time")
	}
}

// TestLostAnswerToARequest: an answer to a held request, or a stand-in file for it, whose reply was lost is not said to
// be not done: the run may have taken it.
func TestLostAnswerToARequest(t *testing.T) {
	fakeBroker(t)
	lost := pathcheck.NoAnswer(contracts.CheckUnavailable(context.DeadlineExceeded))
	answerAsk = func(context.Context, string, string, string, bool, bool) (runact.Answered, error) {
		return runact.Answered{}, lost
	}
	alternateAsk = func(context.Context, string, string, string, string, bool) (runact.Answered, error) {
		return runact.Answered{}, lost
	}
	s := newServer(t, fixture(t))
	c := login(t, s)
	tok := csrfOf(t, s, c, "/approvals")
	for _, decision := range []string{"approve", "deny", "alternate"} {
		page := follow(t, s, c, post(s, "/approvals/answer", url.Values{"csrf": {tok}, "run": {harmRun}, "ask": {testAsk},
			"decision": {decision}, "file": {"/etc/hostname"}}, own, own+"/approvals", c))
		mustContain(t, "a lost "+decision, page, "No answer came in time · run "+shortRun(harmRun))
		saysNoFailure(t, "the page of a lost "+decision, page)
	}
}

// TestApplyNowSaysPartly: a path block that Apply now, or "Also apply now", places on a run an older tego started whose
// kernel decides file changes is said as partly in force, in Block now's words, and never as being put in force.
func TestApplyNowSaysPartly(t *testing.T) {
	t.Parallel()
	s, c := planeRunServer(t, true, false)
	partly := rules.LiveResult{Run: adjRun, Block: "path:/data/p", OK: true, Partly: true}
	whole := rules.LiveResult{Run: adjRun, Block: "net:127.0.0.1:8080", OK: true}
	const covered = "File changes the kernel decides in this run (writes, creates, deletes, renames, truncates) are not covered; " +
		"the contract&#39;s own rules still apply to them."
	for _, tc := range []struct {
		placed []rules.LiveResult
		want   string
	}{
		{[]rules.LiveResult{partly}, "Partly in force on this run (1 live block). " + covered},
		{[]rules.LiveResult{partly, whole}, "Putting it in force on this run now (2 live blocks). Partly in force: 1 of them. " + covered},
		{[]rules.LiveResult{whole}, "Putting it in force on this run now (1 live block)."},
	} {
		s.cfg.Rules = placedService{Service: &rules.Service{Ledger: s.cfg.Ledger, Now: s.cfg.Now,
			Check: func(string, string, []byte) error { return nil }}, placed: tc.placed}
		page := follow(t, s, c, post(s, "/rules/change", url.Values{"csrf": {s.csrf}, "do": {"applynow"}, "id": {"rc-1"}, "run": {adjRun}}, own, "", c))
		mustContain(t, "after Apply now", page, tc.want)
		if !tc.placed[0].Partly && strings.Contains(page, "Partly in force") {
			t.Error("a block that is wholly in force is said as partly in force")
		}
	}
	a := &rules.Applied{Plan: &rules.ChangePlan{Sentences: []rules.Sentence{{After: "Can never read /data/p"}}}, Live: []rules.LiveResult{partly}}
	if got := appliedLine(a); !strings.HasSuffix(got, ". Partly in force there: "+partlyWords+".") {
		t.Errorf("the line of a change also applied now: %q", got)
	}
}

// placedService is the rule service whose Apply now answers with placed.
type placedService struct {
	*rules.Service
	placed []rules.LiveResult
}

func (p placedService) ApplyNow(context.Context, rules.ApplyNowReq) ([]rules.LiveResult, error) {
	return p.placed, nil
}
