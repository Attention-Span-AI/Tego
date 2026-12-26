// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// planWords is the preview's sentences of one change as one string each: "before -> after (direction)".
func planWords(p *ChangePlan) []string {
	var out []string
	for _, s := range p.Sentences {
		out = append(out, s.Before+" -> "+s.After+" ("+s.Direction+")")
	}
	return out
}

// want fails unless sentence i of the plan has exactly these words and direction.
func wantSentence(t *testing.T, p *ChangePlan, i int, before, after, direction string) {
	t.Helper()
	if p.Err != "" {
		t.Fatalf("the plan is refused: %s", p.Err)
	}
	if i >= len(p.Sentences) {
		t.Fatalf("sentence %d: the plan has %d: %q", i, len(p.Sentences), planWords(p))
	}
	s := p.Sentences[i]
	if s.Before != before || !strings.HasPrefix(s.After, after) || s.Direction != direction {
		t.Fatalf("sentence %d is %q -> %q (%s), want %q -> %q... (%s)", i, s.Before, s.After, s.Direction, before, after, direction)
	}
}

// The words of a sentence come from what the compiled rows do at the entry's own place, before and after.
func TestASentenceIsWordedFromWhatTheCompiledRowsDoAtTheEntry(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\n"
	f := realFixture(t)
	profiles := filepath.Join(f.dir, "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	f.s.Machine.Profiles.Value = profiles
	plan := func(text string, edits ...Edit) *ChangePlan {
		t.Helper()
		writeFile(t, f.contract, text)
		c := f.ref(t, f.contract)
		p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: c.Ref, Base: c.Base, Edits: edits})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	const noChange = "No change: the compiled contract "

	t.Run("a profile still refuses what the entry removed: the same refusal, said as one", func(t *testing.T) {
		writeFile(t, filepath.Join(profiles, "shared.yaml"), "version: 0\nname: shared\nfs:\n  deny_read: [./secret/]\n")
		p := plan(head+"extends: shared\nexec:\n  allow: [sh]\nfs:\n  deny_read: [./secret/]\n", Edit{"remove", "fs.deny_read", "./secret/"})
		// The entry's own row went and the profile's stays at the same place, so every read is decided as before: nothing is
		// asked, and the sentence says what the refusal rests on now.
		wantSentence(t, p, 0, "Can never read ./secret/", noChange+"refuses the same, because another entry", "narrows")
		if p.Direction != "narrows" || p.NeedsAck {
			t.Errorf("the plan is no longer the comparison's: %s, ack %v", p.Direction, p.NeedsAck)
		}
	})

	t.Run("a program spelled twice is one grant: it may run before the entry as after", func(t *testing.T) {
		// Paired with a removal in the same family, so the family is not unchanged and only the entry's own facts can say it.
		p := plan(head+"exec:\n  allow: [sh, cat, ls]\n", Edit{"add", "exec.allow", "/usr/bin/cat"}, Edit{"remove", "exec.allow", "ls"})
		wantSentence(t, p, 0, "May run ls", "Cannot run ls", "narrows")
		wantSentence(t, p, 1, "May run /usr/bin/cat", noChange+"allows the same", "narrows")
	})

	t.Run("a bare name beside the path it names: the sentence never says less than the comparison's widening", func(t *testing.T) {
		// The one place read (/usr/bin/cat) is allowed before and after, but the bare name grants more than that place, and
		// the compiled comparison counts it: the sentence keeps that direction and says it, and never says "No change".
		p := plan(head+"exec:\n  allow: [sh, /usr/bin/cat]\n", Edit{"add", "exec.allow", "cat"})
		if p.Direction != "widens" || !p.NeedsAck {
			t.Fatalf("the plan is no longer the comparison's: %s, ack %v", p.Direction, p.NeedsAck)
		}
		wantSentence(t, p, 0, "May run cat", "May run cat. "+openedMoreTail, "widens")
		if strings.HasPrefix(p.Sentences[0].After, "No change") {
			t.Errorf("a widening change says no change: %q", p.Sentences[0].After)
		}
	})

	t.Run("an address a range admitted already may be reached before the entry as after", func(t *testing.T) {
		// The compiled comparison counts the added row as a widening of the destinations, and a sentence never says less.
		p := plan(head+"net:\n  allow: [192.0.2.0/28:443]\n", Edit{"add", "net.allow", "192.0.2.7:443"})
		wantSentence(t, p, 0, "May connect to 192.0.2.7:443", "May connect to 192.0.2.7:443. "+openedMoreTail, "widens")
	})

	t.Run("an ask entry through a link into a built-in protection turns a refusal into a question", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(f.s.Home, ".aws"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(f.s.Home, ".aws", "credentials"), "x")
		if err := os.Symlink(filepath.Join(f.s.Home, ".aws"), filepath.Join(f.proj, "lnk")); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
		p := plan(head+"exec:\n  allow: [sh]\n", Edit{"add", "fs.ask_read", "./lnk/credentials"})
		wantSentence(t, p, 0, "Can never read ./lnk/credentials", "Asks you before it reads ./lnk/credentials", "mixed")
		if p.Direction == "narrows" || !p.NeedsAck {
			t.Errorf("the compiled comparison alone must count the built-in protection this relaxes: direction %q, needs ack %v", p.Direction, p.NeedsAck)
		}
	})

	t.Run("two edits of one family, one of them covered already: each says what it does", func(t *testing.T) {
		p := plan(head+"exec:\n  allow: [sh]\nfs:\n  write: [./out/]\n", Edit{"add", "fs.write", "./out/sub/"}, Edit{"add", "fs.deny_read", "./secret/"})
		// The added write lies inside an entry that holds it, with nothing between: the compiled comparison counts no
		// grant, the covered write says so, and the plan is the refusal's narrowing.
		wantSentence(t, p, 0, "May change ./out/sub/", noChange+"allows the same", "narrows")
		wantSentence(t, p, 1, "May read ./secret/", "Can never read ./secret/", "narrows")
		if p.Direction != "narrows" || p.NeedsAck {
			t.Errorf("the plan is no longer the comparison's: %s, ack %v", p.Direction, p.NeedsAck)
		}
	})

	t.Run("two edits of one family, one of them inside a place another list holds: neither says less than the comparison", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(f.proj, "out", "sub", "deep"), 0o700); err != nil {
			t.Fatal(err)
		}
		p := plan(head+"exec:\n  allow: [sh]\nfs:\n  write: [./out/]\n  ask: [./out/sub/]\n", Edit{"add", "fs.write", "./out/sub/deep/"}, Edit{"add", "fs.deny_read", "./secret/"})
		// An approval entry lies between the added write and the write above it, so the compiled families count the added
		// write as a row of its own and order the whole plan as a widening: neither sentence says less than that, and the
		// write the rows allowed already does not say "No change".
		wantSentence(t, p, 0, "May change ./out/sub/deep/", "May change ./out/sub/deep/. "+openedMoreTail, "widens")
		wantSentence(t, p, 1, "May read ./secret/", "Can never read ./secret/", "widens")
		if p.Direction != "widens" || !p.NeedsAck {
			t.Errorf("the plan is no longer the comparison's: %s, ack %v", p.Direction, p.NeedsAck)
		}
	})

	t.Run("P6 a deny_write outside every write entry: the comparison counts a row of its own, so the sentence does not say no change", func(t *testing.T) {
		p := plan(head+"exec:\n  allow: [sh]\n", Edit{"add", "fs.deny_write", "./a/x/"})
		wantSentence(t, p, 0, "Cannot change ./a/x/", "Cannot change ./a/x/. "+openedMoreTail, "widens")
		if p.Sentences[0].Note != "" {
			t.Errorf("a refusal the rows hold already carries a note: %q", p.Sentences[0].Note)
		}
	})
}

// A refusal that compiled to no row of its own, at a place the rows refuse already, says so where the comparison does not
// count the family as widened.
func TestARefusalTheRowsHoldAlreadySaysSoWhereTheFamilyDoesNotWiden(t *testing.T) {
	e := agentdiff.Entry{Key: "fs.deny_write", Spelling: "./a/x/"}
	at := agentdiff.Place{Op: agentdiff.OpWrite, At: "/p/a/x"}
	noRow := agentdiff.Side{Verdict: agentdiff.Unknown, Why: agentdiff.NoRowWhy + " in fs.deny_write"}
	refuses := agentdiff.Side{Verdict: agentdiff.Refuses}
	p := &ChangePlan{ask: factAsk{probes: map[agentdiff.Entry]agentdiff.Place{e: at}},
		facts:      []agentdiff.EntryFact{{Entry: e, Before: noRow, After: noRow}},
		placeFacts: []agentdiff.EntryFact{{Op: at.Op, At: at.At, Before: refuses, After: refuses}}}
	sn := rule.Sentence{Before: "Cannot change ./a/x/", After: "Can never change ./a/x/", Key: e.Key, Entry: e.Spelling}
	s, ok := p.factSentence(sn, "narrows", sn.After, false)
	if !ok || s.After != alreadyRefused || s.Direction != "narrows" || s.Note != "" {
		t.Fatalf("%+v ok %v", s, ok)
	}
	s, _ = p.factSentence(sn, "widens", sn.After, false)
	if strings.HasPrefix(s.After, "No change") || s.Direction != "widens" {
		t.Fatalf("a widened family: %+v", s)
	}
}

const factsBase = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\nfs:\n  write: [./out/]\n  deny_read: [./secrets/]\n  ask_read: [./confidential/]\n" +
	"  ask: [./held/]\nnet:\n  allow: [192.0.2.1:443]\n  ask: [192.0.2.2:443]\nexec:\n  allow: [sh, cat, ls]\n"

func (f *fixture) factsWorld(t *testing.T) {
	t.Helper()
	for _, d := range []string{"secrets", "confidential", "held", "notes", "tmp", "drafts", "out/gen", filepath.Join(f.s.Home, ".ssh"), filepath.Join(f.s.Home, ".aws")} {
		if !filepath.IsAbs(d) {
			d = filepath.Join(f.proj, d)
		}
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{filepath.Join(f.s.Home, ".aws", "config"), filepath.Join(f.proj, ".env")} {
		writeFile(t, p, "x")
	}
}

// The ordinary edits say, from the compiled rows, the words the file's own reading gave them: the rows and the
// reading agree where the reading is right, so a person sees the same sentence, and no clause that says it was not read.
func TestOrdinaryEditsAreWordedFromTheRowsInTheWordsTheFileReadingUsed(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.factsWorld(t)
	add := func(k, e string) Edit { return Edit{"add", k, e} }
	rm := func(k, e string) Edit { return Edit{"remove", k, e} }
	never := func(k, e string) Edit { return Edit{"never", k, e} }
	for _, c := range []struct {
		name                     string
		edits                    []Edit
		before, after, direction string
	}{
		{"deny_read added", []Edit{add("fs.deny_read", "./notes/")}, "May read ./notes/", "Can never read ./notes/", "narrows"},
		{"deny_read removed", []Edit{rm("fs.deny_read", "./secrets/")}, "Can never read ./secrets/", "May read ./secrets/", "widens"},
		{"write added", []Edit{add("fs.write", "./tmp/")}, "Cannot change ./tmp/", "May change ./tmp/", "widens"},
		{"write removed", []Edit{rm("fs.write", "./out/")}, "May change ./out/", "Cannot change ./out/", "narrows"},
		{"deny_write added", []Edit{add("fs.deny_write", "./out/gen/")}, "May change ./out/gen/", "Can never change ./out/gen/", "narrows"},
		{"program added", []Edit{add("exec.allow", "git")}, "Cannot run git", "May run git", "widens"},
		{"program removed", []Edit{rm("exec.allow", "ls")}, "May run ls", "Cannot run ls", "narrows"},
		{"destination added", []Edit{add("net.allow", "192.0.2.9:443")}, "Cannot connect to 192.0.2.9:443", "May connect to 192.0.2.9:443", "widens"},
		{"destination removed", []Edit{rm("net.allow", "192.0.2.1:443")}, "May connect to 192.0.2.1:443", "Cannot connect to 192.0.2.1:443", "narrows"},
		{"ask_read added where reads go ahead", []Edit{add("fs.ask_read", "./docs/")}, "May read ./docs/", "Asks you before it reads ./docs/", "narrows"},
		{"ask_read added relaxing a built-in", []Edit{add("fs.ask_read", "~/.ssh/")}, "Can never read ~/.ssh/", "Asks you before it reads ~/.ssh/", "mixed"},
		{"ask_read added inside a built-in", []Edit{add("fs.ask_read", "~/.aws/config")}, "Can never read ~/.aws/config", "Asks you before it reads ~/.aws/config", "mixed"},
		{"ask_read added relaxing the .env scan", []Edit{add("fs.ask_read", "./.env")}, "Can never read ./.env", "Asks you before it reads ./.env", "mixed"},
		{"ask_read removed", []Edit{rm("fs.ask_read", "./confidential/")}, "Asks you before it reads ./confidential/", "May read ./confidential/", "widens"},
		{"fs.ask added outside the write entries", []Edit{add("fs.ask", "./drafts/")}, "Cannot change ./drafts/", "Asks you before it changes ./drafts/", "widens"},
		{"fs.ask removed", []Edit{rm("fs.ask", "./held/")}, "Asks you before it changes ./held/", "Cannot change ./held/", "narrows"},
		{"net.ask added", []Edit{add("net.ask", "192.0.2.8:443")}, "Cannot connect to tcp://192.0.2.8:443", "Asks you before it connects to tcp://192.0.2.8:443", "widens"},
		{"net.ask removed", []Edit{rm("net.ask", "192.0.2.2:443")}, "Asks you before it connects to 192.0.2.2:443", "Cannot connect to 192.0.2.2:443", "narrows"},
		{"never on a read ask", []Edit{never("fs.ask_read", "./confidential/")}, "Asks you before it reads ./confidential/", "Can never read ./confidential/", "narrows"},
		{"never on a write ask", []Edit{never("fs.ask", "./held/")}, "Asks you before it changes ./held/", "Cannot change ./held/", "narrows"},
		{"never on a net ask", []Edit{never("net.ask", "192.0.2.2:443")}, "Asks you before it connects to 192.0.2.2:443", "Cannot connect to 192.0.2.2:443", "narrows"},
	} {
		t.Run(c.name, func(t *testing.T) {
			writeFile(t, f.contract, factsBase)
			ref := f.ref(t, f.contract)
			p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: ref.Ref, Base: ref.Base, Edits: c.edits})
			if err != nil {
				t.Fatal(err)
			}
			wantSentence(t, p, 0, c.before, c.after, c.direction)
			if p.Sentences[0].Note != "" {
				t.Errorf("a sentence the rows could say carries a note: %q", p.Sentences[0].Note)
			}
		})
	}
}

// A pattern is worded by the files it matched when the contract compiled: one row for each, and none says so.
func TestAPatternIsWordedByTheFilesTheCompilerMatched(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.factsWorld(t)
	const limit = " that exist when the agent starts (a file created later is not covered)"
	plan := func(body string, e Edit) *ChangePlan {
		t.Helper()
		writeFile(t, f.contract, factsBase+body)
		ref := f.ref(t, f.contract)
		p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: ref.Ref, Base: ref.Base, Edits: []Edit{e}})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p := plan("", Edit{"add", "fs.deny_read", "./*.pem"})
	wantSentence(t, p, 0, "May read files matching ./*.pem", "Refuses reads of the files matching ./*.pem"+limit, "narrows")
	p = plan("", Edit{"add", "fs.deny_read", "./*.key"})
	wantSentence(t, p, 0, "May read files matching ./*.key", patternMatchesNothing, "narrows")
	if p.Sentences[0].Note != "" {
		t.Errorf("a pattern that matched nothing is a reading of the rows, not a gap: note %q", p.Sentences[0].Note)
	}
	// A refusal that went: the files it covered may be read.
	writeFile(t, f.contract, strings.Replace(factsBase, "deny_read: [./secrets/]", "deny_read: [./secrets/, './*.pem']", 1))
	ref := f.ref(t, f.contract)
	p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: ref.Ref, Base: ref.Base, Edits: []Edit{{"remove", "fs.deny_read", "./*.pem"}}})
	if err != nil {
		t.Fatal(err)
	}
	wantSentence(t, p, 0, "Refuses reads of the files matching ./*.pem"+limit, "May read files matching ./*.pem", "widens")
}

// A side the rows cannot say keeps the file's own words, and the sentence says why in one clause; the sides they can
// say are theirs.
func TestASideTheRowsCannotSayKeepsTheFilesWordsAndSaysWhy(t *testing.T) {
	entry := agentdiff.Entry{Key: "fs.write", Spelling: "./out/"}
	text := rule.Sentence{Before: "Cannot change ./out/", After: "May change ./out/", Key: "fs.write", Entry: "./out/"}
	known := agentdiff.Side{Verdict: agentdiff.Refuses, By: "unmatched"}
	unknown := agentdiff.Side{Verdict: agentdiff.Unknown, Why: agentdiff.TierUnknownWhy}
	for _, c := range []struct {
		name          string
		before, after agentdiff.Side
		wantBefore    string
		wantAfter     string
		note          bool
	}{
		{"neither read", unknown, unknown, "Cannot change ./out/", "May change ./out/", true},
		{"the table after not read", known, unknown, "Cannot change ./out/", "May change ./out/", true},
		{"the table before not read", unknown, agentdiff.Side{Verdict: agentdiff.Asks}, "Cannot change ./out/", "Asks you before it changes ./out/", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := &ChangePlan{facts: []agentdiff.EntryFact{{Entry: entry, Op: agentdiff.OpWrite, At: "/p/out", Before: c.before, After: c.after}}}
			s, ok := p.factSentence(text, "widens", text.After, false)
			if !ok || s.Before != c.wantBefore || s.After != c.wantAfter || s.Direction != "widens" {
				t.Fatalf("%+v ok %v, want %q -> %q (widens)", s, ok, c.wantBefore, c.wantAfter)
			}
			if got := strings.HasPrefix(s.Note, unreadNote+agentdiff.TierUnknownWhy); got != c.note {
				t.Errorf("note %q", s.Note)
			}
		})
	}
	if _, ok := (&ChangePlan{}).factSentence(text, "widens", text.After, false); ok {
		t.Error("an entry no fact was asked for was worded from facts")
	}
}

// A change that names more entries than one preview reads the compiled rows for asks none of them, and is never
// blanked or blocked: a free edit is still compared and still needs its acknowledgement.
func TestAChangeTooBigToReadTheRowsForIsStillPlannedFromTheComparison(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	text := strings.Replace(baseText, `allow: ["api.example.com:443"]`, `allow: ["api.example.com:443", `+strings.Join(manyHosts(70), ", ")+"]", 1)
	c := f.ref(t, f.contract)
	p, err := f.s.PlanRaw(t.Context(), RawReq{Ref: c.Ref, Base: c.Base, Text: []byte(text)})
	if err != nil || p.Err != "" || !p.compared || p.Direction != "mixed" || !p.NeedsAck {
		t.Fatalf("the plan: err %v %q, compared %v, direction %q, ack %v", err, p.Err, p.compared, p.Direction, p.NeedsAck)
	}
	if len(p.ask.entries) != 0 || len(p.facts) != 0 {
		t.Fatalf("%d entries asked, %d facts read, want none over the cap", len(p.ask.entries), len(p.facts))
	}
}

func manyHosts(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf(`"h%d.example.com:443"`, i))
	}
	return out
}

// The rows of the file-reading model's own direction table that the rows word differently, or that need more than one
// sentence: what each says now.
func TestTheEditsTheFilesReadingWordedWrongOrCoarselyAreWordedFromTheRows(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	f.factsWorld(t)
	add := func(k, e string) Edit { return Edit{"add", k, e} }
	rm := func(k, e string) Edit { return Edit{"remove", k, e} }
	for _, c := range []struct {
		name  string
		edits []Edit
		want  []string
	}{
		{"an ask beneath a write entry changes nothing", []Edit{add("fs.ask", "./out/sub/")},
			[]string{"May change ./out/sub/ -> May change ./out/sub/. " + openedMoreTail + " (widens)"}},
		{"a question where an allow decides changes nothing", []Edit{add("net.ask", "192.0.2.1:443")},
			[]string{"May connect to tcp://192.0.2.1:443 -> " + noChangeWords + " (narrows)"}},
		{"a deny over an ask drops the question", []Edit{add("fs.deny_read", "./")},
			[]string{"Asks you before it reads ./confidential/ -> Can never read ./confidential/ (narrows)", "May read ./ -> Can never read ./ (narrows)"}},
		{"a grant and a removal", []Edit{add("fs.write", "./tmp/"), rm("exec.allow", "ls")},
			[]string{"May run ls -> Cannot run ls (narrows)", "Cannot change ./tmp/ -> May change ./tmp/ (widens)"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			writeFile(t, f.contract, factsBase)
			ref := f.ref(t, f.contract)
			p, err := f.s.PlanChange(t.Context(), ChangeReq{Ref: ref.Ref, Base: ref.Base, Edits: c.edits})
			if err != nil || p.Err != "" {
				t.Fatalf("%v %q", err, p.Err)
			}
			if got := planWords(p); !slices.Equal(got, c.want) {
				t.Errorf("%q, want %q", got, c.want)
			}
		})
	}
}

// A helper that finished the comparison but ran out of time reading the facts leaves the preview with the file's own
// words, a note that says why, and the comparison's direction and acknowledgement: the page is neither blank nor blocked
// (the stated limit: a table of tens of thousands of rows is not read in the helper's time).
func TestFactsTheHelperRanOutOfTimeReadingLeaveTheFilesWordsAndANote(t *testing.T) {
	rows := []agentdiff.Result{{Family: "programs", Direction: agentdiff.Narrowed}}
	p := &ChangePlan{ask: factAsk{entries: []agentdiff.Entry{{Key: "exec.allow", Spelling: "cat"}}}}
	comparisonResult(draftcompile.Result{Rows: rows, FactsUnread: draftcompile.FactsUnreadWhy}, nil, p)
	if !p.compared || p.factsUnread != draftcompile.FactsUnreadWhy {
		t.Fatalf("compared %v, unread %q", p.compared, p.factsUnread)
	}
	got := sentencesOf([]rule.Sentence{{Before: "May run cat", After: "Cannot run cat", Key: "exec.allow", Entry: "cat"}}, p)
	if len(got) != 1 || got[0].Before != "May run cat" || got[0].After != "Cannot run cat" || got[0].Note != unreadNote+draftcompile.FactsUnreadWhy {
		t.Fatalf("sentences %+v", got)
	}
	if stop, unread := allowAfter(p.placeFacts, []agentdiff.Place{{Op: agentdiff.OpRead, At: "/p/a"}}, p.factsUnread); stop != "" || unread != p.factsUnread {
		t.Errorf("an always allow stopped %q or did not say why the rows were not read: %q", stop, unread)
	}
}
