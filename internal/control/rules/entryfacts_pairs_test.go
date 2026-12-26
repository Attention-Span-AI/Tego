// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/control/draftcompile"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

// The compiled facts of an edit through the draft-compile helper, as the dashboard would carry them, and the
// sentences the lexical model of the file words the same edit with (rule.ApplyEdits).
type pairResult struct {
	facts     []agentdiff.EntryFact
	sentences []rule.Sentence
}

func (f *fixture) pair(t *testing.T, before string, edits ...Edit) pairResult {
	t.Helper()
	return f.pairAlso(t, before, nil, edits...)
}

// pairAlso is pair with entries of the contract asked about besides the edited ones.
func (f *fixture) pairAlso(t *testing.T, before string, also []agentdiff.Entry, edits ...Edit) pairResult {
	t.Helper()
	writeFile(t, f.contract, before)
	cc := CheckContext{Contract: f.contract, Cwd: f.proj, Tier: "landlock"}
	lex := make([]rule.Edit, 0, len(edits))
	entries := slices.Clone(also)
	for _, e := range edits {
		lex = append(lex, rule.Edit{Op: rule.Op(e.Op), Key: e.Key, Entry: e.Entry})
		entries = append(entries, agentdiff.Entry{Key: e.Key, Spelling: e.Entry})
	}
	r, err := rule.ApplyEdits(rule.EditRequest{Contract: []byte(before), ContractPath: cc.Contract, Cwd: f.proj, Home: f.s.Home, Edits: lex,
		Date: "2026-12-17", Via: "test", Check: func([]byte) error { return nil }})
	if err != nil {
		t.Fatalf("the lexical model refused the edit: %v", err)
	}
	ctx := draftcompile.WithBudget(t.Context())
	res, err := draftcompile.Check(ctx, draftcompile.Request{Machine: f.s.Machine, Context: f.s.nextrunContext(cc), Text: r.Text,
		Before: []byte(before), Compare: true, Entries: entries, FactsWithin: testutil.TimeLeft(t)})
	if err != nil {
		t.Fatalf("the helper refused the text after the edit: %v\n%s", err, r.Text)
	}
	return pairResult{facts: res.Facts, sentences: r.Sentences}
}

func sides(t *testing.T, got []agentdiff.EntryFact, at string, before, after agentdiff.Verdict) agentdiff.EntryFact {
	t.Helper()
	for _, f := range got {
		if strings.HasSuffix(f.At, at) {
			if f.Before.Verdict != before || f.After.Verdict != after {
				t.Fatalf("at %s the facts say %s -> %s (%+v), want %s -> %s", at, f.Before.Verdict, f.After.Verdict, f, before, after)
			}
			return f
		}
	}
	t.Fatalf("no fact at %s in %+v", at, got)
	return agentdiff.EntryFact{}
}

// Where a sentence of today's lexical model and the compiled rows disagree, the facts say what the rows do.
// Each case is a contract pair on which a reading of the text alone and the compiled rows are known to differ.
func TestEntryFactsSayWhereTheLexicalSentenceIsWrong(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\n"
	f := realFixture(t)
	profiles := filepath.Join(f.dir, "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	f.s.Machine.Profiles.Value = profiles

	t.Run("P1 a profile still refuses what the entry removed", func(t *testing.T) {
		writeFile(t, filepath.Join(profiles, "shared.yaml"), "version: 0\nname: shared\nfs:\n  deny_read: [./secret/]\n")
		p := f.pair(t, head+"extends: shared\nexec:\n  allow: [sh]\nfs:\n  deny_read: [./secret/]\n",
			Edit{"remove", "fs.deny_read", "./secret/"})
		// The sentence: the file's own entry went, so the read is "May read".
		if len(p.sentences) != 1 || !strings.HasPrefix(p.sentences[0].After, "May read ") {
			t.Fatalf("the file's own reading no longer words this as it did: %+v", p.sentences)
		}
		// The rows: the profile's entry refuses it before and after.
		sides(t, p.facts, "/secret", agentdiff.Refuses, agentdiff.Refuses)
	})

	t.Run("P2 an ask_read entry through a link into a built-in protection", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(f.s.Home, ".aws"), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(f.s.Home, ".aws", "credentials"), "x")
		if err := os.Symlink(filepath.Join(f.s.Home, ".aws"), filepath.Join(f.proj, "lnk")); err != nil && !os.IsExist(err) {
			t.Fatal(err)
		}
		p := f.pair(t, head+"exec:\n  allow: [sh]\n",
			Edit{"add", "fs.ask_read", "./lnk/credentials"})
		if len(p.sentences) != 1 || !strings.HasPrefix(p.sentences[0].After, "Asks you before it reads") {
			t.Fatalf("the file's own reading no longer words this as it did: %+v", p.sentences)
		}
		// The rows: the built-in refusal of ~/.aws/credentials becomes a question, which lets a person say yes.
		sides(t, p.facts, "/.aws/credentials", agentdiff.Refuses, agentdiff.Asks)
	})

	t.Run("P3 a program spelled twice is one grant", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh, cat]\n", Edit{"add", "exec.allow", "/usr/bin/cat"})
		if len(p.sentences) != 1 || !strings.HasPrefix(p.sentences[0].After, "May run ") {
			t.Fatalf("the file's own reading no longer words this as it did: %+v", p.sentences)
		}
		sides(t, p.facts, "/usr/bin/cat", agentdiff.Allows, agentdiff.Allows)
	})

	t.Run("P4 an address a range admitted already", func(t *testing.T) {
		p := f.pair(t, head+"net:\n  allow: [192.0.2.0/28:443]\n",
			Edit{"add", "net.allow", "192.0.2.7:443"})
		if len(p.sentences) != 1 || !strings.HasPrefix(p.sentences[0].After, "May connect to ") {
			t.Fatalf("the file's own reading no longer words this as it did: %+v", p.sentences)
		}
		sides(t, p.facts, "192.0.2.7:443", agentdiff.Allows, agentdiff.Allows)
	})

	t.Run("P5 a pattern is one fact per file it matched, and none when it matched nothing", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh]\n", Edit{"add", "fs.deny_read", "./*.pem"})
		sides(t, p.facts, "/a.pem", agentdiff.Allows, agentdiff.Refuses)
		none := f.pair(t, head+"exec:\n  allow: [sh]\n", Edit{"add", "fs.deny_read", "./*.key"})
		if len(none.facts) != 1 || none.facts[0].At != "" || none.facts[0].After.Verdict != agentdiff.Unknown {
			t.Fatalf("a pattern that matched no file says %+v, want one fact with no place and unknown", none.facts)
		}
		if len(none.sentences) != 1 || !strings.Contains(none.sentences[0].After, "Refuses reads of the files matching ./*.key") {
			t.Fatalf("the lexical sentence about a pattern no file matches: %+v", none.sentences)
		}
	})

	t.Run("P6 a deny_write outside every write entry compiles to no row", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh]\n", Edit{"add", "fs.deny_write", "./a/x/"})
		if len(p.sentences) != 1 || !strings.HasPrefix(p.sentences[0].After, "Can never change ") {
			t.Fatalf("the lexical sentence: %+v", p.sentences)
		}
		if len(p.facts) != 1 || p.facts[0].At != "" || p.facts[0].After.Verdict != agentdiff.Unknown {
			t.Fatalf("a deny_write no write entry holds says %+v, want one fact with no place and unknown", p.facts)
		}
	})
}

// The contracts each say what the rows do where the first version of the facts, or today's sentence, said something else.
func TestEntryFactsHoldWhatTheRowsDo(t *testing.T) {
	t.Parallel()
	const head = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\n"
	f := realFixture(t)
	if err := os.MkdirAll(filepath.Join(f.proj, "askme", "sec"), 0o700); err != nil {
		t.Fatal(err)
	}

	t.Run("a program that is itself a refused file is refused", func(t *testing.T) {
		p := f.pairAlso(t, head+"exec:\n  allow: [sh, cat]\nfs:\n  write: [./out/]\n", []agentdiff.Entry{{Key: "exec.allow", Spelling: "cat"}},
			Edit{"add", "fs.deny_read", "/usr/bin/cat"})
		sides(t, p.facts, "/usr/bin/cat", agentdiff.Allows, agentdiff.Refuses)
	})

	t.Run("an approval never grants what a deny_read names", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh]\nfs:\n  deny_read: [./askme/]\n", Edit{"add", "fs.ask", "./askme/sec/"})
		sides(t, p.facts, "/askme/sec", agentdiff.Refuses, agentdiff.Refuses)
	})

	t.Run("a udp entry names no tcp place", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh]\nnet:\n  allow: [192.0.2.1:443]\n", Edit{"add", "net.allow", "udp://192.0.2.5:53"})
		if len(p.facts) != 1 || p.facts[0].At != "" || p.facts[0].After.Verdict != agentdiff.Unknown {
			t.Fatalf("a udp entry says %+v, want one fact with no place and unknown", p.facts)
		}
	})

	t.Run("a deny_write beneath an ask scope turns a question into a refusal", func(t *testing.T) {
		p := f.pair(t, head+"exec:\n  allow: [sh]\nfs:\n  ask: [./askme/]\n", Edit{"add", "fs.deny_write", "./askme/sec/"})
		sides(t, p.facts, "/askme/sec", agentdiff.Asks, agentdiff.Refuses)
	})

	t.Run("two edits of one family, one of them covered already: the covered one is no change, the plan is the other's", func(t *testing.T) {
		before := head + "exec:\n  allow: [sh]\nfs:\n  write: [./out/]\n"
		edits := []Edit{{"add", "fs.write", "./out/sub/"}, {"add", "fs.deny_read", "./secret/"}}
		plan := f.plan(t, "fs:\n  write: [./out/]\n", edits...)
		// The added write lies inside an entry that holds it, with nothing between: the compiled families count no grant, the
		// covered write says "No change", and the plan is the refusal's narrowing.
		if plan.Err != "" || plan.Direction != "narrows" || len(plan.Sentences) != 2 ||
			!strings.HasPrefix(plan.Sentences[0].After, "No change") || plan.Sentences[0].Direction != "narrows" ||
			plan.Sentences[1].After != "Can never read ./secret/" || plan.Sentences[1].Direction != "narrows" {
			t.Fatalf("err %q direction %q sentences %+v", plan.Err, plan.Direction, plan.Sentences)
		}
		p := f.pair(t, before, edits...)
		sides(t, p.facts, "/out/sub", agentdiff.Allows, agentdiff.Allows)
		sides(t, p.facts, "/secret", agentdiff.Allows, agentdiff.Refuses)
	})

	t.Run("two edits of one family, one of them inside a place another list holds: no sentence says less than the comparison, the plan keeps its direction", func(t *testing.T) {
		if err := os.MkdirAll(filepath.Join(f.proj, "out", "sub", "deep"), 0o700); err != nil {
			t.Fatal(err)
		}
		before := head + "exec:\n  allow: [sh]\nfs:\n  write: [./out/]\n  ask: [./out/sub/]\n"
		edits := []Edit{{"add", "fs.write", "./out/sub/deep/"}, {"add", "fs.deny_read", "./secret/"}}
		plan := f.plan(t, "fs:\n  write: [./out/]\n  ask: [./out/sub/]\n", edits...)
		// An approval entry lies between the added write and the write above it: the compiled families order the whole plan
		// as a widening (the added write is a row of its own), and a sentence says nothing less than its family's
		// comparison: the write the rows allowed already does not say "No change", the refusal keeps its words.
		if plan.Err != "" || plan.Direction != "widens" || len(plan.Sentences) != 2 ||
			strings.HasPrefix(plan.Sentences[0].After, "No change") || plan.Sentences[0].Direction != "widens" ||
			plan.Sentences[1].After != "Can never read ./secret/" || plan.Sentences[1].Direction != "widens" {
			t.Fatalf("err %q direction %q sentences %+v", plan.Err, plan.Direction, plan.Sentences)
		}
		p := f.pair(t, before, edits...)
		sides(t, p.facts, "/out/sub/deep", agentdiff.Allows, agentdiff.Allows)
		sides(t, p.facts, "/secret", agentdiff.Allows, agentdiff.Refuses)
	})
}

// The helper carries the facts only when it is asked for them.
func TestTheHelperCarriesFactsOnlyWhenAsked(t *testing.T) {
	t.Parallel()
	f := realFixture(t)
	const before = "version: 0\nname: tester\ncommand: [sh]\ntier: landlock\nexec:\n  allow: [sh]\n"
	cc := CheckContext{Contract: f.contract, Cwd: f.proj, Tier: "landlock"}
	ctx := draftcompile.WithBudget(t.Context())
	ask := func(entries ...agentdiff.Entry) draftcompile.Result {
		res, err := draftcompile.Check(ctx, draftcompile.Request{Machine: f.s.Machine, Context: f.s.nextrunContext(cc),
			Text: []byte(before + "fs:\n  write: [./out/]\n"), Before: []byte(before), Compare: true, Entries: entries, FactsWithin: testutil.TimeLeft(t)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if got := ask(); len(got.Facts) != 0 || len(got.Rows) == 0 {
		t.Fatalf("no entries asked: facts %+v, rows %d", got.Facts, len(got.Rows))
	}
	got := ask(agentdiff.Entry{Key: "fs.write", Spelling: "./out/"})
	if len(got.Facts) != 1 || got.Facts[0].Before.Verdict != agentdiff.Refuses || got.Facts[0].After.Verdict != agentdiff.Allows {
		t.Fatalf("facts %+v, want one fact: refuses -> allows", got.Facts)
	}
}
