// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/internal/registry"
	"github.com/attention-span-ai/tego/internal/rulefile"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// replaceWorld is a registry world whose saved rules "lab" may write one folder, with new rules at next that may write
// another.
func replaceWorld(t *testing.T) (w registryWorld, file, old, next, text string) {
	t.Helper()
	w = newRegistryWorld(t)
	for _, d := range []string{"given-up", "gained"} {
		if err := os.Mkdir(filepath.Join(w.project, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rules := func(d string) string {
		return "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"" + filepath.Join(w.project, d) + "\"]\n"
	}
	old, text = rules("given-up"), rules("gained")
	file = saveRules(t, w, "lab", old)
	next = filepath.Join(t.TempDir(), "next.yaml")
	if err := os.WriteFile(next, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return w, file, old, next, text
}

// wantReplaced holds that file now has text, and that the change history has one entry of it: made here, not narrowing,
// with the old text kept both in the journal and beside the file.
func wantReplaced(t *testing.T, w registryWorld, file, old, text string) {
	t.Helper()
	if b, err := os.ReadFile(file); err != nil || string(b) != text {
		t.Errorf("the saved rules: %v\n%s", err, b)
	}
	es, err := rulefile.History(w.runs, file)
	if err != nil || len(es) != 1 {
		t.Fatalf("the change history has %d entries of the replacement (%v), want 1", len(es), err)
	}
	if es[0].Direction != string(rule.Mixed) || es[0].Via != "cli" {
		t.Errorf("recorded as %q via %q, want mixed via cli", es[0].Direction, es[0].Via)
	}
	if b, err := rulefile.Blob(w.runs, es[0].OldSHA256); err != nil || string(b) != old {
		t.Errorf("the history does not hold the old text: %v\n%s", err, b)
	}
	if b, err := os.ReadFile(es[0].Bak); err != nil || string(b) != old {
		t.Errorf("the old text is not kept beside the file: %v\n%s", err, b)
	}
}

// inOrder holds that out has each part, in this order.
func inOrder(t *testing.T, out string, parts ...string) {
	t.Helper()
	rest := out
	for _, p := range parts {
		_, after, ok := strings.Cut(rest, p)
		if !ok {
			t.Fatalf("%q is missing, or not after the parts before it:\n%s", p, out)
		}
		rest = after
	}
}

// TestRulesImportOverSavedRules: importing over saved rules says what the new ones allow more and less, with --force
// and with no terminal too, and a replacement is in the change history with the old text.
func TestRulesImportOverSavedRules(t *testing.T) {
	w, file, old, next, text := replaceWorld(t)
	code, out, errs := run(t, "rules", "import", next)
	if code != identity.ExitFinding || saved(t, w, "lab") != old {
		t.Fatalf("no terminal, no --force: exit %d %s%s", code, out, errs)
	}
	compared := []string{"The new rules allow more than the ones there now:", "/gained", "The new rules allow less than the ones there now:", "/given-up"}
	inOrder(t, out, compared...)
	if es, err := rulefile.History(w.runs, file); err != nil || len(es) != 0 {
		t.Errorf("kept rules are in the change history: %+v %v", es, err)
	}
	code, out, errs = run(t, "rules", "import", "--force", next)
	if code != identity.ExitOK {
		t.Fatalf("--force: exit %d %s%s", code, out, errs)
	}
	inOrder(t, out, append(compared, "✓ Imported lab", "Recorded in the change history as ", "tego rules undo ")...)
	wantReplaced(t, w, file, old, text)
}

// TestRulesImportNamesTheAgentsOwnFolder: import does not know which folder the agent will start in, so an entry named
// from that folder is listed that way and never as a path of the empty folder the rules were compiled in; where the
// saved rules hold the usual temporary folder, that entry is still listed. An entry the comparison leaves out is named,
// so rules that differ in one are not called the same.
func TestRulesImportNamesTheAgentsOwnFolder(t *testing.T) {
	const own = "./ is the folder the agent is started in"
	const more, less = "The new rules allow more than the ones there now:", "The new rules allow less than the ones there now:"
	const newLeft, oldLeft = "Not compared, because what these entries of the new rules name is not here:",
		"Not compared, because what these entries of the rules there now name is not here:"
	const newUnplaced, oldUnplaced = "Not compared, because a folder that fs.write names is not here, and these entries of the new rules may refuse writes in it:",
		"Not compared, because a folder that fs.write names is not here, and these entries of the rules there now may refuse writes in it:"
	const newAnywhere, oldAnywhere = "Not compared, because Tego does not know the folder the agent starts in, and these entries of the new rules may refuse writes in it:",
		"Not compared, because Tego does not know the folder the agent starts in, and these entries of the rules there now may refuse writes in it:"
	open := "fs:\n  write: [\"/dev/null\"]\n"
	const logs, keep = "fs:\n  write: [\"./out/logs/\"]\n", "  deny_write: [\"./out/logs/keep\"]\n"
	const inOut = "fs:\n  write: [\"./\", \"./out/logs/\"]\n"
	const asked, full, itself = "fs:\n  ask: [\"./out/logs/\"]\n", "fs:\n  write: [\"PROJ/\"]\n", "fs:\n  write: [\"./\"]\n"
	for _, tc := range []struct {
		name, old, next string // TMP is the usual temporary folder, PROJ a folder of the project's
		want            []string
		not             string
		direction       rule.Direction
	}{
		{"a folder in it", open, "fs:\n  write: [\"/dev/null\", \"out/\"]\n", []string{more, "\n  Write ./out\n", own}, "", rule.Widens},
		{"the folder itself", open, "fs:\n  write: [\"./\"]\n", []string{more, "\n  Write ./\n", "\n  Change the mode, owner or attributes of ./.claude\n", own}, "", rule.Mixed},
		{"a folder beside it", open, "fs:\n  write: [\"/dev/null\", \"../other/\"]\n", []string{more, "\n  Write ../other\n", own}, "", rule.Widens},
		{"far above it", open, "fs:\n  ask: [\"" + strings.Repeat("../", 30) + "srv/\"]\n", []string{more, "\n  Ask to write " + strings.Repeat("../", 30) + "srv\n"}, "", ""},
		{"given up", "fs:\n  write: [\"/dev/null\", \"./out/\"]\n", open, []string{less, "\n  Write ./out\n", own}, more, rule.Narrows},
		{"the temporary folder was allowed", "fs:\n  write: [\"TMP/\"]\n", "fs:\n  write: [\"./\"]\n", []string{more, "\n  Write ./\n", less, "\n  Write TMP\n", own}, "", rule.Mixed},
		{"a folder in one that is not there", open, "fs:\n  write: [\"/dev/null\", \"./out/logs/\"]\n", []string{newLeft, "\n  fs.write \"./out/logs/\"\n"}, "allow the same", rule.Mixed},
		{"a refused read that is gone", open + "  deny_read: [\"./keys/\"]\n", open, []string{oldLeft, "\n  fs.deny_read \"./keys/\"\n"}, "allow the same", rule.Mixed},
		{"a program that is not installed", "exec:\n  allow: [\"sh\"]\n", "exec:\n  allow: [\"sh\", \"no-such-program-here\"]\n", []string{newLeft, "\n  exec.allow \"no-such-program-here\"\n"}, "allow the same", rule.Mixed},
		{"a refused write that is gone, in a folder both leave out", logs + keep, logs, []string{oldUnplaced, "\n  fs.deny_write \"./out/logs/keep\"\n"}, "allow the same", rule.Mixed},
		{"a refused write that is new, in a folder both leave out", logs, logs + keep, []string{newUnplaced, "\n  fs.deny_write \"./out/logs/keep\"\n"}, "allow the same", rule.Mixed},
		{"a refused write beneath another, in a folder both leave out", inOut + "  deny_write: [\"./out\", \"./out/logs/keep\"]\n", inOut + "  deny_write: [\"./out\"]\n",
			[]string{oldUnplaced, "\n  fs.deny_write \"./out/logs/keep\"\n"}, "allow the same", rule.Mixed},
		{"a refused write that is gone, in a folder to ask in that is not there", asked + keep, asked, []string{more, "\n  Write ./out/logs/keep (it was refused)\n"}, "Not compared", rule.Widens},
		{"a refused write named from the folder that is gone, in a folder written in full", full + "  deny_write: [\"./keep\"]\n", full, []string{oldAnywhere, "\n  fs.deny_write \"./keep\"\n"}, "allow the same", rule.Mixed},
		{"a refused write named from the folder that is new, in a folder written in full", full, full + "  deny_write: [\"./keep\"]\n", []string{newAnywhere, "\n  fs.deny_write \"./keep\"\n"}, "allow the same", rule.Mixed},
		{"a refused write written in full that is gone, in the folder itself", itself + "  deny_write: [\"PROJ/keep\"]\n", itself, []string{oldAnywhere, "\n  fs.deny_write \"PROJ/keep\"\n"}, "allow the same", rule.Mixed},
		{"the same refused write in a folder both leave out", logs + keep, logs + keep + "# new\n", []string{"The new rules allow the same as the ones there now"}, "Not compared", ""},
		{"a refused write that is gone, in a folder that is allowed", inOut + keep, inOut, []string{more, "\n  Write ./out/logs/keep (it was refused)\n"}, "Not compared", rule.Widens},
		{"the same left out twice", open + "  deny_read: [\"./keys/\"]\n", open + "  deny_read: [\"./keys/\"]\n# new\n", []string{"The new rules allow the same as the ones there now"}, "Not compared", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRegistryWorld(t)
			tmp := resolvedTemp(t)
			t.Setenv("TMPDIR", tmp)
			app := filepath.Join(w.project, "app")
			if err := os.Mkdir(app, 0o700); err != nil {
				t.Fatal(err)
			}
			here := strings.NewReplacer("TMP", tmp, "PROJ", app)
			rules := func(rest string) string {
				return "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\n" + here.Replace(rest)
			}
			file := saveRules(t, w, "lab", rules(tc.old))
			next := filepath.Join(w.project, "next.yaml")
			if err := os.WriteFile(next, []byte(rules(tc.next)), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := run(t, "rules", "import", "--force", next)
			if code != identity.ExitOK {
				t.Fatalf("exit %d %s%s", code, out, errs)
			}
			for _, want := range tc.want {
				if want = here.Replace(want); !strings.Contains(out, want) {
					t.Errorf("%q is not in:\n%s", want, out)
				}
			}
			if strings.Contains(out, "tego-import-") || tc.not != "" && strings.Contains(out, tc.not) {
				t.Errorf("the import's own folder, or %q, is in:\n%s", tc.not, out)
			}
			es, err := rulefile.History(w.runs, file)
			if err != nil || len(es) != 1 || tc.direction != "" && es[0].Direction != string(tc.direction) {
				t.Errorf("the change history: %+v %v, want one change that is %s", es, err, tc.direction)
			}
		})
	}
}

// TestImportComparedWhereNeitherRulesHoldTheFolder: where one text holds both temporary folders and the other names the
// agent's own, the home folder is taken; where that is held too, the output says that nothing was compared.
func TestImportComparedWhereNeitherRulesHoldTheFolder(t *testing.T) {
	newRegistryWorld(t)
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	tmp, lasting := resolvedTemp(t), resolvedTemp(t)
	t.Setenv("TMPDIR", tmp)
	defer func(was string) { lastingTemp = was }(lastingTemp)
	lastingTemp = lasting
	rules := func(write string) []byte {
		return []byte("version: 0\nname: lab\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"" + tmp + "/\", \"" + lasting + "/\"" + write + "]\n")
	}
	r := &replacedRules{path: filepath.Join(resolvedTemp(t), "lab.yaml"), text: rules("")}
	m.Home = resolvedTemp(t)
	lines, _ := r.compareAnywhere(t.Context(), m, rules(`, "./"`))
	if got := strings.Join(lines, "\n"); !strings.Contains(got, "\n  Write ./\n") {
		t.Errorf("the agent's own folder is not listed:\n%s", got)
	}
	m.Home = filepath.Join(tmp, "home")
	if err := os.Mkdir(m.Home, 0o700); err != nil {
		t.Fatal(err)
	}
	lines, direction := r.compareAnywhere(t.Context(), m, rules(`, "./"`))
	if got := strings.Join(lines, "\n"); !strings.Contains(got, "were not compared") || direction != rule.Mixed {
		t.Errorf("%s:\n%s", direction, got)
	}
	if lines, _ = r.compareAnywhere(t.Context(), m, rules(`, "/dev/null"`)); strings.Contains(strings.Join(lines, "\n"), "not compared") {
		t.Errorf("rules that do not name the agent's folder:\n%s", strings.Join(lines, "\n"))
	}
	for _, dir := range []string{tmp, lasting, m.Home} {
		if left, err := filepath.Glob(filepath.Join(dir, "tego-import-*")); err != nil || len(left) != 0 {
			t.Errorf("left behind: %q %v", left, err)
		}
	}
}

// TestSetupOverSavedRules: tego setup says the same before it asks, and records the replacement, for a rules file of
// the person's and for rules the guide composes.
func TestSetupOverSavedRules(t *testing.T) {
	for _, own := range []bool{true, false} {
		name := "composed rules"
		if own {
			name = "own rules file"
		}
		t.Run(name, func(t *testing.T) {
			w, file, old, next, text := replaceWorld(t)
			m, _, err := loadMachine(config.TrustWarn)
			if err != nil {
				t.Fatal(err)
			}
			a := guideAgents[len(guideAgents)-1]
			choice := rulesChoice{label: "Test", presets: []string{"no-secrets"}, writeProject: true}
			if own {
				shown, _ := ownRules("lab", next, os.Stderr)
				choice.file, choice.text = next, shown
			}
			rc := choice
			var out, errs bytes.Buffer
			g := newWalk(strings.NewReader("1\n2\n"), &out, false) // No, then Yes
			g.ctx = context.Background()
			if code, err := g.saveAgent(g.ctx, m, a, "/bin/sh", "lab", w.project, &rc, &errs); err != nil || code != identity.ExitOK || saved(t, w, "lab") != old {
				t.Fatalf("No: %d %v %s%s", code, err, &out, &errs)
			}
			out.Reset()
			rc = choice // a No made it the rules that were kept
			if code, err := g.saveAgent(g.ctx, m, a, "/bin/sh", "lab", w.project, &rc, &errs); err != nil || code != identity.ExitOK {
				t.Fatalf("Yes: %d %v %s%s", code, err, &out, &errs)
			}
			if own {
				inOrder(t, out.String(), "lab.yaml already exists", "allow more than the ones there now:", "/gained",
					"allow less than the ones there now:", "/given-up", "Overwrite it?", "✓ Saved the rules in ", " as lab", "Recorded in the change history as ")
			} else {
				inOrder(t, out.String(), "lab.yaml already exists", "The new rules allow more than the ones there now:", w.project,
					"Overwrite it?", "✓ Saved these rules as lab", "Recorded in the change history as ")
				text = saved(t, w, "lab")
				if text == old {
					t.Fatal("the composed rules were not saved")
				}
			}
			es, err := rulefile.History(w.runs, file)
			if err != nil || len(es) != 1 {
				t.Fatalf("the change history has %d entries of the replacement (%v), want 1:\n%s", len(es), err, &out)
			}
			if own {
				wantReplaced(t, w, file, old, text)
			}
			if b, err := rulefile.Blob(w.runs, es[0].OldSHA256); err != nil || string(b) != old {
				t.Errorf("the history does not hold the old text: %v\n%s", err, b)
			}
		})
	}
}

// TestSetupNamesARefusedWriteItCannotCompare: tego setup compares in the agent's project. A refused write in a folder
// whose parent is not there at that moment is named as not compared; once the parent is there, it is compared.
func TestSetupNamesARefusedWriteItCannotCompare(t *testing.T) {
	w := newRegistryWorld(t)
	const logs = "version: 0\nname: lab\ncommand: [\"/bin/sh\"]\nfs:\n  write: [\"./out/logs/\"]\n"
	old := logs + "  deny_write: [\"./out/logs/keep\"]\n"
	saveRules(t, w, "lab", old)
	next := filepath.Join(t.TempDir(), "next.yaml")
	if err := os.WriteFile(next, []byte(logs), 0o600); err != nil {
		t.Fatal(err)
	}
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		t.Fatal(err)
	}
	setup := func(answer string) string {
		t.Helper()
		text, _ := ownRules("lab", next, os.Stderr)
		choice := rulesChoice{label: "Test", file: next, text: text}
		var out, errs bytes.Buffer
		g := newWalk(strings.NewReader(answer), &out, false)
		g.ctx = t.Context()
		if code, err := g.saveAgent(g.ctx, m, guideAgents[len(guideAgents)-1], "/bin/sh", "lab", w.project, &choice, &errs); err != nil || code != identity.ExitOK {
			t.Fatalf("%d %v %s%s", code, err, &out, &errs)
		}
		return out.String()
	}
	if err := os.MkdirAll(filepath.Join(w.project, "out", "logs"), 0o700); err != nil {
		t.Fatal(err)
	}
	inOrder(t, setup("1\n"), "The new rules allow more than the ones there now:", "/out/logs/keep (it was refused)", "Overwrite it?")
	if err := os.Rename(filepath.Join(w.project, "out"), filepath.Join(w.project, "away")); err != nil {
		t.Fatal(err)
	}
	out := setup("2\n")
	inOrder(t, out, "Not compared, because a folder that fs.write names is not here", "fs.deny_write \"./out/logs/keep\"", "Overwrite it?")
	if strings.Contains(out, "allow the same") {
		t.Errorf("rules that allow more are called the same:\n%s", out)
	}
	es, err := rulefile.History(w.runs, filepath.Join(w.user, "agents", "lab.yaml"))
	if err != nil || len(es) != 1 || es[0].Direction != string(rule.Mixed) {
		t.Errorf("the change history: %+v %v, want one change that is mixed", es, err)
	}
}

// TestReplacedRulesWithoutAHistory: on a machine with no ledger root yet the old rules are kept beside the new ones, and
// the output says that the history does not have them.
func TestReplacedRulesWithoutAHistory(t *testing.T) {
	w, file, old, next, text := replaceWorld(t)
	if err := os.Rename(w.runs, w.runs+".away"); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "rules", "import", "--force", next)
	if code != identity.ExitOK || saved(t, w, "lab") != text {
		t.Fatalf("exit %d %s%s", code, out, errs)
	}
	inOrder(t, out, "✓ Imported lab", "Not in the change history", "does not exist yet", file+".bak")
	if b, err := os.ReadFile(file + ".bak"); err != nil || string(b) != old {
		t.Errorf("the old rules are not kept: %v\n%s", err, b)
	}
}

// TestRulesThatCannotBeReadAreNotReplaced: saved rules whose text could not be kept (here a file larger than rules may
// be) stay, with --force too.
func TestRulesThatCannotBeReadAreNotReplaced(t *testing.T) {
	w, file, _, next, _ := replaceWorld(t)
	theirs := "version: 0\n# " + strings.Repeat("x", agent.MaxContractSize) + "\n"
	if err := os.WriteFile(file, []byte(theirs), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := run(t, "rules", "import", "--force", next)
	if code != identity.ExitError || !strings.Contains(errs, "so its text could not be kept") {
		t.Errorf("exit %d %s%s", code, out, errs)
	}
	if saved(t, w, "lab") != theirs {
		t.Error("the rules that could not be read were replaced")
	}
}

// TestReplacedRulesThatChangedMeanwhile: rules that changed after they were compared are not replaced, and neither is
// anything written that was not compared, with a history and without one.
func TestReplacedRulesThatChangedMeanwhile(t *testing.T) {
	for _, history := range []bool{true, false} {
		w, file, _, _, text := replaceWorld(t)
		m, _, err := loadMachine(config.TrustWarn)
		if err != nil {
			t.Fatal(err)
		}
		if !history {
			if err := os.Rename(w.runs, w.runs+".away"); err != nil {
				t.Fatal(err)
			}
		}
		over, err := openReplaced(m, file)
		if err != nil {
			t.Fatal(err)
		}
		over.compare(t.Context(), m, []byte(text), w.project)
		sv := registry.Save{Places: registry.Places{User: w.user}, Name: "lab", Text: []byte(text + "# another text\n")}
		if _, _, err := saveGuideRules(t.Context(), sv, over, rulefile.Change{}); err == nil || !strings.Contains(err.Error(), "the new rules changed") {
			t.Errorf("history %v: a text that was not compared: %v", history, err)
		}
		const theirs = "version: 0\nname: lab\ncommand: [\"/bin/true\"]\n"
		if err := os.WriteFile(file, []byte(theirs), 0o600); err != nil {
			t.Fatal(err)
		}
		sv.Text = []byte(text)
		if _, _, err := saveGuideRules(t.Context(), sv, over, rulefile.Change{}); err == nil || !strings.Contains(err.Error(), "nothing was written") {
			t.Errorf("history %v: over rules that changed: %v", history, err)
		}
		if got := saved(t, w, "lab"); got != theirs {
			t.Errorf("history %v: the rules written meanwhile are gone:\n%s", history, got)
		}
	}
}

// TestComparisonLines: what is allowed less is worded as the new rules' restriction, a long list is cut with its count,
// and rules that differ in nothing the run may do say so.
func TestComparisonLines(t *testing.T) {
	many := []string{"/1", "/2", "/3", "/4", "/5", "/6", "/7", "/8"}
	for _, tc := range []struct {
		name string
		c    rule.Comparison
		want []string
	}{
		{"nothing", rule.Comparison{}, []string{"The new rules allow the same as the ones there now"}},
		{"a list where there was none", rule.Comparison{Less: []string{agentdiff.NoDestinationList}},
			[]string{"The new rules allow less than the ones there now:", "  the rules there now say net: {mode: open}, and the new ones list the destinations"}},
		{"cannot be ordered", rule.Comparison{Unordered: []string{"listeners"}}, []string{"The new rules also change what Tego cannot compare: listeners"}},
		{"many", rule.Comparison{More: many}, []string{"The new rules allow more than the ones there now:", "  /1", "  /2", "  /3", "  /4", "  /5", "  /6", "  and 2 more"}},
	} {
		if got := comparisonLines(tc.c); strings.Join(got, "\n") != strings.Join(tc.want, "\n") {
			t.Errorf("%s:\n%s\nwant\n%s", tc.name, strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
		}
	}
}
