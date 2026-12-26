// SPDX-License-Identifier: AGPL-3.0-only

package rules

import (
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/check/rule"
	"github.com/attention-span-ai/tego/pkg/spec/agentdiff"
)

func TestCompiledDirectionOfUnorderedFamiliesIsMixed(t *testing.T) {
	rows := []agentdiff.Result{{Family: "filesystem", Direction: agentdiff.Narrowed}, {Family: "listeners", Direction: agentdiff.CannotClassify}}
	if d, why := rule.CompiledDirection(rows); d != rule.Mixed || !strings.Contains(why, "listeners changed and cannot be ordered") {
		t.Fatalf("%s: %s", d, why)
	}
	if d := sentenceDirection(rows, "fs.write"); d != rule.Mixed {
		t.Fatalf("a sentence is never narrowing beside a family that cannot be ordered: %s", d)
	}
	if d := sentenceDirection(rows[:1], "fs.write"); d != rule.Narrows {
		t.Fatalf("the filesystem sentence takes the filesystem's rows: %s", d)
	}
	if d := sentenceDirection(rows, "not.a.list"); d != rule.Mixed {
		t.Fatalf("an unknown list is never narrowing: %s", d)
	}
}

// A sentence about a deny or ask entry takes the command families' direction, as one about an allow entry does.
func TestACommandListSentenceTakesTheCommandFamilies(t *testing.T) {
	rows := []agentdiff.Result{{Family: "programs", Direction: agentdiff.Unchanged}, {Family: "program arguments", Direction: agentdiff.Narrowed}}
	for _, key := range []string{"exec.allow", "exec.deny", "exec.ask"} {
		if d := sentenceDirection(rows, key); d != rule.Narrows {
			t.Errorf("%s: %s, want %s", key, d, rule.Narrows)
		}
		widened := []agentdiff.Result{rows[0], {Family: "program arguments", Direction: agentdiff.Widened}}
		if d := sentenceDirection(widened, key); d != rule.Widens {
			t.Errorf("%s widened: %s, want %s", key, d, rule.Widens)
		}
	}
}
