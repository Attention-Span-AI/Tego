// SPDX-License-Identifier: AGPL-3.0-only

package runtime

import "testing"

// TestHookRuleWords: the warning about a hook the rules do not admit names the rule, or says that no rule allows it
// where the record's word is "unmatched", which is no rule's name.
func TestHookRuleWords(t *testing.T) {
	for rule, want := range map[string]string{
		"unmatched":       "no rule allows it",
		"exec.deny[tego]": "rule exec.deny[tego]",
	} {
		if got := (HookDecision{Rule: rule}).RuleWords(); got != want {
			t.Errorf("rule %s reads %q, want %q", rule, got, want)
		}
	}
}
