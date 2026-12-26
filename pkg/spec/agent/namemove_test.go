// SPDX-License-Identifier: AGPL-3.0-only

package agent

import "testing"

// NameMoveArmOf reads the arm from both ends and the rule's scope, and nothing it cannot read.
func TestNameMoveArmOf(t *testing.T) {
	const ws = "/work/project"
	rule := "fs.deny_read[" + ws + "/**/.env]"
	for _, c := range []struct {
		rule, from, to string
		want           NameMoveArm
	}{
		{rule, ws + "/x", ws + "/target", NameMoveTakesName},
		{rule, ws + "/x", ws + "/a/node_modules", NameMoveTakesName},
		{rule, ws + "/x", ws + "/vendor/x", NameMoveBeneath},
		{rule, ws + "/x", ws + "/node_modules/a/b", NameMoveBeneath},
		{rule, ws + "/x", ws + "/node_modules/target", NameMoveBeneath},
		{rule, ws + "/x", "/tmp/x", NameMoveLeaves},
		{rule, ws + "/x", ws + "-other/x", NameMoveLeaves},
		{rule, ws + "/x", ws + "/y", NameMoveUnknown},
		{rule, "/elsewhere/x", ws + "/target", NameMoveUnknown}, // the old place was not covered
		{rule, ws + "/x", "relative", NameMoveUnknown},
		{"fs.write[" + ws + "]", ws + "/x", ws + "/target", NameMoveTakesName}, // no scope: by name alone
		{"fs.deny_read[.env]", "/p/x", "/p/vendor/x", NameMoveBeneath},
		{"fs.deny_read[.env]", "/p/x", "/tmp/x", NameMoveUnknown}, // no scope: nothing leaves it
	} {
		if got := NameMoveArmOf(c.rule, c.from, c.to); got != c.want {
			t.Errorf("NameMoveArmOf(%q, %q, %q) = %d, want %d", c.rule, c.from, c.to, got, c.want)
		}
	}
}
