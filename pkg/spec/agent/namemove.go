// SPDX-License-Identifier: AGPL-3.0-only

package agent

import (
	"path"
	"strings"
)

// NameMoveArm is which of the three ways ADR 0043 D5 refuses a directory rename one refused rename broke. The record's
// refusal holds the old and the new place (a receipt's "old -> new") and the rule names the scope the old place was
// covered in, so the arm is read from them: the kernel's refusal does not carry it.
type NameMoveArm int

const (
	NameMoveUnknown   NameMoveArm = iota
	NameMoveTakesName             // the folder was renamed to a dependency-folder name (target, node_modules, ...)
	NameMoveBeneath               // the folder was moved beneath a dependency folder (vendor/app)
	NameMoveLeaves                // the folder was moved out of the folders the built-in rule covers
)

const (
	envRulePrefix = "fs.deny_read["
	envRuleSuffix = "/**/.env]"
)

// NameMoveArmOf is the arm a refused rename of from to to broke under rule: NameMoveLeaves when to is outside the scope the
// built-in .env rule (fs.deny_read[<scope>/**/.env]) names, NameMoveBeneath when a folder on the way to it is a dependency
// folder, NameMoveTakesName when its own name is one, NameMoveUnknown when none holds (a file's rename, a rule that names
// no scope with from outside it). A rule whose scope cannot be read leaves the scope out of the question: the arms by
// name still hold, and none leaves.
func NameMoveArmOf(rule, from, to string) NameMoveArm {
	if !path.IsAbs(from) || !path.IsAbs(to) {
		return NameMoveUnknown
	}
	rel := path.Clean(to)
	if scope, ok := envRuleScope(rule); ok {
		if from != scope && !strings.HasPrefix(path.Clean(from), strings.TrimSuffix(scope, "/")+"/") {
			return NameMoveUnknown
		}
		var inside bool
		if rel, inside = strings.CutPrefix(rel, strings.TrimSuffix(scope, "/")+"/"); !inside {
			return NameMoveLeaves
		}
	}
	names := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	for _, n := range names[:len(names)-1] {
		if IsEnvSkipDir(n) {
			return NameMoveBeneath
		}
	}
	if IsEnvSkipDir(names[len(names)-1]) {
		return NameMoveTakesName
	}
	return NameMoveUnknown
}

// envRuleScope is the scope of a built-in .env rule's name, fs.deny_read[<scope>/**/.env].
func envRuleScope(rule string) (string, bool) {
	scope, ok := strings.CutPrefix(rule, envRulePrefix)
	if ok {
		scope, ok = strings.CutSuffix(scope, envRuleSuffix)
	}
	return scope, ok && path.IsAbs(scope)
}
