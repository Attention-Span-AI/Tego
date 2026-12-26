// SPDX-License-Identifier: AGPL-3.0-only

package backend

import "fmt"

// ForTeams is the product that has what the edition without tiers cgroup and bpflsm leaves out. A remedy names it and no
// older release: those are outdated, and no longer offered.
const ForTeams = "Tego for teams"

// RebuildAdvice says how to make a binary with tiers cgroup and bpflsm from this source tree. It is "" in a tree
// without their kernel programs: rebuild.go sets it, and that file leaves with them.
var RebuildAdvice string

// RootLevelsHere reports whether this source tree is an edition with tiers cgroup and bpflsm. Whether one binary carries
// them is its build's to say (internal/runtime/enforce.Buildable).
func RootLevelsHere() bool { return RebuildAdvice != "" }

// NotBuiltFix is what a person whose rules ask for tier cgroup or bpflsm can do when this binary has neither. One
// condition has one remedy, so compile, run, doctor and the tier's own refusal all give this text.
func NotBuiltFix() string {
	if RootLevelsHere() {
		return RebuildAdvice
	}
	return fmt.Sprintf("set tier: landlock, then read what tego rules check says that %s cannot hold; %s and %s are now part of %s",
		LevelName(TierLandlock), LevelName(TierCgroup), LevelName(TierBPFLSM), ForTeams)
}

// NotBuiltWhy is the reason to print beside that remedy.
func NotBuiltWhy() string {
	if RootLevelsHere() {
		return "it loads the embedded BPF objects, and this build has none (built without -tags tegobpf)"
	}
	return fmt.Sprintf("%s and %s are not in this edition of Tego, which runs rules at %s", LevelName(TierCgroup),
		LevelName(TierBPFLSM), LevelName(TierLandlock))
}
