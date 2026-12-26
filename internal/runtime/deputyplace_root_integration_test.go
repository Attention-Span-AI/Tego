// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import "testing"

// The deputy's placement at the root tiers (ADR 0161): the same runs as tier landlock's, launched by root at tier
// cgroup and at tier bpflsm, where the plane decides the deputy's opens from its own leaf.

// rootSceneFor is the scene factory of one root tier: the tegobpf build of the binary and the contract pinned to tier.
func rootSceneFor(t *testing.T, tier string) func(t *testing.T, fsExtra func(string) string, topExtra, script string, tools ...string) *askReadScene {
	t.Helper()
	needRootLauncher(t)
	bin := tegoBPFBinary(t)
	return func(t *testing.T, fsExtra func(string) string, topExtra, script string, tools ...string) *askReadScene {
		t.Helper()
		s := pauseSceneTools(t, fsExtra, topExtra, script, tools...)
		s.bin = bin
		pinTier(t, s, tier)
		requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)
		return s
	}
}

// needRootTier skips t where this machine offers no tier (requireRootTier). A test with several cases a tier asks it
// before them, so the skip has one name for test/vm/root-skips.txt to list.
func needRootTier(t *testing.T, tier string) {
	t.Helper()
	rootSceneFor(t, tier)(t, func(string) string { return "" }, "", "#!/bin/sh\n")
}

func TestRootDeputyPlacement(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { placementStarts200(t, rootSceneFor(t, tier)) })
	}
}

func TestRootDeputyPinSurvivesTheMove(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { deputyPinSurvives(t, rootSceneFor(t, tier)) })
	}
}

func TestRootDeputyMoveFailure(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { deputyMoveFailure(t, rootSceneFor(t, tier)) })
	}
}

func TestRootAgentCannotStopTheDeputy(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { agentCannotStopTheDeputy(t, rootSceneFor(t, tier)) })
	}
}

// TestRootRecordShape is the same check at the root tiers, where the kernel's own recorder writes the lines whose cgroup
// field would be a leaf's id.
func TestRootRecordShape(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { recordShape(t, rootSceneFor(t, tier), tier) })
	}
}

func TestRootStoppedDeputyDoesNotHoldTheRunsEnd(t *testing.T) {
	needRootLauncher(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { stoppedDeputyEnds(t, rootSceneFor(t, tier)) })
	}
}
