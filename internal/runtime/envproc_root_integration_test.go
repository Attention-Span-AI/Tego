// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"syscall"
	"testing"
)

// TestRootRunCannotReadOtherProcessesEnviron (GAPS A21, ADR 0067 D5) is the root tiers' row of
// TestIntegrationRunCannotReadOtherProcessesEnviron: at cgroup and bpflsm the launcher is root and the agent is
// dropped to the invoking user, whose other processes outside the run are the ones a credential in the shell lives in.
func TestRootRunCannotReadOtherProcessesEnviron(t *testing.T) {
	needRootLauncher(t)
	uid, gid, _ := agentUID(t)
	for _, tier := range rootTiers {
		for _, reads := range envProcReads {
			t.Run(tier+"/"+reads.recorded, func(t *testing.T) {
				s := rootSceneFor(t, tier)(t, func(string) string { return reads.fs }, "", envProcScript, "cp")
				envProcRow(t, s, tier, reads.recorded, &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)})
			})
		}
	}
}
