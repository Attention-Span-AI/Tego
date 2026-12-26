// SPDX-License-Identifier: AGPL-3.0-only

//go:build integration && linux

package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestRootLauncherKeepsTheReceiptInTheUsersLedger is ADR 0159's debt entry "a root launcher placing receipt.json in a
// user's ledger root is owed in a guest": a root `tego run` (the shape of `sudo tego run`) whose ledger root is the
// invoking user's places the run's bound receipt as receipt.json in the run directory, owned by that user with mode
// 0600 like the rest of the run's files, says nothing of a receipt it could not keep, and `tego receipt --verify` then
// compares it with the record. TestIntegrationReceiptOfAScriptedRunAtTierLandlock (internal/cli) skips as root.
func TestRootLauncherKeepsTheReceiptInTheUsersLedger(t *testing.T) {
	needRootLauncher(t)
	uid, _, _ := agentUID(t)
	bin := tegoBPFBinary(t)
	for _, tier := range rootTiers {
		t.Run(tier, func(t *testing.T) { keepsTheReceiptInTheUsersLedger(t, bin, tier, uid) })
	}
}

// TestIntegrationLauncherKeepsTheReceiptInTheUsersLedger is the same at the tier this process gets, owned by its own
// user: the half of the test above that needs no root.
func TestIntegrationLauncherKeepsTheReceiptInTheUsersLedger(t *testing.T) {
	uid := os.Getuid()
	if u, _, ok := agentUID(t); ok {
		uid = u
	}
	keepsTheReceiptInTheUsersLedger(t, tegoBinary(t), "", uid)
}

// keepsTheReceiptInTheUsersLedger runs a scene whose ledger root is uid's, at tier (empty: unpinned), and holds the run's
// receipt.json and directory to uid's ownership.
func keepsTheReceiptInTheUsersLedger(t *testing.T, bin, tier string, uid int) {
	t.Helper()
	s := newScene(t, "30s", "", "#!/bin/sh\necho hello > out/hello\n")
	s.bin = bin
	if tier != "" {
		pinTier(t, s, tier)
		requireRootTier(t, s.tego(t, "doctor", "--require", tier), tier)
	}
	requireExactBuild(t, s)
	// The ledger root is the user's, as a user's own ~/.tego/runs is, so the launcher hands each run's files to it.
	agentOwns(t, s.f.root)

	run := s.tego(t, "run", filepath.Join(s.f.dir, "agent.yaml"), "--", "/bin/sh", "agent.sh")
	run.Dir = s.f.dir
	said, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("tego run at tier %q: %v\n%s", tier, err, said)
	}
	if strings.Contains(string(said), "the receipt was not kept") {
		t.Errorf("tego run said it could not keep the receipt:\n%s", said)
	}
	dirs := runDirs(t, s.f.root)
	if len(dirs) != 1 {
		t.Fatalf("run directories %v, want one\n%s", dirs, said)
	}
	dir := dirs[0]
	if got := s.out("hello"); got != "hello\n" {
		t.Fatalf("the agent wrote %q\n%s", got, said)
	}
	if got := runStartPayload(t, events(t, dir)).Tier; tier != "" && got != tier {
		t.Errorf("the run's tier is %q, want %q", got, tier)
	}
	path := filepath.Join(dir, "receipt.json")
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatalf("no receipt.json in the run directory: %v\n%s", err, said)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
		t.Errorf("receipt.json is owned by uid %v, want the invoking user's %d", st, uid)
	}
	if fi.Mode() != 0o600 {
		t.Errorf("receipt.json has mode %v, want -rw-------", fi.Mode())
	}
	if di, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	} else if ds, ok := di.Sys().(*syscall.Stat_t); !ok || int(ds.Uid) != uid {
		t.Errorf("the run directory is owned by uid %v, want %d", ds, uid)
	}
	if out, code := s.try(t, "receipt", filepath.Base(dir), "--verify"); code != 0 {
		t.Errorf("tego receipt --verify: exit %d\n%s", code, out)
	}
}

// requireExactBuild skips the test unless the binary names one build, a version and a commit with no "+dirty": a run of
// any other keeps no receipt (receipt.Exact), which is the binary's rule and no fault of the run. A tree with changes
// not committed builds a dirty binary, so the run that needs this test to pass commits first.
func requireExactBuild(t *testing.T, s *askReadScene) {
	t.Helper()
	out, code := s.try(t, "version", "--json")
	var v struct{ Tego, Commit string }
	if code != 0 || json.Unmarshal([]byte(out), &v) != nil {
		t.Fatalf("tego version --json: exit %d\n%s", code, out)
	}
	if v.Tego == "" || v.Tego == "none" || strings.Contains(v.Tego, "+dirty") || v.Commit == "" || v.Commit == "none" {
		t.Skipf("the binary is no exact build (version %q, commit %q: a tree with uncommitted changes builds +dirty), and tego run keeps no receipt for one", v.Tego, v.Commit)
	}
}
