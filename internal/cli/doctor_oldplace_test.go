// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"path/filepath"
	"strings"
	"testing"
)

// A contract left in ~/.tego/agents is named, with the one place that works; the folder's own state file is not a contract.
func TestDoctorNamesTheOnePlaceForAContractOfTheOldPlace(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, ".tego", "agents", "discoveries.json"), "{}")
	if got := oldContractPlace(home); got != "" {
		t.Fatalf("a state file counted as a contract: %q", got)
	}
	write(t, filepath.Join(home, ".tego", "agents", "tegosvc.yaml"), "name: tegosvc\n")
	got := oldContractPlace(home)
	if !strings.Contains(got, "~/.config/tego/agents/tegosvc.yaml") || !strings.Contains(got, "~/.tego") {
		t.Fatalf("sentence %q", got)
	}
}
