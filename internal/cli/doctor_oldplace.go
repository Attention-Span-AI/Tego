// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
)

// oldContractPlace is the sentence for a person who has a contract in ~/.tego/agents: a run refuses it there, because
// ~/.tego holds Tego's own files and is read-denied to every run, so a service made for that contract never starts. ""
// when the folder holds no contract. The one place for a contract is ~/.config/tego/agents.
func oldContractPlace(home string) string {
	entries, err := os.ReadDir(filepath.Join(home, ".tego", "agents"))
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.Type().IsRegular() && strings.HasSuffix(e.Name(), ".yaml") {
			return "a contract in ~/.tego/agents is not used: a run refuses a contract inside ~/.tego; move it to ~/.config/tego/agents/" + e.Name()
		}
	}
	return ""
}
