// SPDX-License-Identifier: AGPL-3.0-only

package offlinecompile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestOfflineOptionsAreOnlyBuiltHere holds the one definition to one place: nextrun (the rule write paths' compile) and
// contracts (the catalog's) each spelled agent.Offline() and their own list of options beside it, and a fact one learned
// (a runtime base, a clock, the tier) the other did not. Either package that asks for an offline compile calls Options.
func TestOfflineOptionsAreOnlyBuiltHere(t *testing.T) {
	for _, dir := range []string{"../nextrun", "../contracts"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no sources under %s: %v", dir, err)
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			for i, line := range strings.Split(string(b), "\n") {
				if strings.Contains(line, "agent.Offline()") && !strings.HasPrefix(strings.TrimSpace(line), "//") {
					t.Errorf("%s:%d builds its own offline options; use offlinecompile.Options", f, i+1)
				}
			}
		}
	}
}
