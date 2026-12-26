// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// TestAnUnknownSessionNameIsToldSo: a name of a session's shape that no session has is answered as a name, by every
// command that takes one, and not as a mistyped run id.
func TestAnUnknownSessionNameIsToldSo(t *testing.T) {
	gcRoot(t)
	t.Chdir(t.TempDir())
	const want = `no session is named "shop-7f3a"; tego session list shows the names [usage]`
	for _, args := range [][]string{
		{"session", "stop", "shop-7f3a"},
		{"session", "pause", "shop-7f3a"},
		{"session", "resume", "shop-7f3a"},
		{"session", "show", "shop-7f3a"},
		{"receipt", "shop-7f3a"},
		{"events", "shop-7f3a"},
		{"status", "shop-7f3a"},
		{"approve", "shop-7f3a", "q-0123456789abcdef0123456789abcdef"},
		{"ask", "forget", "shop-7f3a", "q-0123456789abcdef0123456789abcdef"},
	} {
		code, out, errs := run(t, args...)
		if code != identity.ExitUsage || out != "" || !strings.Contains(errs, want) {
			t.Errorf("%v: exit %d out %q err %q, want %q", args, code, out, errs, want)
		}
	}
	// A file of the name is what was meant, and keeps the words of a path that is no run.
	if err := os.WriteFile("shop-7f3a", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, "events", "shop-7f3a"); code != identity.ExitUsage || !strings.Contains(errs, `"shop-7f3a" is not a run id or a run directory`) {
		t.Errorf("a file of the name: exit %d err %q", code, errs)
	}
}

// TestANameTwoSessionsHaveListsBoth: the two ids are what tells them apart.
func TestANameTwoSessionsHaveListsBoth(t *testing.T) {
	root := gcRoot(t)
	const a = identity.RunID("r-519c2703-0dmw7w54wuixg-naabcd")
	const b = identity.RunID("r-519c2703-0dmw7w54wuixh-naabcd")
	endedRunNamed(t, root, a, "helper")
	endedRunNamed(t, root, b, "helper")
	for _, args := range [][]string{{"session", "show", "helper-abcd"}, {"status", "helper-abcd"}} {
		code, _, errs := run(t, args...)
		if code != identity.ExitUsage || !strings.Contains(errs, `"helper-abcd" names more than one run`) ||
			!strings.Contains(errs, string(a)) || !strings.Contains(errs, string(b)) || strings.Contains(errs, "no session") {
			t.Errorf("%v: exit %d err %q", args, code, errs)
		}
	}
}
