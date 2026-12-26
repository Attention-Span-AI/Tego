// SPDX-License-Identifier: AGPL-3.0-only

package doctor

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// activeLSMList is the list a golden of a boot without bpf quotes in its LSM-mode line.
var activeLSMList = regexp.MustCompile(`active LSM list \(([^)]*)\)`)

// goldenNotComparable says why a guest golden cannot be held against this box's plane probe, "" when it can: the
// golden of a boot without bpf quotes the active LSM list of the guest that made it, so on a box whose list differs
// (another distribution's kernel, a different LSM stack) the two differ by what the box is and no plane answer
// is wrong. The probe's own assertions (every mode that passed answered every known cell, the selection follows the
// boot) hold on any box; only the byte-for-byte comparison is the guest's.
func goldenNotComparable(golden string, modules []string) string {
	m := activeLSMList.FindStringSubmatch(golden)
	if m == nil {
		return ""
	}
	if here := strings.Join(modules, ","); here != m[1] {
		return "this box's active LSM list is (" + here + "), the golden was made on a boot whose list was (" + m[1] + ")"
	}
	return ""
}

// TestGoldenNotComparableReadsTheLSMListOfTheGuestBoot: the default boot's golden is held to the box only where the
// box's LSM list is the golden's; the lsm= boot's golden, which quotes no list, is held to every guest-kernel box.
func TestGoldenNotComparableReadsTheLSMListOfTheGuestBoot(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	def, lsm := read("plane-guest-default.golden"), read("plane-guest-lsm.golden")
	guest := []string{"lockdown", "capability", "landlock", "yama", "apparmor", "ima", "evm"}
	if why := goldenNotComparable(def, guest); why != "" {
		t.Errorf("the default boot's golden is not comparable on the guest's own list: %s", why)
	}
	other := append(append([]string{}, guest...), "selinux")
	if why := goldenNotComparable(def, other); !strings.Contains(why, "selinux") || !strings.Contains(why, "lockdown,capability,landlock,yama,apparmor,ima,evm") {
		t.Errorf("a box with another LSM list: %q, want the two lists named", why)
	}
	if why := goldenNotComparable(lsm, other); why != "" {
		t.Errorf("the lsm= boot's golden quotes no list and is comparable anywhere: %s", why)
	}
}
