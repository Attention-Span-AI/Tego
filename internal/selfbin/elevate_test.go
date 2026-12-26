// SPDX-License-Identifier: AGPL-3.0-only

package selfbin

import (
	"strings"
	"testing"
)

// The command and its refusal name the tool the person used: doas where doas ran it, sudo otherwise.
func TestElevateNamesTheToolThePersonUsed(t *testing.T) {
	ok := func() (string, string) { return "/opt/tego", "" }
	if got, why := Elevate("run", false, ok); got != "sudo /opt/tego run" || why != "" {
		t.Errorf("sudo: %q %q", got, why)
	}
	if got, why := Elevate("run", true, ok); got != "doas /opt/tego run" || why != "" {
		t.Errorf("doas: %q %q", got, why)
	}
	untrusted := func() (string, string) { return "", Untrusted }
	if _, why := Elevate("run", true, untrusted); !strings.Contains(why, "type doas,") || strings.Contains(why, "type sudo") {
		t.Errorf("doas refusal: %q", why)
	}
	if _, why := Elevate("run", false, untrusted); why != Untrusted {
		t.Errorf("sudo refusal changed: %q", why)
	}
}
