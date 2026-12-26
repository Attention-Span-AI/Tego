// SPDX-License-Identifier: AGPL-3.0-only

package config

import (
	"strings"
	"testing"
)

// The machine config delivered as a link into the Nix store fails the placement check; the fix says what NixOS does.
func TestUntrustedStoreLinkFixNamesTheNixOSOption(t *testing.T) {
	store := &UntrustedError{Path: "/nix/store", Owner: 0, Mode: 0o775, Reason: "system layer placement is group or other writable", system: true}
	for _, want := range []string{`environment.etc."tego/config.yaml".mode = "0644"`, "link into the Nix store", "nixos-rebuild switch"} {
		if !strings.Contains(store.Fix(), want) {
			t.Errorf("fix lacks %q: %s", want, store.Fix())
		}
	}
	other := &UntrustedError{Path: "/etc", Owner: 0, Mode: 0o777, Reason: "system layer placement is group or other writable", system: true}
	if strings.Contains(other.Fix(), "Nix") {
		t.Errorf("a path outside the store got the NixOS text: %s", other.Fix())
	}
}
