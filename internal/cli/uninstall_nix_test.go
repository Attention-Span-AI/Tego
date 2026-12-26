// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// A Tego in the Nix store is removed by the configuration that put it there: tego uninstall says so, offers no
// `sudo rm` of store files or of /etc/tego (the module owns it), never says the program is already gone, and still
// removes and lists the person's own state.
func TestUninstallOfAProgramInTheNixStoreSaysTheNixWay(t *testing.T) {
	for _, tc := range []struct {
		name string
		how  nixos.Method
		want []string
	}{
		{"module", nixos.System, []string{"remove programs.tego", "sudo nixos-rebuild switch"}},
		{"home-manager", nixos.HomeManager, []string{"programs.tego from your home-manager configuration", "home-manager switch"}},
		{"nix profile", nixos.Profile, []string{"nix profile remove tego"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.env.nix = tc.how
			r.env.systemPaths = []string{"/etc/tego"}
			r.env.self = "/nix/store/abc-tego/bin/tego"
			code := r.run("n\n")
			out := r.out.String()
			if code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("%q missing:\n%s", w, out)
				}
			}
			for _, bad := range []string{"sudo rm", "already gone", "This needs sudo"} {
				if strings.Contains(out, bad) {
					t.Errorf("a Nix install is shown %q:\n%s", bad, out)
				}
			}
			// What is the person's own stays in the list, as for any install.
			for _, w := range []string{"stop the dashboard (tego-dashboard)", "Your records and contracts"} {
				if !strings.Contains(out, w) {
					t.Errorf("the person's own state is not listed (%q):\n%s", w, out)
				}
			}
		})
	}
}

func TestUninstallYesOfANixInstallStillRemovesTheUsersOwnStateAndSaysTheProgramStays(t *testing.T) {
	r := newRig(t)
	r.env.nix = nixos.Profile
	r.env.self = "/nix/store/abc-tego/bin/tego"
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if r.exists(".tego/dashboard.log") {
		t.Errorf("the dashboard log of the user stays:\n%s", out)
	}
	if !strings.Contains(out, "not fully removed") || !strings.Contains(out, "nix profile remove tego") {
		t.Errorf("the closing text must say the program is still there and how Nix removes it:\n%s", out)
	}
}

// A system unit the NixOS configuration declares is a link into the store under /etc/systemd/system: removing the link
// by hand is undone at the next switch, so the plan says to remove the option, and prints no `sudo rm` or `disable` for
// it. A unit that is a plain file (a person's own) still gets the two lines.
func TestUninstallOfADeclaredSystemUnitSaysToRemoveTheOption(t *testing.T) {
	r := newRig(t)
	sys := filepath.Join(filepath.Dir(r.home), "sys")
	store := filepath.Join(sys, "nix", "store")
	t.Cleanup(nixos.UseStoreDir(store))
	osRelease := filepath.Join(sys, "os-release")
	write(t, osRelease, "ID=nixos\n") // the option is NixOS's: on another system the link is the person's
	t.Cleanup(nixos.UseOSRelease(osRelease))
	write(t, filepath.Join(store, "h-unit-tego-declared.service", "tego-declared.service"), "[Service]\n")
	unitDir := filepath.Join(sys, "etc/systemd/system")
	write(t, filepath.Join(unitDir, "tego-own.service"), "x")
	if err := os.MkdirAll(unitDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(store, "h-unit-tego-declared.service", "tego-declared.service"), filepath.Join(unitDir, "tego-declared.service")); err != nil {
		t.Fatal(err)
	}
	r.env.systemPaths = []string{filepath.Join(unitDir, "tego*.service")}
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	for _, want := range []string{"disable --now tego-own.service", "sudo rm '" + filepath.Join(unitDir, "tego-own.service") + "'", `systemd.services."tego-declared"`, "sudo nixos-rebuild switch"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"disable --now tego-declared", "sudo rm '" + filepath.Join(unitDir, "tego-declared.service") + "'"} {
		if strings.Contains(out, bad) {
			t.Errorf("a declared unit is shown %q:\n%s", bad, out)
		}
	}
}
