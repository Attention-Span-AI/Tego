// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/internal/platform/nixos"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// declareUserUnit makes the unit name the way a Nix configuration does: the file is a link into a fixture store, and an
// instance of a template is enabled by a link in default.target.wants that leads into the store too, as each file
// home-manager writes does.
func declareUserUnit(t *testing.T, store, dir, name string) {
	t.Helper()
	file := name
	if at := strings.IndexByte(name, '@'); at >= 0 {
		file = name[:at+1] + ".service"
	}
	target := filepath.Join(store, "h-unit-"+file, file)
	write(t, target, "[Service]\n")
	if err := os.MkdirAll(filepath.Join(dir, "default.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, file)); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	if file != name {
		if err := os.Symlink(target, filepath.Join(dir, "default.target.wants", name)); err != nil {
			t.Fatal(err)
		}
	}
}

func declaredRig(t *testing.T, hm bool) (*uninstallRig, string) {
	t.Helper()
	r := newRig(t)
	sys := filepath.Join(filepath.Dir(r.home), "sys")
	store := filepath.Join(sys, "nix", "store")
	t.Cleanup(nixos.UseStoreDir(store))
	dir := filepath.Join(sys, "etc/systemd/user")
	r.env.systemUserUnitDir = dir
	if hm {
		dir = filepath.Join(r.home, ".config/systemd/user")
	}
	r.units.present["tego-agent@tegosvc.service"] = true
	declareUserUnit(t, store, dir, "tego-dashboard.service")
	declareUserUnit(t, store, dir, "tego-agent@tegosvc.service")
	r.env.yes, r.env.interactive = true, false
	return r, dir
}

// A unit the NixOS module declares comes back at the next login or switch: it is stopped, never "removed", and nothing is
// disabled (the link is read-only and the configuration's).
func TestUninstallStopsAUnitTheNixOSModuleDeclaresAndSaysItComesBack(t *testing.T) {
	r, _ := declaredRig(t, false)
	r.env.stopAgents = true
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	for _, c := range []string{"stop tego-dashboard.service", "stop tego-agent@tegosvc.service"} {
		if !r.units.called(c) {
			t.Errorf("%q was not called: %v", c, r.units.calls)
		}
	}
	if r.units.called("disable tego-agent@tegosvc") || r.units.called("disable tego-dashboard") {
		t.Errorf("a declared unit was disabled: %v", r.units.calls)
	}
	for _, want := range []string{"Stopped tego-agent@tegosvc", "comes back at your next login or switch", "programs.tego.agents.instances", "programs.tego.dashboard.enable", "not fully removed"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Stopped and removed tego-agent@tegosvc") {
		t.Errorf("a declared unit is said to be removed:\n%s", out)
	}
}

// home-manager's units sit in ~/.config/systemd/user as links into the store. --everything stops its dashboard (it ran
// over a deleted ~/.tego), leaves its links, and says home-manager's next activation brings back what it wrote.
func TestUninstallEverythingForAHomeManagerUserStopsTheDashboardAndKeepsItsLinks(t *testing.T) {
	r, dir := declaredRig(t, true)
	r.env.nix = nixos.HomeManager
	r.env.everything = true
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if !r.units.called("stop tego-dashboard.service") {
		t.Errorf("the dashboard was left running over the deleted records: %v\n%s", r.units.calls, out)
	}
	if r.units.called("disable") {
		t.Errorf("home-manager's links were disabled away: %v", r.units.calls)
	}
	for _, n := range []string{"tego-dashboard.service", "default.target.wants/tego-agent@tegosvc.service"} {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			t.Errorf("home-manager's %s was removed: %v", n, err)
		}
	}
	for _, want := range []string{"home-manager", "next activation", "programs.tego.agents"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

// A person whose only Tego is in a Nix profile, with no record yet, is told how to remove it; nix run (nothing persists)
// still has nothing to remove.
func TestUninstallOfANixProfileWithNothingElseNamesTheProfileCommand(t *testing.T) {
	for _, tc := range []struct {
		how  nixos.Method
		want string
		not  string
	}{
		{nixos.Profile, "nix profile remove tego", "Nothing of Tego is installed"},
		{nixos.System, "sudo nixos-rebuild switch", "Nothing of Tego is installed"},
		{nixos.Unknown, "Nothing of Tego is installed", "nix profile remove"},
	} {
		r := newRig(t)
		r.units.present = map[string]bool{}
		for _, rel := range []string{".local/bin/tego", ".local/bin/tego-control", ".tego", ".config/tego", ".bashrc"} {
			if err := os.RemoveAll(r.path(rel)); err != nil {
				t.Fatal(err)
			}
		}
		r.env.nix, r.env.self = tc.how, "/nix/store/abc-tego/bin/tego"
		r.env.yes, r.env.interactive = true, false
		if code := r.run(""); code != identity.ExitOK {
			t.Fatalf("%v: exit %d\n%s", tc.how, code, r.out)
		}
		out := r.out.String()
		if !strings.Contains(out, tc.want) || (tc.not != "" && strings.Contains(out, tc.not)) {
			t.Errorf("%v: want %q and not %q:\n%s", tc.how, tc.want, tc.not, out)
		}
	}
}

// The "Still here" block names the programs the services run where they are: ~/.local/bin/tego when it is there, not
// when the Tego is the Nix store's.
func TestStillHereDoesNotNameAProgramThatIsNotThere(t *testing.T) {
	r := newRig(t)
	for _, rel := range []string{".local/bin/tego", ".local/bin/tego-control"} {
		if err := os.Remove(r.path(rel)); err != nil {
			t.Fatal(err)
		}
	}
	r.units.present["tego-agent@x.service"] = true
	r.env.nix, r.env.self = nixos.System, "/nix/store/abc-tego/bin/tego"
	r.env.yes, r.env.interactive = true, false
	if code := r.run(""); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	out := r.out.String()
	if strings.Contains(out, "~/.local/bin/tego") {
		t.Errorf("a file that does not exist is named:\n%s", out)
	}
	if !strings.Contains(out, "tego-agent@x") || !strings.Contains(out, "Nix store") {
		t.Errorf("the services and the store programs are not named:\n%s", out)
	}
}

// A link the person made in ~/.config/systemd/user (one that enables the NixOS module's template by hand) is not
// home-manager's: home-manager's own links lead straight into the store, a hand-made one leads to /etc/systemd/user.
func TestAHandMadeLinkIsNotCalledHomeManagers(t *testing.T) {
	r, sysDir := declaredRig(t, false)
	wants := filepath.Join(r.home, ".config/systemd/user/default.target.wants")
	if err := os.MkdirAll(wants, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(sysDir, "tego-agent@.service"), filepath.Join(wants, "tego-agent@mine.service")); err != nil {
		t.Fatal(err)
	}
	if who := r.env.declaredUserUnit("tego-agent@mine.service"); who == homeManagerName {
		t.Errorf("a hand-made link is said to be declared by %s", who)
	}
	hm, hmDir := declaredRig(t, true)
	if who := hm.env.declaredUserUnit("tego-agent@tegosvc.service"); who != homeManagerName {
		t.Errorf("home-manager's own enabling link (in %s) is said to be declared by %q", hmDir, who)
	}
}

// A system unit that links into the store is a NixOS option's only on NixOS: on another system with Nix the person
// linked it by hand, and is not told to edit an option they do not have.
func TestDeclaredUnitOptionOnlyOnNixOS(t *testing.T) {
	root := t.TempDir()
	store := filepath.Join(root, "nix", "store")
	t.Cleanup(nixos.UseStoreDir(store))
	target := filepath.Join(store, "h-unit", "tego-gc.service")
	write(t, target, "[Service]\n")
	link := filepath.Join(root, "etc", "systemd", "system", "tego-gc.service")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"nixos": `systemd.services."tego-gc"`, "debian": ""} {
		f := filepath.Join(t.TempDir(), "os-release")
		write(t, f, "ID="+id+"\n")
		restore := nixos.UseOSRelease(f)
		if got := declaredUnitOption(link); got != want {
			t.Errorf("%s: declaredUnitOption = %q, want %q", id, got, want)
		}
		restore()
	}
}

// --everything with --stop-agents: the session an agent service runs is ended by stopping the service, so the check
// for running sessions that guards the records' deletion does not refuse for it. The unit a configuration declares is
// stopped like one of Tego's own, and only stopped.
func TestUninstallEverythingStopsARunningAgentServiceBeforeItChecksForSessions(t *testing.T) {
	for _, declared := range []bool{false, true} {
		r := newRig(t)
		if declared {
			r, _ = declaredRig(t, false)
		} else {
			r.units.present["tego-agent@tegosvc.service"] = true
			r.env.yes, r.env.interactive = true, false
		}
		r.env.everything = true
		r.env.liveRuns = func(context.Context) (int, error) {
			if r.units.present["tego-agent@tegosvc.service"] {
				return 1, nil // the service's own session runs until the service is stopped
			}
			return 0, nil
		}
		if code := r.run(""); code != identity.ExitOK {
			t.Fatalf("declared=%v: exit %d\n%s", declared, code, r.out)
		}
		out := r.out.String()
		if strings.Contains(out, "still running") || r.exists(".tego") || r.units.called("disable tego-agent@tegosvc") && declared {
			t.Errorf("declared=%v: the refusal stood, or the records stayed:\n%s", declared, out)
		}
	}
}

// The NixOS module's agent instance has no unit file: a drop-in folder (a link into the store) and a link in
// default.target.wants that points at a file that does not exist. It is still the configuration's.
func TestUninstallKnowsAnAgentInstanceThatIsOnlyADropIn(t *testing.T) {
	r := newRig(t)
	sys := filepath.Join(filepath.Dir(r.home), "sys")
	store := filepath.Join(sys, "nix", "store")
	t.Cleanup(nixos.UseStoreDir(store))
	dir := filepath.Join(sys, "etc/systemd/user")
	r.env.systemUserUnitDir = dir
	write(t, filepath.Join(store, "unit-tego-agent@tegosvc.service", "tego-agent@tegosvc.service.d", "overrides.conf"), "[Service]\n")
	if err := os.MkdirAll(filepath.Join(dir, "default.target.wants"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(store, "unit-tego-agent@tegosvc.service", "tego-agent@tegosvc.service.d"), filepath.Join(dir, "tego-agent@tegosvc.service.d")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../tego-agent@tegosvc.service", filepath.Join(dir, "default.target.wants", "tego-agent@tegosvc.service")); err != nil {
		t.Fatal(err)
	}
	if who := r.env.declaredUserUnit("tego-agent@tegosvc.service"); who != nixosName {
		t.Fatalf("declaredUserUnit = %q, want %q", who, nixosName)
	}
}
