// SPDX-License-Identifier: AGPL-3.0-only

package nixos

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIsText(t *testing.T) {
	for in, want := range map[string]bool{
		"NAME=NixOS\nID=nixos\nVERSION_ID=26.11\n": true,
		"ID=\"nixos\"\n":              true,
		"ID='NixOS'\n":                true,
		"  ID=nixos  \n":              true,
		"ID=ubuntu\nID_LIKE=debian\n": false,
		"ID=nixos-like\n":             false,
		"ID=notnixos\n":               false,
		"NAME=nixos\n":                false,
		"ID_LIKE=nixos\n":             false,
		"":                            false,
		"ID=debian\nPRETTY_NAME=\"a ID=nixos box\"\n": false,
	} {
		if got := IsText(in); got != want {
			t.Errorf("IsText(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsReadsTheFileAndOrChooses(t *testing.T) {
	dir := t.TempDir()
	nix := filepath.Join(dir, "nixos")
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(nix, []byte("ID=nixos\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("ID=debian\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{nix: true, other: false, filepath.Join(dir, "absent"): false} {
		restore := UseOSRelease(path)
		got, chosen := Is(), Or("host", "nix")
		restore()
		if got != want || (chosen == "nix") != want {
			t.Errorf("%s: Is %v, Or %q, want %v", filepath.Base(path), got, chosen, want)
		}
	}
}

// UserManagerDelegates reads user@.service and its drop-ins as systemd accumulates Delegate=: lists add, an empty value
// resets, yes is every controller, and the packaged unit of stock NixOS (pids memory cpu) already holds cpu.
func TestUserManagerDelegates(t *testing.T) {
	write := func(dir, rel, text string) {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		unit, drop string
		cpu, mem   bool
	}{
		"stock NixOS":             {"[Service]\nDelegate=pids memory cpu\n", "", true, true},
		"a plain list":            {"[Service]\nDelegate=pids memory\n", "", false, true},
		"the list reset":          {"[Service]\nDelegate=pids memory cpu\n", "[Service]\nDelegate=\nDelegate=pids memory\n", false, true},
		"a drop-in adds":          {"[Service]\nDelegate=pids memory\n", "[Service]\nDelegate=cpu\n", true, true},
		"yes":                     {"[Service]\nDelegate=yes\n", "", true, true},
		"no unit":                 {"", "", false, false},
		"not a Delegate line":     {"[Service]\nExecStart=/bin/true # Delegate=cpu\n", "", false, false},
		"turned off by a drop-in": {"[Service]\nDelegate=pids memory cpu\n", "[Service]\nDelegate=no\n", false, false},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.unit != "" {
				write(dir, "user@.service", tc.unit)
			}
			if tc.drop != "" {
				write(dir, "user@.service.d/override.conf", tc.drop)
			}
			t.Cleanup(UseSystemUnitDir(dir))
			if got := UserManagerDelegates("cpu"); got != tc.cpu {
				t.Errorf("cpu = %v, want %v", got, tc.cpu)
			}
			if got := UserManagerDelegates("memory"); got != tc.mem {
				t.Errorf("memory = %v, want %v", got, tc.mem)
			}
		})
	}
}

// The module (nix/module.nix) loads tcp_diag and unix_diag, and the doctor's lines that tell a person to keep the
// modules name the same ones: a line without unix_diag leaves a reboot with the unix sockets refused again.
func TestDiagModuleLinesNameEveryModuleTheModuleLoads(t *testing.T) {
	for name, line := range map[string]string{"TCPDiagFix": TCPDiagFix, "DiagModulesHow": DiagModulesHow, "UnixDiagHow": UnixDiagHow} {
		for _, mod := range []string{"tcp_diag", "inet_diag", "unix_diag"} {
			if !strings.Contains(line, `"`+mod+`"`) {
				t.Errorf("%s does not list %s: %s", name, mod, line)
			}
		}
	}
	if !strings.Contains(UnixDiagHow, "modprobe unix_diag") {
		t.Errorf("UnixDiagHow does not say to load unix_diag now: %s", UnixDiagHow)
	}
}

// ConfigHow adds the NixOS form of "edit /etc/tego/config.yaml": the option of the module that owns the file, and the
// switch that applies it. It is empty everywhere else, so the advice of another system is the words it always had.
func TestConfigHow(t *testing.T) {
	dir := t.TempDir()
	for id, want := range map[string]bool{"nixos": true, "debian": false} {
		f := filepath.Join(dir, id)
		if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		restore := UseOSRelease(f)
		got := ConfigHow("bpf.ring_budget")
		restore()
		if want {
			for _, w := range []string{"programs.tego.settings.bpf.ring_budget", "sudo nixos-rebuild switch", "/etc/tego/config.yaml"} {
				if !strings.Contains(got, w) {
					t.Errorf("on %s: %q lacks %q", id, got, w)
				}
			}
		} else if got != "" {
			t.Errorf("on %s: %q, want none", id, got)
		}
	}
}

// SysctlHow says how to declare a setting that `sysctl -w` loses at the next boot; it is empty off NixOS.
func TestSysctlHow(t *testing.T) {
	dir := t.TempDir()
	for id, want := range map[string]bool{"nixos": true, "debian": false} {
		f := filepath.Join(dir, id)
		if err := os.WriteFile(f, []byte("ID="+id+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		restore := UseOSRelease(f)
		got := SysctlHow("vm.memfd_noexec", "0")
		restore()
		if want {
			for _, w := range []string{`boot.kernel.sysctl."vm.memfd_noexec" = 0;`, "sudo nixos-rebuild switch"} {
				if !strings.Contains(got, w) {
					t.Errorf("on %s: %q lacks %q", id, got, w)
				}
			}
		} else if got != "" {
			t.Errorf("on %s: %q, want none", id, got)
		}
	}
}

// NixLDActive follows the loader link: nix-ld's program is the one that lets a vendor's binary start, and the stub that
// stock NixOS leaves at that path (or no link at all) is not.
func TestNixLDActive(t *testing.T) {
	dir := t.TempDir()
	link := func(name, target string) string {
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
		l := filepath.Join(dir, name)
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
		return l
	}
	for name, tc := range map[string]struct {
		path string
		want bool
	}{
		"nix-ld":          {link("a", filepath.Join(dir, "store", "h-nix-ld-2.0", "libexec", "nix-ld")), true},
		"the stub":        {link("b", filepath.Join(dir, "store", "h-stub-ld", "bin", "stub-ld")), false},
		"no link at all":  {filepath.Join(dir, "absent"), false},
		"a plain program": {link("c", filepath.Join(dir, "store", "h-glibc", "lib", "ld-linux-x86-64.so.2")), false},
	} {
		restore := UseLoaderLink(tc.path)
		got := NixLDActive()
		restore()
		if got != tc.want {
			t.Errorf("%s: NixLDActive = %v, want %v", name, got, tc.want)
		}
	}
	restore := UseLoaderLink("")
	defer restore()
	if !NixLDActive() {
		t.Error("a machine whose loader path is not known was called broken")
	}
}
