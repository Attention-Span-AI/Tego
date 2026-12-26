// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// installerNotes runs scripts/install.sh's session_notes (cut out of the script by its first and last line, so the
// test runs the installer's own text) in a sysroot of a test's making, as an ordinary user with apt-get on PATH, and
// returns what it printed.
func installerNotes(t *testing.T, sysroot, runtimeDir, busAddress string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "scripts", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?ms)^session_notes\(\) \{.*?^\}$`).Find(raw)
	if m == nil {
		t.Fatal("scripts/install.sh has no session_notes function in the shape this test reads")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "apt-get"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("/bin/sh", "-c", string(m)+"\nsession_notes 1\n")
	cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "TEGO_TEST_SYSROOT=" + sysroot, "XDG_RUNTIME_DIR=" + runtimeDir,
		"DBUS_SESSION_BUS_ADDRESS=" + busAddress, "HOME=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("session_notes: %v\n%s", err, out)
	}
	return string(out)
}

// TestInstallerReadsTheMachineAsTegoDoes: scripts/install.sh's closing lines about the user service manager read the
// same facts as realUserBusFacts (systemd as init, the user's runtime directory, the bus socket or the address that
// names another transport, the distribution family) through shell, so a test of each one's sentences alone would not
// notice the two reading a machine differently. Over a matrix of fixture machines, the installer says nothing exactly
// where classifyUserBus finds no problem, names a login with no manager where it does, names the missing bus where
// it does on Debian or Ubuntu, and stays silent where it says it leaves a case unsaid (another distribution family) and for root, for which neither speaks.
func TestInstallerReadsTheMachineAsTegoDoes(t *testing.T) {
	const none, noManager, noBus = "silent", "no user service manager", "no message bus"
	osReleases := map[string]string{
		"debian": "ID=debian\n", "ubuntu": "ID=ubuntu\nID_LIKE=debian\n", "derivative": "ID=mint\nID_LIKE=\"ubuntu debian\"\n",
		"fedora": "ID=fedora\n", "none": "",
	}
	for _, systemd := range []bool{true, false} {
		for _, runtimeDir := range []bool{true, false} {
			for _, bus := range []string{"default-socket", "no-socket", "named-socket", "named-missing", "tcp", "abstract"} {
				for osName, osRelease := range osReleases {
					name := fmt.Sprintf("systemd=%v/runtime=%v/%s/%s", systemd, runtimeDir, bus, osName)
					t.Run(name, func(t *testing.T) {
						sys := t.TempDir()
						if systemd {
							if err := os.MkdirAll(filepath.Join(sys, "run", "systemd", "system"), 0o755); err != nil {
								t.Fatal(err)
							}
						}
						if err := os.MkdirAll(filepath.Join(sys, "etc"), 0o755); err != nil {
							t.Fatal(err)
						}
						if osRelease != "" {
							if err := os.WriteFile(filepath.Join(sys, "etc", "os-release"), []byte(osRelease), 0o644); err != nil {
								t.Fatal(err)
							}
						}
						// A short folder: a unix socket's path is at most 107 bytes, and a test's own name is longer.
						base, err := os.MkdirTemp("", "ib")
						if err != nil {
							t.Fatal(err)
						}
						t.Cleanup(func() { _ = os.RemoveAll(base) })
						dir := filepath.Join(base, "r") // the runtime directory the installer is told: a folder, or a path that is not there
						if runtimeDir {
							if err := os.Mkdir(dir, 0o700); err != nil {
								t.Fatal(err)
							}
						}
						listen := func(path string) {
							t.Helper()
							l, err := net.Listen("unix", path)
							if err != nil {
								t.Skip("no unix socket here: " + err.Error())
							}
							t.Cleanup(func() { _ = l.Close() })
						}
						address := ""
						switch bus {
						case "default-socket":
							if runtimeDir {
								listen(filepath.Join(dir, "bus"))
							}
						case "named-socket":
							p := filepath.Join(base, "n")
							listen(p)
							address = "unix:path=" + p + ",guid=x"
						case "named-missing":
							address = "unix:path=" + filepath.Join(base, "gone") + ",guid=x"
						case "tcp":
							address = "tcp:host=127.0.0.1,port=1"
						case "abstract":
							address = "unix:abstract=/tmp/dbus-x"
						}
						debian, _ := parseOSReleaseFamily(osRelease)
						f := userBusFacts{Systemd: systemd, Root: os.Geteuid() == 0, UID: os.Geteuid(), RuntimeDir: runtimeDir, Bus: busSocketExists(address, dir), Debian: debian}
						p := classifyUserBus(f)
						want := none
						switch {
						case !p.found():
						case !f.RuntimeDir:
							want = noManager
						case f.Debian:
							want = noBus
						}
						// With apt-get, the installer's other cases (a family it cannot name, no apt-get) stay unsaid.
						got := none
						switch notes := installerNotes(t, sys, dir, address); {
						case strings.Contains(notes, "has no user service manager"):
							got = noManager
						case strings.Contains(notes, "has no message bus"):
							got = noBus
						case strings.TrimSpace(notes) != "":
							t.Fatalf("the installer said something it has no case for:\n%s", notes)
						}
						if got != want {
							t.Errorf("tego reads %+v as %q, the installer as %q", f, want, got)
						}
					})
				}
			}
		}
	}
}
