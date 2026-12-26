// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

func TestSetupHostCompatibility(t *testing.T) {
	t.Setenv("WSL_DISTRO_NAME", "")
	for _, tc := range []struct {
		kind, legacy string
		want         guideHost
	}{
		{"", "", hostLinux}, {"", "1", hostMac}, {"mac", "", hostMac},
		{"windows", "", hostWindows}, {"windows", "1", hostWindows}, {"future", "", hostLinux},
	} {
		t.Run(tc.kind+tc.legacy, func(t *testing.T) {
			t.Setenv("TEGO_HOST_KIND", tc.kind)
			t.Setenv("TEGO_ON_MAC", tc.legacy)
			if got := setupHost(); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

// The name WSL gives a distribution tells Tego's own Linux from one the person made, with interop off too.
func TestSetupHostFromWSLWithoutInterop(t *testing.T) {
	t.Setenv("TEGO_HOST_KIND", "")
	t.Setenv("TEGO_ON_MAC", "")
	t.Setenv("WSL_INTEROP", "")
	for distro, want := range map[string]guideHost{"": hostLinux, "tego": hostWindows, "Ubuntu-24.04": hostWSL} {
		t.Setenv("WSL_DISTRO_NAME", distro)
		if got := setupHost(); got != want {
			t.Errorf("distribution %q without interop: got %q, want %q", distro, got, want)
		}
	}
}

func TestWindowsProjectPaths(t *testing.T) {
	home := t.TempDir()
	for _, path := range []string{`C:\work\app`, `d:/work/app`, `\\server\share\app`, `//server/share`} {
		if _, err := projectPath(path, home, hostWindows); err == nil || !strings.Contains(err.Error(), "that folder is on Windows") || !strings.Contains(err.Error(), `\\wsl$\tego`) {
			t.Errorf("%q: %v", path, err)
		}
	}
	if got, err := projectPath(home+"/app", home, hostWindows); err == nil || got != "" || !strings.Contains(err.Error(), `\\wsl$\tego`) {
		t.Fatalf("missing path: %q, %v", got, err)
	}
	if err := os.Mkdir(filepath.Join(home, "app"), 0755); err != nil {
		t.Fatal(err)
	}
	if got, err := projectPath("~/app", home, hostWindows); err != nil || got != filepath.Join(home, "app") {
		t.Fatalf("Linux path: %q, %v", got, err)
	}
}

// In a WSL distribution of the person's own a project is an ordinary Linux folder: nothing there is called Tego's Linux,
// and a Windows path is answered with where the drive is mounted.
func TestProjectPathInAnotherWSLDistribution(t *testing.T) {
	t.Setenv("TEGO_HOST_KIND", "")
	t.Setenv("TEGO_ON_MAC", "")
	t.Setenv("WSL_DISTRO_NAME", "Ubuntu-24.04")
	prev := mountPresent
	t.Cleanup(func() { mountPresent = prev })
	mountPresent = func(string) bool { return true }
	home := t.TempDir()
	for path, want := range map[string]string{
		`C:\work\app`: "with the drive mounted here the file is at /mnt/c/work/app",
		"~/nope":      "~/nope doesn't exist",
	} {
		_, err := projectPath(path, home, hostWSL)
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "Tego's") {
			t.Errorf("%q: %v, want %q", path, err, want)
		}
	}
	if err := os.Mkdir(filepath.Join(home, "app"), 0755); err != nil {
		t.Fatal(err)
	}
	if got, err := projectPath("~/app", home, hostWSL); err != nil || got != filepath.Join(home, "app") {
		t.Fatalf("a Linux path: %q, %v", got, err)
	}
}

// tego update and tego uninstall work in a WSL distribution of the person's own, as in any Linux. In Tego's own Linux
// inside Windows, and for update on a Mac, they name the computer whose own command does it. (Only the refusals run the
// commands here: a real removal is no business of a test process.)
func TestUpdateAndUninstallWhereThePersonInstalledTego(t *testing.T) {
	for host, refused := range map[guideHost]struct{ update, uninstall string }{
		hostLinux:   {},
		hostWSL:     {},
		hostMac:     {update: "this is Tego's Linux inside your Mac; to update Tego, run the install line again in a terminal on your Mac"},
		hostWindows: {update: "this is Tego's Linux inside Windows; to update Tego, run the install line again in a terminal on Windows", uninstall: "run tego uninstall from PowerShell or cmd"},
	} {
		if got := updateElsewhere(host); got != refused.update {
			t.Errorf("update on %s: %q, want %q", host, got, refused.update)
		}
		if got := uninstallElsewhere(host); (got == "") != (refused.uninstall == "") || !strings.Contains(got, refused.uninstall) {
			t.Errorf("uninstall on %s: %q, want %q", host, got, refused.uninstall)
		}
	}
	onFixture(t, "fresh")
	setHost(t, hostWindows)
	for _, command := range []string{"update", "uninstall"} {
		if code, _, errs := run(t, command); code != identity.ExitUsage || !strings.Contains(errs, "tego "+command+": this is Tego's Linux inside Windows") {
			t.Errorf("tego %s in Tego's own Linux: exit %d: %s", command, code, errs)
		}
	}
}

func TestWindowsPathsAlreadyInLinux(t *testing.T) {
	home := t.TempDir()
	app := filepath.Join(home, "app")
	if err := os.Mkdir(app, 0755); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{`\\wsl$\tego` + strings.ReplaceAll(app, "/", `\`), `"\\wsl.localhost\tego` + strings.ReplaceAll(app, "/", `\`) + `"`, "/" + app} {
		got, err := projectPath(value, home, hostWindows)
		if err != nil || got != app {
			t.Errorf("%q: got %q, %v", value, got, err)
		}
	}
	quoted := filepath.Join(home, `app"`)
	if err := os.Mkdir(quoted, 0755); err != nil {
		t.Fatal(err)
	}
	if got, err := projectPath(`~/app"`, home, hostWindows); err != nil || got != quoted {
		t.Fatalf("unmatched quote selected another project: %q, %v; want %q", got, err, quoted)
	}
	for _, value := range []string{"a:b/app", "x:1", "foo:bar"} {
		if windowsProjectPath(value) {
			t.Errorf("Linux relative path classified as Windows: %q", value)
		}
	}
}

func TestGuideHostReadyGoldens(t *testing.T) {
	for _, host := range []guideHost{hostLinux, hostMac, hostWindows, hostWSL} {
		t.Run(string(host), func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			setHost(t, host)
			fakeProgram(t, "python3")
			t.Chdir(f.Home)
			code, out, errs := runGuide(t, "5\npython3 bot.py\n1\n\n")
			if code != identity.ExitOK {
				t.Fatalf("exit %d: %s\n%s", code, out, errs)
			}
			_, panel, ok := strings.Cut(out, "  Ready\n")
			if !ok {
				t.Fatal(out)
			}
			panel, _, _ = strings.Cut(panel, "\n  Next steps")
			path := filepath.Join("testdata", "guide-ready-"+string(host)+".golden")
			// Chdir above mirrors a fresh distribution, so locate the source fixture
			// relative to the package's original test directory.
			want, err := os.ReadFile(filepath.Join(guideHostTestDir, path))
			if err != nil {
				t.Fatal(err)
			}
			if panel != string(want) {
				t.Fatalf("Ready panel differs:\ngot %q\nwant %q", panel, want)
			}
		})
	}
}

var guideHostTestDir, _ = os.Getwd()

// setHost makes this process run where host says: the Windows and Mac commands name their Linux, and WSL names a
// distribution of the person's own.
func setHost(t *testing.T, host guideHost) {
	t.Helper()
	kind, distro := string(host), ""
	if host == hostWSL {
		kind, distro = "", "Ubuntu-24.04"
	}
	t.Setenv("TEGO_HOST_KIND", kind)
	t.Setenv("WSL_DISTRO_NAME", distro)
}

// TestDashboardHostKinds: every host starts the one dashboard unit. Linux and the Mac print its link; Windows never
// does (from Windows the 127.0.0.1 link reaches WSL's forwarding, which the peer check refuses): the Windows command
// opens it through its relay, and a shell inside Tego's Linux is told to run tego dashboard in Windows. A WSL
// distribution of the person's own has no such command: it prints the link and which browser opens it.
func TestDashboardHostKinds(t *testing.T) {
	for _, c := range []struct {
		host   guideHost
		native string
	}{{hostLinux, ""}, {hostMac, ""}, {hostWindows, ""}, {hostWindows, "1"}, {hostWSL, ""}} {
		t.Run(string(c.host)+c.native, func(t *testing.T) {
			onFixture(t, "fresh")
			setHost(t, c.host)
			t.Setenv("TEGO_WINDOWS_NATIVE", c.native)
			old := guideDashboard
			t.Cleanup(func() { guideDashboard = old })
			const link = "http://127.0.0.1:12345/?t=fixture"
			started := false
			guideDashboard = func(context.Context, string, io.Writer) string {
				started = true
				return link
			}
			code, out, errs := run(t, "dashboard")
			if code != identity.ExitOK || !started {
				t.Fatalf("exit %d, unit started %v: %s%s", code, started, out, errs)
			}
			if strings.Contains(out, link) == (c.host == hostWindows) || strings.Contains(out, "127.0.0.1") == (c.host == hostWindows) {
				t.Fatal(out)
			}
			if strings.Contains(out, "Open the link above in your browser.") != (c.host == hostLinux) ||
				strings.Contains(out, "Open the link above in a browser inside this Linux; one on Windows cannot open it.") != (c.host == hostWSL) {
				t.Fatal(out)
			}
			if strings.Contains(out, "type exit, then run tego dashboard in Windows") != (c.host == hostWindows && c.native == "") {
				t.Fatal(out)
			}
		})
	}
}

// TestDashboardInMacShell: typed in the shell the Mac command opens, tego dashboard starts the unit, prints its link
// and sends the person to the Mac, which opens browsers; the Mac command's own run of it (no shell mark) does not say so,
// because the Mac opens the link right after.
func TestDashboardInMacShell(t *testing.T) {
	for _, c := range []struct {
		shell string
		want  bool
	}{{"", false}, {"1", true}} {
		t.Run("shell"+c.shell, func(t *testing.T) {
			onFixture(t, "fresh")
			t.Setenv("TEGO_HOST_KIND", "")
			t.Setenv("TEGO_ON_MAC", "1")
			t.Setenv("TEGO_MAC_SHELL", c.shell)
			old := guideDashboard
			t.Cleanup(func() { guideDashboard = old })
			const link = "http://127.0.0.1:12345/?t=fixture"
			guideDashboard = func(context.Context, string, io.Writer) string { return link }
			code, out, errs := run(t, "dashboard")
			if code != identity.ExitOK {
				t.Fatalf("exit %d: %s%s", code, out, errs)
			}
			if !strings.Contains(out, link) || strings.Contains(out, "Open the link above") {
				t.Fatal(out)
			}
			if strings.Contains(out, "type exit, then run tego dashboard on your Mac") != c.want {
				t.Fatalf("shell mark %q: %s", c.shell, out)
			}
		})
	}
}

// TestDashboardNotStartedShowsItsLog: when the dashboard does not start, its log's last lines are on the screen on every
// system, the sign-in token hidden. A Windows person is told the command that reads the log inside Tego's Linux, every
// other one its path.
func TestDashboardNotStartedShowsItsLog(t *testing.T) {
	token := strings.Repeat("ab12", 8)
	logText := "tego serve: starting\ntego serve: open http://127.0.0.1:8484/?t=" + token + "\n" + "listen tcp 127.0.0.1:8484: bind: address already in use\n"
	for _, c := range []struct {
		host, native string
	}{{"linux", ""}, {"mac", ""}, {"windows", ""}, {"windows", "1"}} {
		t.Run(c.host+c.native, func(t *testing.T) {
			f := onFixture(t, "fresh")
			t.Setenv("TEGO_HOST_KIND", c.host)
			t.Setenv("TEGO_WINDOWS_NATIVE", c.native)
			old := guideDashboard
			t.Cleanup(func() { guideDashboard = old })
			guideDashboard = func(context.Context, string, io.Writer) string { return "" }
			if err := os.MkdirAll(filepath.Join(f.Home, ".tego"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(f.Home, ".tego", "dashboard.log"), []byte(logText), 0o600); err != nil {
				t.Fatal(err)
			}
			code, out, errs := run(t, "dashboard")
			if code != identity.ExitError || strings.Contains(out+errs, token) {
				t.Fatalf("exit %d, the token must stay hidden: %s%s", code, out, errs)
			}
			where := "The dashboard didn't start. Its log: ~/.tego/dashboard.log"
			if c.host == "windows" && c.native == "1" {
				where = `Its log is inside Tego's Linux; to read it, run: tego shell -c "tail -n 40 ~/.tego/dashboard.log"`
			} else if strings.Contains(out, "tego shell") {
				t.Errorf("the Windows command is named here: %s", out)
			}
			for _, want := range []string{where, "address already in use", "t=(hidden)", "tego serve: starting",
				"Port 8484 is in use", "a free port did not work either"} {
				if !strings.Contains(out, want) {
					t.Errorf("lacks %q: %s", want, out)
				}
			}
		})
	}
}

func TestDashboardLogTail(t *testing.T) {
	home := t.TempDir()
	if got := dashboardLogTail(home, 3); got != nil {
		t.Fatalf("no log: %q", got)
	}
	if err := os.MkdirAll(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("x", 300)
	text := "one\ntwo\n\nlink http://127.0.0.1:1/?t=0123456789abcdef0123456789abcdef&x=1\nbell\a\x1b[31mred\n" + long + "\n"
	if err := os.WriteFile(filepath.Join(home, ".tego", "dashboard.log"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	got := dashboardLogTail(home, 3)
	if len(got) != 3 || got[0] != "link http://127.0.0.1:1/?t=(hidden)&x=1" || got[1] != "bell[31mred" || len([]rune(got[2])) != 161 {
		t.Fatalf("%q", got)
	}
}

// The sign-in token is hidden wherever it can appear in a line: a link, the start of a line, a fragment, after a space.
func TestDashboardLogTailHidesTheTokenEverywhere(t *testing.T) {
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	const tok = "0123456789abcdef0123456789abcdef"
	lines := []string{"http://127.0.0.1:8484/?t=" + tok, "x=1&t=" + tok, "t=" + tok, "#t=" + tok, "http://h/#t=" + tok + "&y=2", "opened with t=" + tok + ", done", "a;t=" + tok, "set=1 not a token"}
	if err := os.WriteFile(filepath.Join(home, ".tego", "dashboard.log"), []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := dashboardLogTail(home, 20)
	if len(got) != len(lines) {
		t.Fatalf("%q", got)
	}
	for i, l := range got {
		if strings.Contains(l, tok) {
			t.Errorf("line %d shows the token: %q", i, l)
		}
	}
	if got[2] != "t=(hidden)" || got[3] != "#t=(hidden)" || got[7] != "set=1 not a token" {
		t.Errorf("%q", got)
	}
}

// A dashboard that did not start for another reason says nothing about the port.
func TestDashboardNotStartedForAnotherReasonSaysNothingOfThePort(t *testing.T) {
	f := onFixture(t, "fresh")
	t.Setenv("TEGO_HOST_KIND", "linux")
	t.Setenv("TEGO_WINDOWS_NATIVE", "")
	old := guideDashboard
	t.Cleanup(func() { guideDashboard = old })
	guideDashboard = func(context.Context, string, io.Writer) string { return "" }
	if err := os.MkdirAll(filepath.Join(f.Home, ".tego"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.Home, ".tego", "dashboard.log"), []byte("tego serve: ledger root: nope\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, out, _ := run(t, "dashboard"); strings.Contains(out, "Port 8484") {
		t.Errorf("the port is blamed: %s", out)
	}
}
