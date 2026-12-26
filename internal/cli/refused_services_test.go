// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// unitFiles writes service files, by name, into a new folder below base.
func unitFiles(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// TestLostServicesNamesWhatStops: a service that starts a command Basic alone has not is named once with the command, in
// whichever folder it lies; `tego run` as root is only told apart; anything else is no word of it.
func TestLostServicesNamesWhatStops(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "home")
	system := unitFiles(t, filepath.Join(base, "etc"), map[string]string{
		"guard.service":   "[Service]\nExecStart=/usr/local/bin/tego agents --follow --adopt\n",
		"split.service":   "[Service]\nExecStart=-/usr/local/bin/tego \\\n  adopt --pid 7\n",
		"shell.service":   "[Service]\nExecStart=/bin/sh -c \"cd /srv && sudo /usr/local/bin/tego agents --follow\"\n",
		"other.service":   "[Service]\nExecStart=/usr/bin/agents tego\n# ExecStart=tego agents\n",
		"list.service":    "[Service]\nExecStart=/usr/local/bin/tego session list\n",
		"timer.timer":     "[Service]\nExecStart=/usr/local/bin/tego agents\n",
		"large.service":   "ExecStart=tego agents\n" + strings.Repeat("#", 64<<10),
		"nothing.service": "",
	})
	again := unitFiles(t, filepath.Join(base, "lib"), map[string]string{"guard.service": "[Service]\nExecStart=tego agents\n"})
	unitFiles(t, filepath.Join(home, ".config", "systemd", "user"), map[string]string{
		"mine.service": "[Service]\nExecStart=%h/.local/bin/tego agents --follow\n",
		"runs.service": "[Service]\nExecStart=%h/.local/bin/tego run mine\n", // not root's
	})
	if err := unix.Mkfifo(filepath.Join(system, "pipe.service"), 0o644); err != nil { // opening it would wait for ever
		t.Fatal(err)
	}
	users := unitFiles(t, filepath.Join(base, "user"), map[string]string{"every.service": "[Service]\nExecStart=/usr/local/bin/tego agents --follow\n"})
	guards, rootRuns := lostServices([]string{system, again, filepath.Join(base, "not there")}, []string{users}, home)
	want := []string{"guard.service (tego agents)", "shell.service (tego agents)", "split.service (tego adopt)",
		"every.service (tego agents)", "mine.service (tego agents)"}
	if !slices.Equal(guards, want) || rootRuns {
		t.Errorf("lostServices = %q, %v, want %q, false", guards, rootRuns, want)
	}
	for text, want := range map[string]bool{
		"ExecStart=/usr/local/bin/tego run mine\n":             true,
		"ExecStart=/usr/local/bin/tego claude\n":               true,
		"ExecStart=/usr/local/bin/tego watch -- agent\n":       true,
		"User=root\nExecStart=/usr/local/bin/tego run mine\n":  true,
		"User=robin\nExecStart=/usr/local/bin/tego run mine\n": false,
		"ExecStart=/usr/local/bin/tego dashboard\n":            false,
	} {
		dir := unitFiles(t, t.TempDir(), map[string]string{"a.service": text})
		if guards, got := lostServices([]string{dir}, nil, ""); got != want || len(guards) != 0 {
			t.Errorf("%q: %q, %v, want none, %v", text, guards, got, want)
		}
	}
}

// TestLostServicesReadsWhatAddsToAService: a service's own file and the files in NAME.service.d are read as systemd joins
// them, in whichever of the folders they lie: an empty ExecStart= takes back the line before it.
func TestLostServicesReadsWhatAddsToAService(t *testing.T) {
	const guard, other = "[Service]\nExecStart=/usr/local/bin/tego agents --follow --adopt\n", "[Service]\nExecStart=/usr/bin/other\n"
	for _, c := range []struct {
		name            string
		etc, lib, added string // the service's file in the first and the second folder, and what adds to it
		where           int    // the folder of what adds to it
		want            []string
	}{
		{"what is added starts it", other, "", "[Service]\nExecStart=\n" + guard, 0, []string{"a.service (tego agents)"}},
		{"added in another folder", "", other, "[Service]\nExecStart=\n" + guard, 0, []string{"a.service (tego agents)"}},
		{"added with no file of its own", "", "", guard, 1, []string{"a.service (tego agents)"}},
		{"what is added takes it out", guard, "", "[Service]\nExecStart=\n" + other, 1, nil},
		{"the first folder's file stands in", other, guard, "", 0, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dirs := []string{t.TempDir(), t.TempDir()}
			for i, text := range []string{c.etc, c.lib} {
				if text != "" {
					unitFiles(t, dirs[i], map[string]string{"a.service": text})
				}
			}
			if c.added != "" {
				unitFiles(t, filepath.Join(dirs[c.where], "a.service.d"), map[string]string{"10-mine.conf": c.added, "notes.txt": guard})
			}
			if guards, _ := lostServices(dirs, nil, ""); !slices.Equal(guards, c.want) {
				t.Errorf("lostServices = %q, want %q", guards, c.want)
			}
		})
	}
}

// TestRefusedRulesNamesServicesAtBasicAlone: the installer's question reads the services too in a build with Basic alone,
// and a build with every level says nothing of them; a line about root is a note, which asks nothing.
func TestRefusedRulesNamesServicesAtBasicAlone(t *testing.T) {
	newRegistryWorld(t)
	t.Setenv("HOME", t.TempDir())
	dirs, users, euid := systemUnitDirs, userUnitDirs, processEUID
	t.Cleanup(func() { systemUnitDirs, userUnitDirs, processEUID = dirs, users, euid })
	userUnitDirs, processEUID = nil, func() int { return 1000 }
	guard := unitFiles(t, t.TempDir(), map[string]string{"guard.service": "[Service]\nExecStart=/usr/local/bin/tego agents --follow --adopt\n"})
	runs := unitFiles(t, t.TempDir(), map[string]string{"runs.service": "[Service]\nExecStart=/usr/local/bin/tego run mine\n"})
	const note = "note=This version has the Basic level only: a Tego started as root now gets Basic.\n"
	const end = "note=End the agents that run at Plus or Max, and those that tego adopt took over, before you go on: this version cannot tighten or release them.\n" +
		"note=The versions with Plus and Max are outdated and no longer offered: after this update you cannot go back to yours.\n"
	const line = "refused=service guard.service (tego agents): it stops, and agents that start later run without rules until you start them with tego run or tego claude\n"
	ask := func(what, want string) {
		t.Helper()
		if code, out, errs := run(t, "refused-rules"); code != identity.ExitOK || out != want || errs != "" {
			t.Errorf("%s: exit %d, stderr %q, stdout\n%swant\n%s", what, code, errs, out, want)
		}
	}
	systemUnitDirs = []string{guard, runs}
	ask("with every level", "")
	basicOnly(t)
	ask("a guard and a root run", line+note+end)
	systemUnitDirs = []string{guard}
	ask("a guard", line+end)
	systemUnitDirs = nil
	ask("a person who only uses Basic", "")
	processEUID = func() int { return 0 }
	ask("an install as root", note+end)
}
