// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// releasedBashrcLine is the line the v0.2.0 candidates added to ~/.bashrc, spelled out here so a change to the
// program's own copy cannot make the tests agree with it: a person who has the old line has exactly this one.
const releasedBashrcLine = `[ -f "$HOME/.config/tego/agent.env" ] && { set -a; . "$HOME/.config/tego/agent.env"; set +a; } # added by tego start`

// startupFiles are the files a shell reads when it starts; no part of Tego writes a sign-in into any of them.
var startupFiles = []string{".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".zshrc", ".zshenv", ".zprofile",
	".config/fish/conf.d/tego.fish", ".config/environment.d/tego.conf", ".pam_environment"}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readFileText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSaveLoginTouchesNoStartupFile: saving a sign-in writes the one file of saved sign-ins and nothing a shell reads.
// The release candidates also appended a line to ~/.bashrc that loaded the file into every new shell, where the
// person's own Claude Code then used the variable instead of its own login, and kept doing so after Tego was removed.
func TestSaveLoginTouchesNoStartupFile(t *testing.T) {
	for _, layout := range []string{"no-startup-files", "bashrc-and-others"} {
		t.Run(layout, func(t *testing.T) {
			home := t.TempDir()
			if err := os.Chmod(home, 0o700); err != nil {
				t.Fatal(err)
			}
			before := map[string]string{}
			if layout == "bashrc-and-others" {
				for _, rel := range startupFiles[:3] {
					before[rel] = "# mine: " + rel + "\nexport EDITOR=vi\n"
					writeFile(t, filepath.Join(home, rel), before[rel])
				}
			}
			if err := saveLogin(home, "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-0123456789abcdefghij"); err != nil {
				t.Fatal(err)
			}
			if got := savedLogin(home, "CLAUDE_CODE_OAUTH_TOKEN"); got != "sk-ant-oat01-0123456789abcdefghij" {
				t.Fatalf("the sign-in was not saved: %q", got)
			}
			for _, rel := range startupFiles {
				b, err := os.ReadFile(filepath.Join(home, rel))
				want, had := before[rel]
				switch {
				case !had && err == nil:
					t.Errorf("saveLogin created %s:\n%s", rel, b)
				case had && string(b) != want:
					t.Errorf("saveLogin changed %s:\n%s", rel, b)
				}
			}
			if entries, _ := filepath.Glob(filepath.Join(home, "*tego-backup*")); len(entries) != 0 {
				t.Errorf("a backup was made for a file that was not changed: %v", entries)
			}
		})
	}
}

// TestGuideSavesTheLoginWithoutTouchingTheShell: the whole guide, which saves the login the person gives, leaves every
// start-up file as it was.
func TestGuideSavesTheLoginWithoutTouchingTheShell(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	rc := "# my bashrc\nalias ll='ls -l'\n"
	writeFile(t, filepath.Join(f.Home, ".bashrc"), rc)
	code, out, errs := runGuide(t, "2\n1\n\n2\nsk-test-123\n")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if got := savedLogin(f.Home, "ANTHROPIC_API_KEY"); got != "sk-test-123" {
		t.Errorf("the login was not saved: %q", got)
	}
	if got := readFileText(t, filepath.Join(f.Home, ".bashrc")); got != rc {
		t.Errorf("tego start changed ~/.bashrc:\n%s", got)
	}
	for _, rel := range startupFiles[1:] {
		if _, err := os.Lstat(filepath.Join(f.Home, rel)); err == nil {
			t.Errorf("tego start made %s", rel)
		}
	}
	if strings.Contains(out, "added by tego start") || strings.Contains(out, "bashrc") {
		t.Errorf("the guide talks about a shell file it did not touch:\n%s", out)
	}
}

// TestSavedLoginsAreOnlyData: the saved file is read as NAME='value' lines and nothing in it is run. Only the known
// agents' login variables are taken; a value that looks like shell stays a plain string.
func TestSavedLoginsAreOnlyData(t *testing.T) {
	home := t.TempDir()
	if err := os.Chmod(home, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(home, "marker")
	text := strings.Join([]string{
		"CLAUDE_CODE_OAUTH_TOKEN='$(touch " + marker + ")'",
		"ANTHROPIC_API_KEY='sk-ant-api03-ok'",
		"CODEX_API_KEY='a b; touch " + marker + " #'",
		"PATH='/tmp/evil'",
		"LD_PRELOAD='/tmp/evil.so'",
		"BASH_ENV='/tmp/evil'",
		"HOME='/tmp/evil'",
		"AWS_SECRET_ACCESS_KEY='not an agent login'",
		"export ANTHROPIC_AUTH_TOKEN='exported'",
		`CODEX_API_KEY="double quoted"`,
		"touch " + marker,
		"CODEX_API_KEY='two'quotes'",
		"",
	}, "\n")
	writeFile(t, filepath.Join(home, agentEnvRel), text)
	got := readSavedLogins(home, nil)
	want := map[string]string{
		"CLAUDE_CODE_OAUTH_TOKEN": "$(touch " + marker + ")",
		"ANTHROPIC_API_KEY":       "sk-ant-api03-ok",
		"CODEX_API_KEY":           "a b; touch " + marker + " #",
	}
	if len(got) != len(want) {
		t.Errorf("read %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Errorf("something in the saved file was run")
	}
}

// oldLineHome is a fixture home whose ~/.bashrc holds the line an older Tego added, between lines of the person's own.
func oldLineHome(t *testing.T, f string) (home, rc string) {
	t.Helper()
	rc = "# my bashrc\nalias ll='ls -l'\n\n" + releasedBashrcLine + "\nexport EDITOR=vi\n# no newline at the end"
	home = f
	writeFile(t, filepath.Join(home, ".bashrc"), rc)
	writeFile(t, filepath.Join(home, agentEnvRel), "CLAUDE_CODE_OAUTH_TOKEN='sk-ant-oat01-0123456789abcdefghij'\n")
	return home, rc
}

// TestStartRemovesTheOldLine: tego start, with the person in front of it, takes the line an older Tego added out of
// ~/.bashrc, keeps every other byte and a backup beside the file, and says so once.
func TestStartRemovesTheOldLine(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	home, rc := oldLineHome(t, f.Home)
	code, out, errs := runGuide(t, "1\n\n")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	got := readFileText(t, filepath.Join(home, ".bashrc"))
	// exactly what the old Tego added goes: the line and the blank line it put before it
	if want := strings.Replace(rc, "\n"+releasedBashrcLine+"\n", "", 1); got != want {
		t.Errorf("~/.bashrc after:\n%q\nwant\n%q", got, want)
	}
	if backup := readFileText(t, filepath.Join(home, ".bashrc.tego-backup")); backup != rc {
		t.Errorf("the backup is not the file as it was:\n%q", backup)
	}
	if n := strings.Count(out, ".tego-backup"); n != 1 {
		t.Errorf("the guide named the backup %d times, want it said once:\n%s", n, out)
	}
	// the writer of the old line made the file owner-only: it is left as found, and the one line says what is usual
	if fi, err := os.Stat(filepath.Join(home, ".bashrc")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the mode of ~/.bashrc changed: %v %v", fi, err)
	}
	wantAll(t, "mode line", out, "chmod 644 ~/.bashrc")
	wantAll(t, "removal sentence", out, "older Tego", "Open a new terminal")
	if got := savedLogin(home, "CLAUDE_CODE_OAUTH_TOKEN"); got == "" {
		t.Errorf("the saved sign-in was removed with the line; only the line is the old Tego's")
	}

	// A second start finds nothing to do: no second backup, no sentence.
	code, out, errs = runGuide(t, "1\n\n")
	if code != 0 {
		t.Fatalf("second start: exit %d\n%s\n%s", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(home, ".bashrc.tego-backup-1")); err == nil {
		t.Errorf("a second backup was made")
	}
	if strings.Contains(out, "older Tego") {
		t.Errorf("the second start repeated the sentence:\n%s", out)
	}
}

// TestStartKeepsALinkedBashrcALink: a ~/.bashrc that is a link into a dotfiles folder keeps being that link, and the
// line goes out of the file it points to.
func TestStartKeepsALinkedBashrcALink(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	fakeProgram(t, "claude")
	t.Chdir(f.Home)
	dots := t.TempDir()
	rc := "keep\n" + releasedBashrcLine + "\n"
	writeFile(t, filepath.Join(dots, "bashrc"), rc)
	if err := os.Symlink(filepath.Join(dots, "bashrc"), filepath.Join(f.Home, ".bashrc")); err != nil {
		t.Fatal(err)
	}
	if code, out, errs := runGuide(t, "1\n\n"); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if fi, err := os.Lstat(filepath.Join(f.Home, ".bashrc")); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("~/.bashrc is no longer a link: %v", err)
	}
	if got := readFileText(t, filepath.Join(dots, "bashrc")); got != "keep\n" {
		t.Errorf("the linked file is %q", got)
	}
}

// TestStartLeavesAnyOtherBashrcAlone: no old line, no change, no backup; a line that only looks alike is not removed.
func TestStartLeavesAnyOtherBashrcAlone(t *testing.T) {
	for name, rc := range map[string]string{
		"no-line":    "# mine\nexport EDITOR=vi\n",
		"look-alike": "[ -f \"$HOME/.config/tego/agent.env\" ] && . \"$HOME/.config/tego/agent.env\" # mine\n",
		"indented":   "  " + releasedBashrcLine + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			fakeProgram(t, "claude")
			t.Chdir(f.Home)
			writeFile(t, filepath.Join(f.Home, ".bashrc"), rc)
			if code, out, errs := runGuide(t, "1\n\n"); code != 0 {
				t.Fatalf("exit %d\n%s\n%s", code, out, errs)
			}
			if got := readFileText(t, filepath.Join(f.Home, ".bashrc")); got != rc {
				t.Errorf("~/.bashrc changed:\n%q", got)
			}
			if _, err := os.Stat(filepath.Join(f.Home, ".bashrc.tego-backup")); err == nil {
				t.Errorf("a backup was made")
			}
		})
	}
}

// TestRunNamesTheOldLine: tego run does not edit a start-up file; it says in one line that an older Tego left the line
// and which command removes it. Without the line it says nothing.
func TestRunNamesTheOldLine(t *testing.T) {
	for _, withLine := range []bool{true, false} {
		f := onFixture(t, "fresh")
		rc := "# mine\n"
		if withLine {
			rc += releasedBashrcLine + "\n"
		}
		writeFile(t, filepath.Join(f.Home, ".bashrc"), rc)
		contract := filepath.Join(f.Project, "old-line.yaml")
		writeFile(t, contract, "version: 0\nname: oldline\ncommand: [/bin/sh]\nenv: {pass: [CODEX_API_KEY]}\n")
		ctx, cancel := context.WithCancel(t.Context())
		old := launchEnviron
		launchEnviron = func() []string {
			cancel() // Stop before a program is launched.
			return os.Environ()
		}
		var out bytes.Buffer
		_ = runRun(ctx, runOptions{contract: contract, offline: true}, &out)
		launchEnviron = old
		cancel()
		lines := 0
		for _, l := range strings.Split(out.String(), "\n") {
			if strings.Contains(l, "older Tego") {
				lines++
				if !strings.Contains(l, "tego setup") {
					t.Errorf("the line does not name the command: %q", l)
				}
			}
		}
		if want := map[bool]int{true: 1, false: 0}[withLine]; lines != want {
			t.Errorf("with the line=%v: %d lines about it, want %d:\n%s", withLine, lines, want, &out)
		}
		if got := readFileText(t, filepath.Join(f.Home, ".bashrc")); got != rc {
			t.Errorf("tego run edited ~/.bashrc:\n%s", got)
		}
	}
}

// TestDoctorNamesTheOldLine: the same one line from tego doctor, on its stderr (stdout stays as scripts read it).
func TestDoctorNamesTheOldLine(t *testing.T) {
	for _, withLine := range []bool{true, false} {
		f := onFixture(t, "fresh")
		rc := "# mine\n"
		if withLine {
			rc += releasedBashrcLine + "\n"
		}
		writeFile(t, filepath.Join(f.Home, ".bashrc"), rc)
		var stdout, stderr bytes.Buffer
		runDoctorMode(t.Context(), false, true, "", true, &stdout, &stderr)
		if n := strings.Count(stderr.String(), "older Tego"); n != map[bool]int{true: 1, false: 0}[withLine] {
			t.Errorf("with the line=%v: %d lines about it on stderr:\n%s", withLine, n, &stderr)
		}
		if strings.Contains(stdout.String(), "older Tego") {
			t.Errorf("the line is on stdout:\n%s", &stdout)
		}
		if got := readFileText(t, filepath.Join(f.Home, ".bashrc")); got != rc {
			t.Errorf("tego doctor edited ~/.bashrc:\n%s", got)
		}
	}
}

// TestOldLineIsTheReleasedLine: the program's own copy of the old line, which uninstall and the migration look for, is
// the one that was released.
func TestOldLineIsTheReleasedLine(t *testing.T) {
	if oldBashrcLine != releasedBashrcLine {
		t.Fatalf("oldBashrcLine = %q", oldBashrcLine)
	}
}
