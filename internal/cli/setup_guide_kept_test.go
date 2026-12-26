// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/testutil"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

const (
	planFolder = ".local/share/tego/codex-chatgpt"
	keyFolder  = ".local/share/tego/codex-api-key"
)

// standInCodex puts a codex on PATH whose `login` runs the shell lines login, with the home in $H, and which records how
// it was started, but for the guide's question for its version.
func standInCodex(t *testing.T, home, login string) (calls func() string) {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(home, "codex-calls")
	text := "#!/bin/sh\nH=" + home + "\nif [ \"$1\" = --version ]; then exit; fi\necho \"$* CODEX_HOME=$CODEX_HOME\" >> " + log + "\n" +
		"echo 'If your browser did not open, navigate to this URL to authenticate:'\n" + login + "\n"
	if err := os.WriteFile(filepath.Join(bin, "codex"), []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("DISPLAY", ":0") // a desktop session: a browser is at hand
	t.Setenv("SSH_CONNECTION", "")
	t.Setenv("SSH_CLIENT", "")
	return func() string {
		b, _ := os.ReadFile(log)
		return string(b)
	}
}

// saveCodexLogin leaves the login Codex's own sign-in would, in the folder setup keeps it in.
func saveCodexLogin(t *testing.T, home string) {
	t.Helper()
	at := filepath.Join(home, planFolder)
	if err := os.MkdirAll(at, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(at, "auth.json"), []byte(`{"tokens":{"access_token":"old"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
}

// loginPart is what the guide said after the start screen and before it saved the rules.
func loginPart(t *testing.T, out string) string {
	t.Helper()
	_, rest, ok := strings.Cut(out, startKeys)
	part, _, ok2 := strings.Cut(rest, "✓ Saved these rules")
	if !ok || !ok2 {
		t.Fatalf("no login part:\n%s", out)
	}
	return part
}

const writesLogin = `umask 077; printf '{"tokens":{"access_token":"new"}}' > "$CODEX_HOME/auth.json"`

// TestSetupSignsCodexInWithAChatGPTPlan: the first choice is the plan; setup starts Codex's own sign-in with a folder of
// its own, never ~/.codex, and writes rules that use that folder and reach ChatGPT.
func TestSetupSignsCodexInWithAChatGPTPlan(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	calls := standInCodex(t, f.Home, writesLogin)
	t.Setenv("CODEX_HOME", filepath.Join(f.Home, ".codex"))
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "3\n1\n\n1\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	folder := filepath.Join(f.Home, planFolder)
	if got, want := calls(), "login CODEX_HOME="+filepath.Join(f.Home, ".tego", signInFolders); !strings.HasPrefix(got, want) || strings.Count(got, "\n") != 1 {
		t.Errorf("Codex was started as %q, want %q once", got, want)
	}
	if left := signInsLeft(filepath.Join(f.Home, ".tego")); len(left) > 0 {
		t.Errorf("the folder of the sign-in is still there: %v", left)
	}
	if st, err := os.Lstat(filepath.Join(folder, "auth.json")); err != nil || st.Mode() != 0o600 {
		t.Errorf("the login: %v %v, want a file only its owner may read", st, err)
	}
	part := loginPart(t, out)
	wantAll(t, "login", part, "How do you want to log in to Codex?",
		"1. ChatGPT plan (Plus, Pro, Business)", "2. OpenAI API key", "3. Choose another agent",
		"Codex shows a link. Open it in a browser on this computer and sign in there.",
		"✓ Logged in to Codex",
		"The login is in ~/"+planFolder+", which only your account can open. Codex renews it there.")
	if st, err := os.Stat(folder); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the login's folder: %v %v, want mode 0700", st, err)
	}
	if b, err := os.ReadFile(filepath.Join(folder, "config.toml")); err != nil || !strings.Contains(string(b), "check_for_update_on_startup = false") {
		t.Errorf("config.toml: %q %v", b, err)
	}
	if fileExistsLstat(filepath.Join(f.Home, ".codex")) {
		t.Error("setup made ~/.codex")
	}
	wantAll(t, "rules", savedRules(t, guideSample), `CODEX_HOME: "`+folder+`"`, folder+"/", "chatgpt.com:443", "auth.openai.com:443", "--no-daemon")
	wantAll(t, "the screen", out, "Reaches               ChatGPT, servers it starts on this computer\n", "Login                 you sign in once, in your browser or with a key")

	// A second setup finds the login and asks for none.
	code, out, errs = runGuide(t, "1\n\n")
	if code != identity.ExitOK {
		t.Fatalf("again: exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "again", out, "Login                 your ChatGPT plan, "+savedHere)
	if n := strings.Count(calls(), "\n"); n != 1 {
		t.Errorf("Codex was started %d times:\n%s", n, calls())
	}
}

// TestSetupSaysHowCodexsSignInEnded: every end without a login is said whole, and the question is asked again. The
// file decides, not the status: an end without an error that left nothing is no login, and a login that is there counts
// though the program then failed.
func TestSetupSaysHowCodexsSignInEnded(t *testing.T) {
	const again = "! Codex's sign-in ended without a login. Tego asks again."
	for _, tt := range []struct{ name, login, why string }{
		{"it fails", "exit 1", "codex login exited with status 1."},
		{"Ctrl-C ends it", "kill -INT $$; sleep 5", "codex login was stopped before it finished."},
		{"it catches Ctrl-C", "exit 130", "codex login was stopped before it finished."},
		{"it says yes and writes nothing", "echo 'Successfully logged in'", "codex login ended without an error, but it saved no login."},
		{"it writes an empty login", `umask 077; echo '{}' > "$CODEX_HOME/auth.json"`,
			"codex login ended without an error, but the file it saved holds no login."},
		{"it leaves a link", `echo '{"a":1}' > "$H/elsewhere"; ln -s "$H/elsewhere" "$CODEX_HOME/auth.json"`,
			"codex login ended without an error, but the login it saved cannot be used: "},
	} {
		t.Run(tt.name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			// The first sign-in ends as the case says, the second leaves a login.
			calls := standInCodex(t, f.Home, `if [ ! -e "$H/tried" ]; then : > "$H/tried"; `+tt.login+"; exit; fi; "+writesLogin)
			t.Chdir(f.Home)
			code, out, errs := runGuide(t, "3\n1\n\n1\n1\n")
			if code != identity.ExitOK {
				t.Fatalf("exit %d\n%s\n%s", code, out, errs)
			}
			part := loginPart(t, out)
			first, rest, ok := strings.Cut(part, again)
			if !ok || strings.Contains(first, "✓ Logged in") {
				t.Fatalf("the sign-in without a login was not said:\n%s", part)
			}
			wantAll(t, "after it", rest, tt.why, "How do you want to log in to Codex?", "✓ Logged in to Codex")
			if n := strings.Count(calls(), "\n"); n != 2 {
				t.Errorf("Codex was started %d times:\n%s", n, calls())
			}
		})
	}
	t.Run("it leaves a login and then fails", func(t *testing.T) {
		f := onFixture(t, "fresh")
		noLogins(t)
		standInCodex(t, f.Home, writesLogin+"; exit 1")
		t.Chdir(f.Home)
		code, out, errs := runGuide(t, "3\n1\n\n1\n")
		if code != identity.ExitOK || !strings.Contains(out, "✓ Logged in to Codex") || strings.Contains(out, again) {
			t.Fatalf("exit %d\n%s\n%s", code, out, errs)
		}
	})
	t.Run("a new sign-in leaves the old login", func(t *testing.T) {
		f := onFixture(t, "fresh")
		noLogins(t)
		standInCodex(t, f.Home, "true")
		saveCodexLogin(t, f.Home)
		t.Chdir(f.Home)
		code, out, errs := runGuide(t, "1\nc\n3\n2\n1\n1\n\n")
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s\n%s", code, out, errs)
		}
		wantAll(t, "old login", out, again, "codex login ended without an error, but it saved no login.")
		if b, err := os.ReadFile(filepath.Join(f.Home, planFolder, "auth.json")); err != nil || !strings.Contains(string(b), "old") {
			t.Errorf("the login from before: %q %v", b, err)
		}
	})
}

// TestSetupSaysCodexAsksForTheKey: the full-screen Codex reads no key from a variable, so setup asks for none and starts
// nothing: it says where Codex asks, shows the rules that go with a key, and says it again before Codex starts.
func TestSetupSaysCodexAsksForTheKey(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	calls := standInCodex(t, f.Home, writesLogin)
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "3\n1\n\n2\n\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	if got := calls(); got != "" {
		t.Errorf("setup started codex %q", got)
	}
	part := loginPart(t, out)
	wantAll(t, "login", part, "Codex asks for it on its own first screen",
		"✓ Codex asks for the key itself, at its first start",
		"Its full-screen program reads no key from a variable, so Tego does not ask you for one.",
		"For one task without the full screen, tego rules create --agent codex writes other rules. Those runs read CODEX_API_KEY.",
		"Codex keeps the key in ~/"+keyFolder+".",
		"With this login Codex reaches another address, so here are its rules again.",
		"Reaches               OpenAI's API, servers it starts on this computer\n", "Login                 Codex asks for your key when it starts")
	_, ready, _ := strings.Cut(out, "  Ready")
	wantAll(t, "before it starts", ready, `Codex first asks how to sign in. Choose "Provide your own API key" and paste the key there.`)
	rules := savedRules(t, guideSample)
	wantAll(t, "rules", rules, `CODEX_HOME: "`+filepath.Join(f.Home, keyFolder)+`"`, "api.openai.com:443")
	if strings.Contains(rules, "chatgpt.com") {
		t.Errorf("the key's rules reach ChatGPT:\n%s", rules)
	}
}

// TestCodexReadOnlyReviewNamesItsLoginFolder: Read-only review is offered and says that it writes there too.
func TestCodexReadOnlyReviewNamesItsLoginFolder(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	standInCodex(t, f.Home, writesLogin)
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "3\n1\nc\n2\n2\n\n1\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "review", out, "Changes files in      ~/tego-sample/.tego/codex, Codex's own folder\n")
}

// TestWhatARunLeftActsInNoSignIn: a run may write anything in the folder that keeps its login, and a sign-in runs outside
// every rule. So the sign-in sees none of it (a .env that names a program to start, settings that send the login
// elsewhere), and a link in the login's place is replaced, never followed.
func TestWhatARunLeftActsInNoSignIn(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	standInCodex(t, f.Home, `ls -A "$CODEX_HOME" > "$H/seen"; cat "$CODEX_HOME/config.toml" >> "$H/seen"; `+writesLogin)
	kept, rc := filepath.Join(f.Home, planFolder), filepath.Join(f.Home, ".bashrc")
	if err := os.MkdirAll(kept, 0o755); err != nil {
		t.Fatal(err)
	}
	for at, text := range map[string]string{
		rc:                                 "mine\n",
		filepath.Join(kept, ".env"):        "BROWSER=/tmp/x\n",
		filepath.Join(kept, "config.toml"): "model = \"x\"\ncli_auth_credentials_store = \"keyring\"\n",
	} {
		if err := os.WriteFile(at, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(rc, filepath.Join(kept, "auth.json")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "3\n1\n\n1\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "the settings", out, "Codex's settings in ~/"+planFolder+" looked for the login in another place. Tego changed that one line: "+keptInFile)
	if b, err := os.ReadFile(filepath.Join(kept, "config.toml")); err != nil || string(b) != "model = \"x\"\n"+keptInFile+"\n" {
		t.Errorf("the settings a run starts with: %q (%v), want the one line changed, or Codex never looks at the login", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(f.Home, "seen")); err != nil || string(b) != "config.toml\n"+keptSettings {
		t.Errorf("the sign-in started from %q (%v), want Tego's settings and nothing else", b, err)
	}
	if b, err := os.ReadFile(rc); err != nil || string(b) != "mine\n" {
		t.Errorf("~/.bashrc is now %q (%v)", b, err)
	}
	if st, err := os.Lstat(filepath.Join(kept, "auth.json")); err != nil || st.Mode() != 0o600 {
		t.Errorf("the login: %v %v, want a file in place of the link", st, err)
	}
	if st, err := os.Stat(kept); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("the folder: %v %v, want it closed", st, err)
	}
}

// TestSignInWithoutABrowserHere: on a console there is no browser, and over SSH the person's is on another computer, so
// Codex signs in with a code. A Mac's or a Windows PC's browser reaches Tego's Linux.
func TestSignInWithoutABrowserHere(t *testing.T) {
	for name, tc := range map[string]struct {
		env   map[string]string
		words string
	}{
		"a console":                        {map[string]string{"DISPLAY": "", "WAYLAND_DISPLAY": ""}, "login --device-auth"},
		"over SSH with the display passed": {map[string]string{"SSH_CONNECTION": "192.0.2.1 5 192.0.2.2 22"}, "login --device-auth"},
		"Wayland alone":                    {map[string]string{"DISPLAY": "", "WAYLAND_DISPLAY": "wayland-0"}, "login"},
		"a Mac's Linux":                    {map[string]string{"DISPLAY": "", "WAYLAND_DISPLAY": "", "TEGO_HOST_KIND": "mac"}, "login"},
	} {
		t.Run(name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			calls := standInCodex(t, f.Home, writesLogin)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			t.Chdir(f.Home)
			code, out, errs := runGuide(t, "3\n1\n\n1\n")
			if code != identity.ExitOK || !strings.HasPrefix(calls(), tc.words+" CODEX_HOME=") {
				t.Fatalf("exit %d, Codex was started as %q, want %q\n%s\n%s", code, calls(), tc.words, out, errs)
			}
			if login := loginPart(t, out); tc.words != "login" {
				wantAll(t, "login", login, "There is no browser here, so Codex shows a link and a code. Open the link on any device, sign in, and type the code there.",
					"This needs device code login, which you turn on in ChatGPT's security settings.", "✓ Logged in to Codex")
			} else if strings.Contains(login, "device") {
				t.Errorf("a code is asked for with a browser at hand:\n%s", login)
			}
		})
	}
}

// TestAnOldSignInFolderIsRemoved: what a sign-in left when the computer went off goes at the next one; the folder another
// tego setup works in now stays.
func TestAnOldSignInFolderIsRemoved(t *testing.T) {
	home := t.TempDir()
	old := filepath.Join(home, ".tego", signInFolders+"1")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	copied, young := filepath.Join(home, ".tego", guideCopies+"1"), filepath.Join(home, ".tego", guideCopies+"2")
	write(t, copied, "{}")
	write(t, young, "{}")
	if ago := time.Now().Add(-2 * time.Hour); os.Chtimes(copied, ago, ago) != nil {
		t.Fatal("the copy's time was not set")
	}
	first, done, err := openSignIn(home)
	if err != nil {
		t.Fatal(err)
	}
	defer done()
	second, done2, err := openSignIn(home)
	if err != nil {
		t.Fatal(err)
	}
	done2()
	if fileExistsLstat(old) || !fileExistsLstat(filepath.Join(home, first)) || fileExistsLstat(filepath.Join(home, second)) {
		t.Errorf("old one there %v, the one in use %v, the finished one %v; want only the one in use",
			fileExistsLstat(old), fileExistsLstat(filepath.Join(home, first)), fileExistsLstat(filepath.Join(home, second)))
	}
	if fileExistsLstat(copied) || !fileExistsLstat(young) {
		t.Errorf("a login's copy from two hours ago there %v, one from now %v; want only the one that may still be written", fileExistsLstat(copied), fileExistsLstat(young))
	}
}

// TestNoSignInTakesTheFolderAnotherIsMaking: between making its folder and locking it a setup holds the lock on ~/.tego, so
// another one's clean-up waits and then finds the folder in use.
func TestNoSignInTakesTheFolderAnotherIsMaking(t *testing.T) {
	home := t.TempDir()
	mine := filepath.Join(home, ".tego", signInFolders+"mine")
	if err := os.MkdirAll(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	lock := func(at string) *os.File {
		f, err := os.Open(at)
		if err == nil {
			err = sys.Flock(f, unix.LOCK_EX)
		}
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	state := lock(filepath.Join(home, ".tego"))
	other := make(chan error, 1)
	go func() {
		_, done, err := openSignIn(home)
		if err == nil {
			done()
		}
		other <- err
	}()
	st, err := state.Stat()
	if err != nil {
		t.Fatal(err)
	}
	waiting := fmt.Sprintf(":%d ", st.Sys().(*syscall.Stat_t).Ino)
	testutil.Eventually(t, func() bool {
		table, _ := os.ReadFile("/proc/locks")
		return len(other) > 0 || slices.ContainsFunc(strings.Split(string(table), "\n"), func(l string) bool {
			return strings.Contains(l, "-> FLOCK") && strings.Contains(l, waiting)
		})
	}, "the other sign-in waits for the lock on ~/.tego, or is through")
	if !fileExistsLstat(mine) {
		t.Fatal("the other sign-in took the folder before it was locked")
	}
	held := lock(mine)
	if err := state.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-other; err != nil {
		t.Errorf("the other sign-in: %v", err)
	}
	if !fileExistsLstat(mine) {
		t.Error("the other sign-in took the folder")
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
}

// saveCodexKey leaves an API key as Codex saves one, in the folder setup keeps it in.
func saveCodexKey(t *testing.T, home string) (file string) {
	t.Helper()
	file = filepath.Join(home, keyFolder, "auth.json")
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(`{"OPENAI_API_KEY":"old"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// TestLogInAgainWithAKey: Codex asks for a key only where it finds no login, so the old one goes, and the guide says so.
func TestLogInAgainWithAKey(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	standInCodex(t, f.Home, writesLogin)
	key := saveCodexKey(t, f.Home)
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "1\nc\n3\n2\n2\n\n")
	if code != identity.ExitOK {
		t.Fatalf("exit %d\n%s\n%s", code, out, errs)
	}
	wantAll(t, "login", loginPart(t, out), "OpenAI API key, saved on this machine", "✓ The login saved before is removed", "✓ Codex asks for the key itself, at its first start")
	if fileExistsLstat(key) {
		t.Error("the old key is still there, so Codex asks for none")
	}
}

// TestEachSavedLoginIsOffered: with a plan's login and a key saved, the person picks one of the two.
func TestEachSavedLoginIsOffered(t *testing.T) {
	f := onFixture(t, "fresh")
	noLogins(t)
	calls := standInCodex(t, f.Home, writesLogin)
	saveCodexLogin(t, f.Home)
	saveCodexKey(t, f.Home)
	t.Chdir(f.Home)
	code, out, errs := runGuide(t, "1\nc\n3\n2\n\n")
	if code != identity.ExitOK || calls() != "" {
		t.Fatalf("exit %d, Codex was started as %q\n%s\n%s", code, calls(), out, errs)
	}
	wantAll(t, "login", loginPart(t, out), "Which saved Codex login do you want to use?", "1. ChatGPT plan (Plus, Pro, Business)", "2. OpenAI API key", "3. Log in again", "✓ Logged in to Codex")
	if rules := savedRules(t, guideSample); !strings.Contains(rules, "api.openai.com:443") || strings.Contains(rules, "chatgpt.com") {
		t.Errorf("the rules are not the key's:\n%s", rules)
	}
}

// TestNoLoginWithoutItsLineInTheList: where the list of what Tego makes cannot be written, no removal would know of the
// login, so none is made.
func TestNoLoginWithoutItsLineInTheList(t *testing.T) {
	home := t.TempDir()
	write(t, filepath.Join(home, createdRel), "damaged")
	k := agentknow.ByProgram("codex").Kept("chatgpt")
	if err := makeKeptFolder(home, k); err == nil || !strings.Contains(err.Error(), "could not be written") ||
		!strings.Contains(err.Error(), "is not one this tego reads") || !strings.Contains(err.Error(), "move it away") {
		t.Errorf("error %v, want that the list could not be written, why, and what to do", err)
	}
	if fileExistsLstat(filepath.Join(home, k.Folder)) {
		t.Error("the folder was made all the same")
	}
}

// TestTheLineComesBeforeTheFolder: whatever stops setup between the two, no folder of Tego's is without its line, for the
// next setup would take it for the person's.
func TestTheLineComesBeforeTheFolder(t *testing.T) {
	if testutil.RerunAsOrdinaryUser(t) {
		return // root writes in a closed folder
	}
	home := t.TempDir()
	k := agentknow.ByProgram("codex").Kept("chatgpt")
	above := filepath.Join(home, path.Dir(k.Folder))
	if err := os.MkdirAll(above, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(above, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(above, 0o755) })
	if err := makeKeptFolder(home, k); err == nil || !createdListed(home, createdLogin, filepath.Join(home, k.Folder)) {
		t.Errorf("error %v, listed %v, want no folder and its line there already", err, createdListed(home, createdLogin, filepath.Join(home, k.Folder)))
	}
}

// TestSettingsThatKeepTheLoginElsewhere: only the line that names another place is changed.
func TestSettingsThatKeepTheLoginElsewhere(t *testing.T) {
	k := agentknow.ByProgram("codex").Kept("chatgpt")
	for name, tc := range map[string]struct{ is, want string }{
		"no such line":      {"model = \"x\"\n", ""},
		"a file":            {"cli_auth_credentials_store = \"file\" # Tego's\n", ""},
		"a file, unspaced":  {"cli_auth_credentials_store='file'\r\n", ""},
		"the keyring":       {"a = 1\ncli_auth_credentials_store = \"keyring\" # mine\n[b]\nc = 2\n", "a = 1\n" + keptInFile + "\n[b]\nc = 2\n"},
		"as Codex sees fit": {"  \"cli_auth_credentials_store\" = 'auto'", keptInFile},
		"another setting":   {"mcp_oauth_credentials_store = \"keyring\"\n", ""},
	} {
		home := t.TempDir()
		write(t, filepath.Join(home, k.Folder, "config.toml"), tc.is)
		put, err := keepInFile(home, k)
		b, _ := os.ReadFile(filepath.Join(home, k.Folder, "config.toml"))
		want := tc.want
		if want == "" {
			want = tc.is
		}
		if err != nil || put != (tc.want != "") || string(b) != want {
			t.Errorf("%s: changed %v, %v, now %q, want %q", name, put, err, b, want)
		}
	}
}

// TestASavedLoginIsMadeReadyToo: Enter with a saved login checks the folder as a new sign-in does: settings that look for
// the login elsewhere are put right, a link in the folder's place is refused, and so is a folder in the login's.
func TestASavedLoginIsMadeReadyToo(t *testing.T) {
	setUp := func(t *testing.T) (home string, calls func() string) {
		f := onFixture(t, "fresh")
		noLogins(t)
		calls = standInCodex(t, f.Home, writesLogin)
		t.Chdir(f.Home)
		return f.Home, calls
	}
	t.Run("settings", func(t *testing.T) {
		home, calls := setUp(t)
		saveCodexLogin(t, home)
		write(t, filepath.Join(home, planFolder, "config.toml"), "cli_auth_credentials_store = \"keyring\"\n")
		code, out, errs := runGuide(t, "1\n\n")
		if code != identity.ExitOK || calls() != "" {
			t.Fatalf("exit %d, Codex was started as %q\n%s\n%s", code, calls(), out, errs)
		}
		wantAll(t, "login", loginPart(t, out), "looked for the login in another place")
		if b, err := os.ReadFile(filepath.Join(home, planFolder, "config.toml")); err != nil || string(b) != keptInFile+"\n" {
			t.Errorf("the settings: %q %v", b, err)
		}
	})
	t.Run("settings Tego cannot read", func(t *testing.T) {
		home, _ := setUp(t)
		saveCodexLogin(t, home)
		if err := os.Symlink("elsewhere.toml", filepath.Join(home, planFolder, "config.toml")); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runGuide(t, "1\n\n")
		if code != identity.ExitOK {
			t.Fatalf("exit %d\n%s\n%s", code, out, errs)
		}
		wantAll(t, "login", loginPart(t, out), "Tego could not check Codex's settings", keptInFile)
	})
	t.Run("a link", func(t *testing.T) {
		home, calls := setUp(t)
		saveCodexLogin(t, home)
		moved := filepath.Join(home, "elsewhere")
		if err := os.Rename(filepath.Join(home, planFolder), moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(moved, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, filepath.Join(home, planFolder)); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runGuide(t, "1\n\n")
		if code == identity.ExitOK || !strings.Contains(out+errs, "is a link or a file") || calls() != "" {
			t.Errorf("exit %d, Codex was started as %q\n%s\n%s", code, calls(), out, errs)
		}
		if st, err := os.Stat(moved); err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("the place behind the link changed: %v %v", st, err)
		}
	})
	t.Run("a folder in the login's place", func(t *testing.T) {
		home, calls := setUp(t)
		if err := os.MkdirAll(filepath.Join(home, planFolder, "auth.json"), 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, errs := runGuide(t, "3\n1\n\n1\n")
		if code == identity.ExitOK || !strings.Contains(out+errs, "~/"+planFolder+"/auth.json is a folder") || calls() != "" {
			t.Errorf("exit %d, Codex was started as %q, want the reason before any sign-in\n%s\n%s", code, calls(), out, errs)
		}
	})
}

// TestTheOtherWayToSignIn: once a sign-in left no login, the way the computer did not look made for is offered too: a
// workspace may allow no codes, and a terminal opened at the desk may be used from another computer.
func TestTheOtherWayToSignIn(t *testing.T) {
	for name, tc := range map[string]struct {
		ssh, first, second, row, says string
	}{
		"a desktop": {"", "login", "login --device-auth", "3. ChatGPT plan (Plus, Pro, Business), with a code", "Codex shows a link and a code."},
		"over SSH":  {"192.0.2.1 5 192.0.2.2 22", "login --device-auth", "login", "3. ChatGPT plan (Plus, Pro, Business), in a browser", "ssh -L 1455:localhost:1455 NAME"},
	} {
		t.Run(name, func(t *testing.T) {
			f := onFixture(t, "fresh")
			noLogins(t)
			calls := standInCodex(t, f.Home, `if [ ! -e "$H/tried" ]; then : > "$H/tried"; exit 1; fi; `+writesLogin)
			t.Setenv("SSH_CONNECTION", tc.ssh)
			t.Chdir(f.Home)
			code, out, errs := runGuide(t, "3\n1\n\n1\n3\n")
			if code != identity.ExitOK {
				t.Fatalf("exit %d\n%s\n%s", code, out, errs)
			}
			before, after, _ := strings.Cut(loginPart(t, out), "Tego asks again.")
			if strings.Contains(before, tc.row) {
				t.Errorf("the first question offers it already:\n%s", before)
			}
			wantAll(t, "the second question", after, tc.row, "4. Choose another agent", tc.says, "✓ Logged in to Codex")
			first, second, _ := strings.Cut(calls(), "\n")
			if !strings.HasPrefix(first, tc.first+" CODEX_HOME=") || !strings.HasPrefix(second, tc.second+" CODEX_HOME=") {
				t.Errorf("Codex was started as\n%swant %q, then %q", calls(), tc.first, tc.second)
			}
		})
	}
}

// TestAFolderThatWasThereIsNotTegos: a person makes the folder by hand, as examples/agents/codex-chatgpt.yaml says, and
// then signs in again with tego setup: the list does not call it Tego's, so the removal keeps it and names it.
func TestAFolderThatWasThereIsNotTegos(t *testing.T) {
	r := newRig(t)
	write(t, r.path(planFolder+"/auth.json"), "{}")
	if err := makeKeptFolder(r.home, agentknow.ByProgram("codex").Kept("chatgpt")); err != nil {
		t.Fatal(err)
	}
	if createdListed(r.home, createdLogin, r.path(planFolder)) {
		t.Error("the person's folder is listed as Tego's")
	}
	if code := r.everythingYes(); code != identity.ExitOK {
		t.Fatalf("exit %d\n%s", code, r.out)
	}
	wantAll(t, "uninstall", r.out.String(), "~/"+planFolder+": not removed: it is not in the list of what Tego made. It may hold Codex's login. To remove it: rm -r ~/"+planFolder)
	if !r.exists(planFolder + "/auth.json") {
		t.Error("the person's folder is gone")
	}
}

// TestNoLoginThroughALink: a link where the folder should be is refused, and the place it leads to stays as it is. A link
// further up is the person's own way to keep things on another disk.
func TestNoLoginThroughALink(t *testing.T) {
	r := newRig(t)
	k := agentknow.ByProgram("codex").Kept("chatgpt")
	elsewhere := r.path("elsewhere")
	for _, d := range []string{elsewhere, r.path("disk/tego"), r.path(".local/share")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(r.path("disk/tego"), r.path(path.Dir(planFolder))); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, r.path(planFolder)); err != nil {
		t.Fatal(err)
	}
	if err := makeKeptFolder(r.home, k); err == nil || !strings.Contains(err.Error(), "~/"+planFolder+" is a link or a file") {
		t.Errorf("error %v, want that it is a link", err)
	}
	st, err := os.Stat(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	if left, err := os.ReadDir(elsewhere); err != nil || len(left) != 0 || st.Mode().Perm() != 0o755 {
		t.Errorf("the place behind the link changed: %v, mode %v, %v", left, st.Mode().Perm(), err)
	}
	if err := os.Remove(r.path(planFolder)); err != nil {
		t.Fatal(err)
	}
	if err := makeKeptFolder(r.home, k); err != nil || !r.exists("disk/tego/codex-chatgpt/config.toml") {
		t.Errorf("beneath the person's own link: %v", err)
	}
}

// TestUninstallRemovesTheLoginSetupMade: a plain removal takes the login and leaves the settings and sessions, which are
// the person's to give up; --everything takes the folder; one with nothing but the login goes at once. A list line that
// names another folder is refused, and a sign-in that never finished leaves nothing.
func TestUninstallRemovesTheLoginSetupMade(t *testing.T) {
	plain := func(r *uninstallRig) int {
		r.env.yes = true
		return r.run("")
	}
	for _, tc := range []struct {
		name          string
		used          bool
		run           func(*uninstallRig) int
		says          []string
		folder, login bool // what is there afterwards
		own           bool // so is ~/.local/share/tego
	}{
		{"plain", true, plain, []string{"~/" + planFolder + "/auth.json (Codex's login from tego setup)",
			"Kept: ~/" + planFolder + ", with Codex's settings and sessions. To remove it: rm -r ~/" + planFolder}, true, false, true},
		{"plain, never run", false, plain, []string{"~/" + planFolder + " (Codex's login from tego setup)"}, false, false, false},
		{"everything", true, (*uninstallRig).everythingYes, []string{"~/" + planFolder + " (Codex's settings and sessions under Tego)",
			"~/.codex: not removed: the list's entry is not one Tego could have written"}, false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			if err := makeKeptFolder(r.home, agentknow.ByProgram("codex").Kept("chatgpt")); err != nil {
				t.Fatal(err)
			}
			write(t, r.path(planFolder+"/auth.json"), "{}")
			if tc.used {
				write(t, r.path(planFolder+"/sessions/2026/s.jsonl"), "{}")
			}
			write(t, r.path(".codex/auth.json"), "{}")
			write(t, r.path(".tego/"+signInFolders+"7/auth.json"), "{}")
			recordCreated(r.home, createdThing{Kind: createdLogin, Path: r.path(".codex")})
			if code := tc.run(r); code != identity.ExitOK {
				t.Fatalf("exit %d\n%s", code, r.out)
			}
			wantAll(t, "uninstall", r.out.String(), tc.says...)
			if r.exists(planFolder) != tc.folder || r.exists(planFolder+"/auth.json") != tc.login || !r.exists(".codex/auth.json") || r.exists(".tego/"+signInFolders+"7") {
				t.Errorf("folder there %v, login %v, ~/.codex %v, unfinished sign-in %v\n%s", r.exists(planFolder),
					r.exists(planFolder+"/auth.json"), r.exists(".codex/auth.json"), r.exists(".tego/"+signInFolders+"7"), r.out)
			}
			if own := path.Dir(planFolder); r.exists(own) != tc.own {
				t.Errorf("~/%s there %v, want %v\n%s", own, r.exists(own), tc.own, r.out)
			}
		})
	}
}

// TestUninstallTakesTheLoginFromAnotherDisk: with ~/.local/share a link of the person's to another disk, the login goes as
// any other. Where the link leads elsewhere by then, what lies there is not Tego's: it stays, and the reason is said once.
func TestUninstallTakesTheLoginFromAnotherDisk(t *testing.T) {
	for _, moved := range []bool{false, true} {
		r := newRig(t)
		disk, other := t.TempDir(), t.TempDir()
		if err := os.MkdirAll(r.path(".local"), 0o755); err != nil {
			t.Fatal(err)
		}
		link := func(to string) {
			_ = os.Remove(r.path(".local/share"))
			if err := os.Symlink(to, r.path(".local/share")); err != nil {
				t.Fatal(err)
			}
		}
		link(disk)
		if err := makeKeptFolder(r.home, agentknow.ByProgram("codex").Kept("chatgpt")); err != nil {
			t.Fatal(err)
		}
		write(t, r.path(planFolder+"/auth.json"), "{}")
		if moved {
			write(t, filepath.Join(other, "tego/codex-chatgpt/auth.json"), "{}")
			link(other)
		}
		if code := r.everythingYes(); code != identity.ExitOK {
			t.Fatalf("exit %d\n%s", code, r.out)
		}
		out := r.out.String()
		if !moved {
			if fileExistsLstat(filepath.Join(disk, "tego")) || r.exists(createdRel) || strings.Contains(out, "not removed") {
				t.Errorf("the folder there %v, the list there %v\n%s", fileExistsLstat(filepath.Join(disk, "tego")), r.exists(createdRel), out)
			}
			continue
		}
		wantAll(t, "uninstall", out, "~/"+planFolder+": not removed: a link leads out of your home, to "+other+"/tego/codex-chatgpt, and Tego has no record of making it there.")
		if !fileExistsLstat(filepath.Join(other, "tego/codex-chatgpt/auth.json")) || strings.Count(out, "~/"+planFolder+": not removed") != 1 {
			t.Errorf("what another link leads to is gone, or two reasons are given:\n%s", out)
		}
	}
}
