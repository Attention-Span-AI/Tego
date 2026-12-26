// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// Step 2 for an agent whose login is a file in a folder of its own (Codex). The agent signs in itself, before the run
// and outside its rules: inside a run its sign-in cannot listen for the browser's answer. The kept folder is never the
// one the person uses in the home, and the rules let the agent write there, since it renews the login.
//
// So what is in the kept folder is a run's to choose: its settings, a .env file the agent loads, a link in the login's
// place. A program outside the rules must not start from that. The sign-in works in a new folder under ~/.tego, which no
// run can read or write (R6a), and Tego puts the login it leaves there into the kept folder.

const (
	// keptLoginMax is far more than a login file holds.
	keptLoginMax = 1 << 20
	// signInFolders begins the name, in ~/.tego, of the folder one sign-in works in.
	signInFolders = "agent-sign-in-"
	// keptInFile is the setting that makes Codex keep its login in a file (developers.openai.com/codex/auth).
	keptInFile = `cli_auth_credentials_store = "file"`
	// keptSettings are the settings Tego gives Codex: no first screen that offers an update, which no run can install,
	// and a login that is a file whatever the machine's own settings say.
	keptSettings = "# Written by tego setup.\ncheck_for_update_on_startup = false\n" + keptInFile + "\n"
)

// keptStore matches a line of Codex's settings that says where the login is, and keptStoreFile one that says a file.
var (
	keptStore     = regexp.MustCompile(`(?m)^[ \t]*["']?cli_auth_credentials_store["']?[ \t]*=.*$`)
	keptStoreFile = regexp.MustCompile(`=[ \t]*["']file["']\s*(#.*)?$`)
)

// errNoKeptLogin marks a login file that is there and holds no login.
var errNoKeptLogin = errors.New("it holds no login")

// keptRel is the login file of k, relative to the home.
func keptRel(k *agentknow.KeptLogin) string { return k.Folder + "/" + k.File }

// keptLogin is the login k's folder holds under home: a file only this account can read, with JSON that is not empty.
func keptLogin(home string, k *agentknow.KeptLogin) ([]byte, error) {
	return readLogin(home, keptRel(k), true)
}

// readLogin is the login in the file rel under home: the caller's own regular file, closed to everybody else when closed
// says so, with JSON that is not empty.
func readLogin(home, rel string, closed bool) ([]byte, error) {
	b, err := readGuideDataMax(home, rel, closed, keptLoginMax)
	if err != nil {
		return nil, err
	}
	var fields map[string]any
	if json.Unmarshal(b, &fields) != nil || len(fields) == 0 {
		return nil, errNoKeptLogin
	}
	return b, nil
}

// readyKept makes k's folder one that a sign-in, or a run with the login that is there, can use, and says what it had to
// put right.
func (g *walk) readyKept(a guideAgent, k *agentknow.KeptLogin, home string) error {
	if err := makeKeptFolder(home, k); err != nil {
		return fmt.Errorf("the folder for %s's login: %w", a.label, err)
	}
	switch put, err := keepInFile(home, k); {
	case err != nil:
		g.todo("Tego could not check " + a.label + "'s settings in ~/" + k.Folder + "/config.toml: " + record.Printable(err.Error()))
		g.detail("If " + a.label + " asks for a login at every start, put this line in it: " + keptInFile)
	case put:
		g.detail(a.label + "'s settings in ~/" + k.Folder + " looked for the login in another place. Tego changed that one line: " + keptInFile)
	}
	return nil
}

// makeKeptFolder makes k's folder under home where there is none, closed to everybody else, with Tego's settings in it.
// Only a folder made here is in the list tego uninstall goes by, and its line comes first: without the line no login is
// made. A folder that is there already is the person's, or a run's.
func makeKeptFolder(home string, k *agentknow.KeptLogin) error {
	if err := makeRecordedFolders(home, path.Dir(k.Folder)); err != nil {
		return err
	}
	at := filepath.Join(home, k.Folder)
	switch st, err := os.Lstat(at); {
	case errors.Is(err, fs.ErrNotExist):
		if err := listCreated(home, createdThing{Kind: createdLogin, Path: at}); err != nil {
			return fmt.Errorf("the list of what Tego makes (~/%s) could not be written, so no login was made (%w). When that file is damaged, "+
				"move it away and run tego setup again", createdRel, err)
		}
		if err := os.Mkdir(at, 0o700); err != nil {
			return err
		}
	case err != nil:
		return err
	case !st.IsDir():
		// Through a link the login would lie in a folder of another name, which other agents may be allowed to read.
		return fmt.Errorf("~/%s is a link or a file, and Tego keeps a login only in a folder of its own: move it away, then run tego setup again", k.Folder)
	}
	if st, err := os.Lstat(filepath.Join(home, keptRel(k))); err == nil && st.IsDir() {
		return fmt.Errorf("~/%s is a folder, and the login is a file of that name: move it away, then run tego setup again", keptRel(k))
	}
	if err := inKeptFolder(home, k, func(fd int) error { return unix.Fchmod(fd, 0o700) }); err != nil { // a run that finds none makes it open to all
		return err
	}
	settings := k.Folder + "/config.toml"
	if fileExistsLstat(filepath.Join(home, settings)) {
		return nil
	}
	return replaceGuideFile(home, settings, []byte(keptSettings), 0o600)
}

// keepInFile makes the settings in k's folder keep the login in its file, and reports whether they named another place (a
// run may change them, or the person copied their own): the agent would find no login there and ask at every start.
// Settings that name no place are fine, since the file is Codex's own choice.
func keepInFile(home string, k *agentknow.KeptLogin) (put bool, err error) {
	settings := k.Folder + "/config.toml"
	text, err := readGuideDataMax(home, settings, false, keptLoginMax)
	if err != nil {
		return false, err
	}
	fixed := keptStore.ReplaceAllFunc(text, func(line []byte) []byte {
		if keptStoreFile.Match(line) {
			return line
		}
		return []byte(keptInFile)
	})
	if bytes.Equal(fixed, text) {
		return false, nil
	}
	return true, replaceGuideFile(home, settings, fixed, 0o600)
}

// inKeptFolder does something through k's open folder under home, which must be the caller's own.
func inKeptFolder(home string, k *agentknow.KeptLogin, do func(fd int) error) error {
	dir, err := guideParent(home, keptRel(k), false)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }() // nothing is written through it
	return sys.FileDo(dir, do)
}

// dropKeptLogin removes the login file k's folder holds, so that the agent asks for a new one, and reports whether there
// was one.
func dropKeptLogin(home string, k *agentknow.KeptLogin) (dropped bool, err error) {
	err = inKeptFolder(home, k, func(fd int) error {
		err := unix.Unlinkat(fd, k.File, 0)
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		dropped = err == nil
		return err
	})
	return dropped, err
}

// openSignIn makes the folder one sign-in works in and returns its path under home and what removes it. It first removes
// what sign-ins that never ended left behind (the computer went off); a folder another tego setup works in is locked. The
// lock on ~/.tego is for the moment in which a new folder has none yet.
func openSignIn(home string) (rel string, done func(), err error) {
	state, err := guideParent(home, ".tego/"+signInFolders, true)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = state.Close() }() // and with it the lock
	if err := sys.Flock(state, unix.LOCK_EX); err != nil {
		return "", nil, err
	}
	for _, left := range signInsLeft(state.Name()) {
		_ = os.RemoveAll(left) // what stays is still out of every run's reach, and the next sign-in tries again
	}
	at, err := os.MkdirTemp(state.Name(), signInFolders)
	if err != nil {
		return "", nil, err
	}
	lock, err := os.Open(at)
	if err == nil {
		done = func() {
			_ = os.RemoveAll(at)
			_ = lock.Close()
		}
		if err = sys.Flock(lock, unix.LOCK_EX|unix.LOCK_NB); err == nil {
			err = os.WriteFile(filepath.Join(at, "config.toml"), []byte(keptSettings), 0o600)
		}
		if err != nil {
			done()
		}
	}
	return ".tego/" + filepath.Base(at), done, err
}

// signInsLeft are what sign-ins that never ended left under state (~/.tego): the folders no tego setup works in now, and
// the copies of a saved login that were never renamed into its place. A younger copy may be one that is being written.
func signInsLeft(state string) []string {
	ents, err := os.ReadDir(state)
	if err != nil {
		return nil
	}
	var left []string
	for _, e := range ents {
		at := filepath.Join(state, e.Name())
		if st, err := e.Info(); err == nil && st.Mode().IsRegular() && strings.HasPrefix(e.Name(), guideCopies) && time.Since(st.ModTime()) > time.Hour {
			left = append(left, at)
		}
		if !e.IsDir() || !strings.HasPrefix(e.Name(), signInFolders) {
			continue
		}
		f, err := os.Open(at)
		if err != nil {
			continue
		}
		if sys.Flock(f, unix.LOCK_EX|unix.LOCK_NB) == nil {
			left = append(left, at)
		}
		_ = f.Close() // and with it the lock
	}
	return left
}

// signInKept makes sure a has a login in a folder of its own and returns it. A login that is there is offered first; a
// sign-in that leaves none asks again; the last answer goes back to the first question (errGuideBack).
func (g *walk) signInKept(ctx context.Context, a guideAgent, home string) (guideLogin, error) {
	known := agentknow.ByProgram(a.command)
	asked := a.logins
	for {
		if l, ok, err := g.keptAlready(a, known, home); ok || err != nil {
			return l, err
		}
		l, err := g.pickLogin(a)
		if err != nil {
			return guideLogin{}, err
		}
		k := known.Kept(l.kept)
		if err := g.readyKept(a, k, home); err != nil {
			return guideLogin{}, err
		}
		if k.SignIn == nil {
			// The agent asks only where it finds no login.
			dropped, err := dropKeptLogin(home, k)
			if err != nil {
				return guideLogin{}, fmt.Errorf("the login %s has in ~/%s: %w", a.label, keptRel(k), err)
			}
			if dropped {
				g.ok("The login saved before is removed")
			}
			g.ok(a.label + " asks for the key itself, at its first start")
			for _, line := range l.notes {
				g.detail(line)
			}
			g.detail(a.label + " keeps the key in ~/" + k.Folder + ".")
			return l, nil
		}
		why, err := g.keptSignIn(ctx, a, l, known, home)
		switch {
		case err != nil:
			return guideLogin{}, err
		case why == "":
			g.ok("Logged in to " + a.label)
			g.detail("The login is in ~/" + k.Folder + ", which only your account can open. " + a.label + " renews it there.")
			return l, nil
		}
		g.todo(a.label + "'s sign-in ended without a login. Tego asks again.")
		g.detail(why)
		if !l.otherWay {
			a.logins = append(slices.Clone(asked), l.byTheOtherWay(browserHere()))
		}
	}
}

// byTheOtherWay is l signed in the way browserHere speaks against, offered once the first way left no login: a workspace
// may allow no codes, and a terminal opened at the desk may be used from another computer.
func (l guideLogin) byTheOtherWay(here bool) guideLogin {
	l.otherWay = true
	if here {
		l.label, l.desc = l.label+", with a code", "Open the link on any device and type a code there"
	} else {
		l.label, l.desc = l.label+", in a browser", "On the computer you connect from; needs one more ssh command"
	}
	return l
}

// keptAlready offers the logins a's folders hold: the one the person keeps, and true.
func (g *walk) keptAlready(a guideAgent, known *agentknow.Agent, home string) (guideLogin, bool, error) {
	var held []guideLogin
	for _, l := range a.logins {
		if _, err := keptLogin(home, known.Kept(l.kept)); err == nil && !l.otherWay {
			held = append(held, l)
		}
	}
	question, items := "Use your saved "+a.label+" login?", make([]choice, 0, len(held)+1)
	switch len(held) {
	case 0:
		return guideLogin{}, false, nil
	case 1:
		items = append(items, choice{name: "Yes", desc: held[0].label + ", saved on this machine", recommended: true})
	default:
		question = "Which saved " + a.label + " login do you want to use?"
		for i, l := range held {
			items = append(items, choice{name: l.label, desc: "Saved on this machine", recommended: i == 0})
		}
	}
	pick, err := g.chooseOne(question, append(items, choice{name: "Log in again", desc: "Asks how; replaces the saved login of that kind"}))
	if err != nil || pick == len(held) {
		return guideLogin{}, false, err
	}
	if err := g.readyKept(a, known.Kept(held[pick].kept), home); err != nil {
		return guideLogin{}, false, err
	}
	g.ok("Logged in to " + a.label)
	return held[pick], true, nil
}

// keptSignIn runs the agent's own sign-in for l in a folder of its own, puts the login it leaves into the kept folder,
// and says why it left none, "" when it left one. The file decides: a sign-in may end well and write nothing, or be
// stopped once the login is there. One that leaves none changes nothing of what is kept.
func (g *walk) keptSignIn(ctx context.Context, a guideAgent, l guideLogin, known *agentknow.Agent, home string) (string, error) {
	k := known.Kept(l.kept)
	at, done, err := openSignIn(home)
	if err != nil {
		return "", fmt.Errorf("a folder for %s's sign-in: %w", a.label, err)
	}
	defer done()
	words, here := k.SignIn, browserHere()
	switch {
	case here && !l.otherWay:
		g.todo(a.label + " shows a link. Open it in a browser on this computer and sign in there.")
	case l.otherWay && !here:
		port := fmt.Sprint(known.SignInPorts[0])
		g.todo("In a second window on the computer you connect from, connect once more: ssh -L " + port + ":localhost:" + port + " NAME, with this computer's name.")
		g.detail("Leave it open. Then open the link " + a.label + " shows in the browser there, and sign in.")
	default:
		words = k.SignInElsewhere
		start := a.label
		if !here {
			start = "There is no browser here, so " + start
		}
		g.todo(start + " shows a link and a code. Open the link on any device, sign in, and type the code there.")
		g.detail(k.ElsewhereNote)
	}
	if g.tty {
		g.detail("Press Ctrl-C to leave the sign-in and come back to the question above.")
	}
	ended := g.handoff(func() error {
		return guideKeptSignIn(ctx, a.command, words, known.Needs.OwnEnv+"="+filepath.Join(home, at))
	})
	if ctx.Err() != nil {
		return "", errStopped
	}
	// The folder it lies in is Tego's alone, so the file's own mode does not matter; the kept copy is closed (0600).
	login, err := readLogin(home, at+"/"+k.File, false)
	command := a.command + " " + strings.Join(words, " ")
	switch {
	case err == nil:
		if err := replaceGuideSecret(home, keptRel(k), login); err != nil {
			return "", fmt.Errorf("~/%s: %w", keptRel(k), err)
		}
		return "", nil
	case ended != nil:
		return command + " " + keptSignInEnd(ended) + ".", nil
	case errors.Is(err, fs.ErrNotExist):
		return command + " ended without an error, but it saved no login.", nil
	case errors.Is(err, errNoKeptLogin):
		return command + " ended without an error, but the file it saved holds no login.", nil
	}
	return command + " ended without an error, but the login it saved cannot be used: " + record.Printable(err.Error()) + ".", nil
}

// browserHere reports whether a browser of the person's can open the link a sign-in shows and reach this computer with
// the answer: a desktop session, or a Linux inside a Mac or a Windows PC, whose browser reaches it. On a console there is
// none, and over SSH the person's browser is on another computer, also when the display is passed on.
func browserHere() bool {
	if setupHost() != hostLinux {
		return true
	}
	ssh := os.Getenv("SSH_CONNECTION") != "" || os.Getenv("SSH_CLIENT") != ""
	return !ssh && (os.Getenv("DISPLAY") != "" || os.Getenv("WAYLAND_DISPLAY") != "")
}

// keptSignInEnd says how a sign-in that failed ended. Ctrl-C ends it by the signal, or by the status a program that
// catches the signal gives.
func keptSignInEnd(err error) string {
	var exit interface {
		ExitCode() int
		Sys() any
	}
	if errors.As(err, &exit) {
		if ws, ok := exit.Sys().(syscall.WaitStatus); exit.ExitCode() == 130 || ok && ws.Signaled() && ws.Signal() == os.Interrupt {
			return "was stopped before it finished"
		}
	}
	return editorFailure(err)
}
