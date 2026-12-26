// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// agentEnvRel is where a saved sign-in lives, under home: one VAR='value' line per variable, mode 0600.
const agentEnvRel = ".config/tego/agent.env"

// agentEnvMax is the longest agent.env that is read: some two hundred sign-ins. The person's own programs can grow the
// file, and under sudo it is root that holds what was read.
const agentEnvMax = 64 << 10

// readAgentEnv reads the saved sign-ins' file under home (readGuideFile), up to agentEnvMax.
func readAgentEnv(home string) ([]byte, error) {
	return readGuideDataMax(home, agentEnvRel, true, agentEnvMax)
}

// signIn makes sure the agent has its login: a saved one the person keeps, one from this shell, or by asking for it.
func (g *walk) signIn(ctx context.Context, a guideAgent, home string) error {
	var vars []string
	for _, l := range a.logins {
		vars = append(vars, l.envVar)
	}
	found, again, err := g.existingLogin(a, home, vars)
	if found || err != nil {
		return err
	}
	login, token, err := g.chooseLogin(ctx, a, home)
	if err != nil {
		return err
	}
	if token, err = g.pasteToken(a, login, token); err != nil {
		return err
	}
	_ = os.Setenv(login.envVar, token)
	if login.setupToken {
		g.ok("Logged in to " + a.label)
	} else { // Tego asks nobody whether a pasted key is good
		g.ok("Your " + login.label + " is in place; " + a.label + " checks it when it starts")
	}
	if os.Getenv(saveLoginVar) != "0" {
		g.saveToken(home, login, token, vars)
		return nil
	}
	if again {
		if err := forgetLogins(home, vars); err != nil {
			g.bad("Couldn't remove the saved login: " + err.Error())
		}
	}
	g.detail("Not saved (" + saveLoginVar + "=0). Before each session, run: export " + login.envVar + "=<your token>")
	return nil
}

// saveLoginVar set to 0 keeps a login the person gives the guide out of agentEnvRel.
const saveLoginVar = "TEGO_SAVE_LOGIN"

// existingLogin says whether the agent already has a login: a saved one the person keeps, or one set in this shell.
// again is true for a person who asks to log in again. The saved login stays until the new one is there, so that
// leaving the sign-in loses nothing; only the shell's copy of it is unset.
func (g *walk) existingLogin(a guideAgent, home string, vars []string) (found, again bool, err error) {
	saved := readSavedLogins(home, g.out)
	for _, l := range a.logins {
		if saved[l.envVar] == "" {
			continue
		}
		pick, err := g.chooseOne("Use your saved "+a.label+" login?", []choice{
			{name: "Yes", desc: l.label + ", saved on this machine", recommended: true},
			{name: "Log in again", desc: "Replaces the saved login"},
		})
		if err != nil {
			return false, false, err
		}
		if pick == 0 {
			g.ok("Logged in to " + a.label)
			return true, false, nil
		}
		again = true
		for _, v := range vars {
			_ = os.Unsetenv(v) // the shell loaded the saved login; this login replaces it
		}
		break
	}
	for _, v := range vars {
		if os.Getenv(v) != "" {
			g.ok("Logged in to " + a.label)
			return true, false, nil
		}
	}
	return false, again, nil
}

// pickLogin asks how the person logs in to a. The choice is asked for every agent, one login or several, because it also
// holds the way back: a person with no account for this agent leaves here, or leaves its browser sign-in with Ctrl-C,
// and picks another agent (errGuideBack).
func (g *walk) pickLogin(a guideAgent) (guideLogin, error) {
	items := make([]choice, 0, len(a.logins)+1)
	for i, l := range a.logins {
		items = append(items, choice{name: l.label, desc: l.desc, recommended: i == 0})
	}
	items = append(items, choice{name: "Choose another agent", desc: "Back to the first question, without an account"})
	pick, err := g.chooseOne("How do you want to log in to "+a.label+"?", items)
	if err != nil {
		return guideLogin{}, err
	}
	if pick == len(a.logins) {
		return guideLogin{}, errGuideBack
	}
	return a.logins[pick], nil
}

// chooseLogin asks how the person logs in (pickLogin), and for a browser sign-in runs the agent's own (claude
// setup-token) and returns the token it printed, or "" when none could be read.
func (g *walk) chooseLogin(ctx context.Context, a guideAgent, home string) (login guideLogin, token string, err error) {
	for {
		if login, err = g.pickLogin(a); err != nil {
			return guideLogin{}, "", err
		}
		if !login.setupToken {
			return login, "", nil
		}
		g.todo("Open the link " + a.label + " shows, log in, and paste the code back here.")
		if g.tty {
			g.detail("Press Ctrl-C to leave the sign-in and come back to the question above.")
		}
		got, err := g.setupToken(ctx, a.command, home)
		if err != nil {
			if ctx.Err() != nil {
				return guideLogin{}, "", errStopped
			}
			g.todo(a.label + "'s sign-in ended without a login. Tego asks again.")
			g.detail(record.Printable(err.Error()))
			continue
		}
		return login, got, nil
	}
}

// pasteToken is the login's token: the one the browser sign-in printed, or one the person pastes, with the reason
// when the guide could not read it off the screen.
func (g *walk) pasteToken(a guideAgent, login guideLogin, token string) (string, error) {
	q, example := "Paste your "+login.label, login.example
	if login.setupToken {
		q, example = "Paste the token "+a.label+" printed", "sk-ant-oat01-…"
		if token == "" {
			// Tego reads the token off the screen through script(1); where there is none it cannot, and says why it asks.
			if _, err := guideLookPath("script"); err != nil {
				g.detail("Tego reads the token through script, which this machine does not have, so copy the token " + a.label + " printed and paste it here.")
			}
		}
	}
	if token == "" {
		var err error
		if token, err = g.typeText(q, example, true, validToken); err != nil {
			return "", err
		}
	}
	return strings.TrimSpace(token), nil
}

// saveToken saves the login for later sessions in place of the agent's saved ones (vars) and, when the shell exported an
// older one that would still win over the saved replacement, remembers to tell the person to unset it (the guide can
// change its own environment, but not the shell's).
func (g *walk) saveToken(home string, login guideLogin, token string, vars []string) {
	if err := saveLogin(home, login.envVar, token, vars...); err != nil {
		g.bad("Couldn't save the login: " + err.Error())
		g.detail("Before each session, run: export " + login.envVar + "=<your token>")
		return
	}
	g.detail("Saved in ~/" + agentEnvRel + ", which only you can open.")
	g.detail("To remove it, delete the line " + login.envVar + " there. Another login: tego setup, c, Login.")
	saved := readSavedLogins(home, nil)
	for _, name := range vars {
		if old, set := g.startLogins[name]; set && old != saved[name] {
			g.unsetLogins = append(g.unsetLogins, name)
		}
	}
}

// validToken accepts one line with no quote, which saveLogin writes inside single quotes.
func validToken(s string) error {
	s = strings.TrimSpace(s)
	switch {
	case s == "":
		return errors.New("paste the token")
	case strings.ContainsAny(s, "'\n\r"):
		return errors.New("that doesn't look like a token")
	}
	return nil
}

// forgetLogins removes vars from the agent.env file, leaving the other agents' logins.
func forgetLogins(home string, vars []string) error {
	b, err := readAgentEnv(home)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		name, _, _ := strings.Cut(l, "=")
		if l != "" && !containsString(vars, name) {
			keep = append(keep, l)
		}
	}
	text := ""
	if len(keep) > 0 {
		text = strings.Join(keep, "\n") + "\n"
	}
	return replaceGuideSecret(home, agentEnvRel, []byte(text))
}

// saveLogin writes envVar's value to the agent.env file (mode 0600), in place of that variable's line and of those of
// replaces. It touches no shell start-up file: tego run reads the file itself (loadRunSavedLogins), so the sign-in reaches
// the agent Tego starts and no other program.
//
// The other lines are the other agents' logins, and they stay, also those of a file that others could read, as a copy or a
// restore leaves it; the new file is closed. A file that others could change is refused and left as it is: a login
// somebody else put there would send an agent's work to their account.
func saveLogin(home, envVar, value string, replaces ...string) error {
	if err := validToken(value); err != nil {
		return err
	}
	old, err := readAgentEnv(home)
	switch {
	case errors.Is(err, errReadableGuideFile):
		old, err = readGuideDataMax(home, agentEnvRel, false, agentEnvMax)
	case errors.Is(err, errChangeableGuideFile):
		return fmt.Errorf("%w. Look through it, then close it with chmod 600 ~/%s and run tego setup again", err, agentEnvRel)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errUnsafeGuideFile) {
		return err
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
		name, _, _ := strings.Cut(l, "=")
		if l != "" && name != envVar && !containsString(replaces, name) {
			keep = append(keep, l)
		}
	}
	keep = append(keep, envVar+"='"+value+"'")
	return replaceGuideSecret(home, agentEnvRel, []byte(strings.Join(keep, "\n")+"\n"))
}
