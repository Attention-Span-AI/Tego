// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"os"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// agentEnvRel is where a saved sign-in lives, under home: one VAR='value' line per variable, mode 0600.
const agentEnvRel = ".config/tego/agent.env"

// signIn makes sure the agent has its login: a saved one the person keeps, one from this shell, or by asking for it.
func (g *walk) signIn(ctx context.Context, a guideAgent, home string) (int, error) {
	var vars []string
	for _, l := range a.logins {
		vars = append(vars, l.envVar)
	}
	if found, err := g.existingLogin(a, home, vars); found || err != nil {
		return identity.ExitOK, err
	}
	login, token, err := g.chooseLogin(ctx, a, home)
	if err != nil {
		return 0, err
	}
	if token, err = g.pasteToken(a, login, token); err != nil {
		return 0, err
	}
	_ = os.Setenv(login.envVar, token)
	g.ok("Logged in to " + a.label)
	pick, err := g.chooseOne("Save the login for later sessions?",
		yesNoItems("Stays on this machine, readable only by you and by no agent Tego runs", "Asks again next time", true))
	if err != nil {
		return 0, err
	}
	if pick == 0 {
		g.saveToken(home, login, token, vars)
	} else {
		g.detail("Before each session, run: export " + login.envVar + "=<your token>")
	}
	return identity.ExitOK, nil
}

// existingLogin says whether the agent already has a login: a saved one the person keeps, or one set in this shell.
// A person who asks to log in again has the saved login forgotten, and the shell's copy of it unset.
func (g *walk) existingLogin(a guideAgent, home string, vars []string) (bool, error) {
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
			return false, err
		}
		if pick == 0 {
			g.ok("Logged in to " + a.label)
			return true, nil
		}
		if err := forgetLogins(home, vars); err != nil {
			g.bad("Couldn't remove the saved login: " + err.Error())
		}
		for _, v := range vars {
			_ = os.Unsetenv(v) // the shell loaded the saved login; this login replaces it
		}
		break
	}
	for _, v := range vars {
		if os.Getenv(v) != "" {
			g.ok("Logged in to " + a.label)
			return true, nil
		}
	}
	return false, nil
}

// chooseLogin asks how the person logs in, and for a browser sign-in runs the agent's own (claude setup-token) and
// returns the token it printed, or "" when none could be read. The choice is asked for every agent, one login or
// several, because it also holds the way back: a person with no account for this agent leaves here, or leaves its
// browser sign-in with Ctrl-C, and picks another agent (errGuideBack).
func (g *walk) chooseLogin(ctx context.Context, a guideAgent, home string) (login guideLogin, token string, err error) {
	for {
		items := make([]choice, 0, len(a.logins)+1)
		for i, l := range a.logins {
			items = append(items, choice{name: l.label, desc: l.desc, recommended: i == 0})
		}
		items = append(items, choice{name: "Choose another agent", desc: "Back to the first question, without an account"})
		pick, err := g.chooseOne("How do you want to log in to "+a.label+"?", items)
		if err != nil {
			return guideLogin{}, "", err
		}
		if pick == len(a.logins) {
			return guideLogin{}, "", errGuideBack
		}
		login = a.logins[pick]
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

// saveToken saves the login for later sessions and, when the shell exported an older one that would still win over
// the saved replacement, remembers to tell the person to unset it (the guide can change its own environment, but not
// the shell's).
func (g *walk) saveToken(home string, login guideLogin, token string, vars []string) {
	if err := saveLogin(home, login.envVar, token); err != nil {
		g.bad("Couldn't save the login: " + err.Error())
		g.detail("Before each session, run: export " + login.envVar + "=<your token>")
		return
	}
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
	b, err := readGuideFile(home, agentEnvRel)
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

// saveLogin writes envVar's value to the agent.env file (mode 0600, replacing that variable's line). It touches no shell
// start-up file: tego run reads the file itself (loadRunSavedLogins), so the sign-in reaches the agent Tego starts and no
// other program.
func saveLogin(home, envVar, value string) error {
	if err := validToken(value); err != nil {
		return err
	}
	old, err := readGuideFile(home, agentEnvRel)
	if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, errUnsafeGuideFile) {
		return err
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
		if l != "" && !strings.HasPrefix(l, envVar+"=") {
			keep = append(keep, l)
		}
	}
	keep = append(keep, envVar+"='"+value+"'")
	return replaceGuideSecret(home, agentEnvRel, []byte(strings.Join(keep, "\n")+"\n"))
}
