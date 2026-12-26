// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// oldBashrcLine is the line the v0.2.0 release candidates of tego setup added to ~/.bashrc. It loaded the saved sign-ins
// into every new shell, so a variable such as CLAUDE_CODE_OAUTH_TOKEN reached every program the person started, their
// own Claude Code included, which then used it instead of its own login, and kept doing so after Tego was removed.
// Tego does not write it, and tego run reads the saved sign-ins itself (loadRunSavedLogins). This copy exists to find
// the line a person still has, in tego setup (which removes it), in tego run and tego doctor (which name the command)
// and in tego uninstall.
const oldBashrcLine = `[ -f "$HOME/.config/tego/agent.env" ] && { set -a; . "$HOME/.config/tego/agent.env"; set +a; } # added by tego start`

// oldLineFile is the start-up file the old line lives in.
const oldLineFile = ".bashrc"

// oldLineCommand is what removes the old line, as the notices name it.
const oldLineCommand = "tego setup"

// resolveStartupFile is the folder and name a start-up file really lives under, following a link the way the guide's
// own writes do: a ~/.bashrc that links into a dotfiles folder stays a link, and the edit lands in the file it names.
func resolveStartupFile(home, rel string) (rcHome, rcRel string, ok bool) {
	full := filepath.Join(home, rel)
	if _, err := os.Lstat(full); err != nil {
		return "", "", false
	}
	target, err := filepath.EvalSymlinks(full)
	if err != nil {
		return "", "", false
	}
	if target == full {
		return home, rel, true
	}
	return filepath.Dir(target), filepath.Base(target), true
}

// hasOldLoginLine reports whether ~/.bashrc still holds the old line. Nothing is written.
func hasOldLoginLine(home string) bool {
	rcHome, rcRel, ok := resolveStartupFile(home, oldLineFile)
	if !ok {
		return false
	}
	data, err := readGuideData(rcHome, rcRel, false)
	return err == nil && hasLine(data, oldBashrcLine)
}

// removeOldLoginLine takes the old line out of ~/.bashrc: the line and the blank line Tego put before it, every other byte
// stays, the file keeps the permission bits it has, and a copy of the file stays beside it. It reports whether it
// removed one and what the edit did. Only a person in front of tego setup reaches it.
func removeOldLoginLine(home string) (res shellEdit, removed bool, err error) {
	rcHome, rcRel, ok := resolveStartupFile(home, oldLineFile)
	if !ok || !hasOldLoginLine(home) {
		return shellEdit{}, false, nil
	}
	res, err = editShellFile(rcHome, rcRel, oldBashrcLine, false)
	if err != nil {
		return res, false, err
	}
	if res.Backup != "" {
		res.Backup = filepath.Join(rcHome, res.Backup)
		if underHome(home, res.Backup) {
			recordBackup(home, res.Backup)
		}
	}
	return res, true, nil
}

// oldLineNotice is the one line tego run and tego doctor print when the old line is there: they edit no start-up file.
const oldLineNotice = "An older Tego added a line to ~/.bashrc that puts your saved sign-ins in every terminal. " +
	oldLineCommand + " removes it; then open a new terminal."

// noteOldLoginLine prints oldLineNotice, once, when ~/.bashrc holds the old line.
func noteOldLoginLine(home string, out io.Writer) {
	if hasOldLoginLine(home) {
		fmt.Fprintln(out, oldLineNotice)
	}
}

// startRemovesOldLoginLine is tego setup's first act on the old line: it removes it and says so in one sentence that
// names the copy it made (once), or says in one line why it could not.
func (g *walk) startRemovesOldLoginLine(home string) {
	res, removed, err := removeOldLoginLine(home)
	switch {
	case err != nil:
		g.todo("Couldn't remove the line an older Tego added to ~/.bashrc: " + err.Error())
	case removed:
		where := "beside it"
		if res.Backup != "" {
			where = tildeHome(res.Backup, home)
		}
		g.ok("Removed the line an older Tego added to ~/.bashrc (your file as it was is in " + where + "). Open a new terminal: this one still has your saved sign-ins.")
		if res.Mode&0o077 == 0 {
			g.detail("~/.bashrc is readable only by you (mode " + fmt.Sprintf("%o", res.Mode) + "): an earlier Tego candidate made it so, and Tego keeps the mode it finds. The usual setting is: chmod 644 ~/.bashrc")
		}
	}
}
