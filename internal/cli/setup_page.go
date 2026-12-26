// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"io"
	"os"
	"strings"

	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

// startPage is what tego alone prints at a terminal: what starts an agent here. It asks nothing and writes nothing, and
// it is false where the machine's settings cannot be read.
func startPage(out io.Writer) bool {
	m, _, err := loadMachine(config.TrustWarn)
	if err != nil {
		return false
	}
	g := newWalk(strings.NewReader(""), out, true)
	row := func(command, what string) { g.line("%s  %s%-18s%s%s", colTop, g.bold, command, g.offEsc, what) }
	g.line("")
	g.top("Tego gives AI agents rules and keeps a record of what they did.")
	g.line("")
	onMac := setupHost() == hostMac
	where := "In your project's folder:"
	if onMac {
		where = "In Tego's VM:"
	}
	if wd, err := os.Getwd(); err == nil && isProject(wd, m.Home) {
		where = "In " + record.Printable(tildeHome(wd, m.Home)) + ":"
	}
	saved := readSavedLogins(m.Home, nil)
	installed := false
	for _, a := range guideAgents {
		if a.harness == "" {
			continue
		}
		st := agentState(a, m.Home, saved)
		if !st.installed {
			continue
		}
		if !installed {
			g.top(where)
			installed = true
		}
		login := "you sign in once"
		if st.signedIn {
			login = "signed in"
		}
		row("tego "+a.command, a.label+" · "+login)
	}
	switch {
	case !installed:
		row("tego setup", "install an agent, or try the demonstration (no account needed)")
	case onMac:
		row("tego setup", "copy in a folder of your Mac, and start there")
	}
	g.line("")
	row("tego dashboard", "watch it in your browser")
	row("tego help", "everything else")
	g.line("")
	return true
}
