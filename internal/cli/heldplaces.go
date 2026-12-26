// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/internal/platform/beneath"
	"github.com/attention-span-ai/tego/internal/platform/sys"
	"github.com/attention-span-ai/tego/internal/setup"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// codeHeldPlaces marks what is said about the places of an agent's own folder that no run may change.
const codeHeldPlaces = "held-places"

// makeHeldPlaces makes the places of an agent's own folder that the rules c name in fs.deny_write and that are not in
// the project the run starts in: a fresh clone has no .tego folder, and the agent reads what these files hold at its
// start (ADR 0181 B2). It runs before the compile. A root launch makes them as the user the agent will be, never as
// root, so the agent can read them. What it could not make is left to the compile, which holds the entry by its name or
// says at the entry why it cannot. The project's .tego folder is made with them, and what keeps it out of the project's
// git: a run makes only the last folder of an entry.
func makeHeldPlaces(ctx context.Context, c *agent.Contract, stderr io.Writer) {
	if c.FS == nil {
		return
	}
	wd, err := os.Getwd()
	if err != nil {
		return
	}
	dir, err := filepath.EvalSymlinks(wd)
	if err != nil {
		return
	}
	places, own := setup.HeldPlaces(dir, c.FS.DenyWrite), belowTego(c)
	if len(places)+len(own) == 0 {
		return
	}
	var made []string
	had := fileExistsLstat(filepath.Join(dir, initDir))
	makeThem := func() {
		root, err := beneath.Root(dir)
		if err != nil {
			return
		}
		defer func() { _ = root.Close() }() // a path descriptor: nothing to flush
		if len(own) > 0 {
			_ = setup.IgnoreAt(ctx, root, dir, own) // as for made
		}
		made, _ = setup.MakeHeldAt(ctx, root, dir, places) // the compile says what is still missing
	}
	if uid, viaSudo := config.InvokingUID(); os.Geteuid() == 0 && viaSudo && uid > 0 {
		gid, err := passwdGroup(uid)
		if err != nil {
			return
		}
		u, g := uint32(uid), uint32(gid)
		_ = sys.RunAs(sys.TaskCreds{EUID: u, EGID: g, FSUID: u, FSGID: g, Groups: []uint32{g}}, makeThem) // as above
	} else {
		makeThem()
		listProjectFolder(dir, had)
	}
	for _, line := range setup.StandsBefore(dir, made) {
		message(stderr, "", 0, 0, "note: "+line, codeHeldPlaces)
	}
}

// listProjectFolder puts the .tego folder of project on the list of what Tego made in this account when it was not there
// before (had) and is there now, so that tego uninstall --everything finds it.
func listProjectFolder(project string, had bool) {
	if at := filepath.Join(project, initDir); !had && isDir(at) {
		recordCreated(ownLogHomeOf(os.Geteuid()), createdThing{Kind: createdProject, Path: at})
	}
}

// belowTego are the folders of rules c in the project's .tego that stay after a run, as ".tego/cache/". A run makes and
// removes ProjectTempDir by itself.
func belowTego(c *agent.Contract) []string {
	var own []string
	for _, w := range c.FS.Write {
		if w = strings.TrimPrefix(w, "./"); strings.HasPrefix(w, ".tego/") && strings.HasSuffix(w, "/") && w != agent.ProjectTempDir+"/" {
			own = append(own, w)
		}
	}
	return own
}

// ownFolders are the folders of belowTego in project, for a check of rules before the run that makes them.
func ownFolders(c *agent.Contract, project string) []string {
	if c.FS == nil {
		return nil
	}
	own := belowTego(c)
	for i, w := range own {
		own[i] = filepath.Join(project, w)
	}
	return own
}

// noteHeldPlaces says which places of an agent's own folder these rules let a run change although the agent loads them
// at its next start: rules written before Tego named them in fs.deny_write, which keep working as they are. It speaks
// only where the rules put the agent's folder in the project (its variable is set to it) and grant the agent that folder.
func noteHeldPlaces(stderr io.Writer, rt *agent.RuleTable) {
	for i := range agentknow.Agents {
		a := &agentknow.Agents[i]
		if a.Needs == nil || len(a.Needs.Held) == 0 {
			continue
		}
		own := rt.Set[a.Needs.OwnEnv]
		if !strings.HasSuffix(own, "/"+a.Needs.OwnFolder()) {
			continue
		}
		if resolved, err := filepath.EvalSymlinks(own); err == nil {
			own = resolved
		}
		reaches := func(rules []agent.FSRule, kind agent.FSKind, p string) bool {
			return slices.ContainsFunc(rules, func(r agent.FSRule) bool { return r.Kind == kind && agent.Covers(r.Canonical(), p) })
		}
		var open []string
		for _, h := range a.Needs.Held {
			p := filepath.Join(own, h.Name)
			if reaches(rt.FS, agent.FSWrite, p) && !reaches(rt.DenyWrite, agent.FSDenyWrite, p) {
				open = append(open, strconv.Quote("./"+a.Needs.OwnFolder()+"/"+h.Name))
			}
		}
		if len(open) == 0 {
			continue
		}
		messageWrapped(stderr, "", 0, 0, fmt.Sprintf("note: %s loads %d places of its own folder at its next start that these rules let a run change, "+
			"and rules Tego writes now hold them; to hold them here, add under fs: deny_write: [%s] (a run makes the ones that are not there; "+
			"%s cannot save a sign-in or a setting inside a run then: do that between runs)", a.Display, len(open), strings.Join(open, ", "), a.Display), codeHeldPlaces)
	}
}
