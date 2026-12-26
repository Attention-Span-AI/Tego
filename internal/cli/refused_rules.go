// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
	"github.com/attention-span-ai/tego/pkg/spec/record"
)

func init() { register(cmdRefusedRules) }

// cmdRefusedRules is what scripts/install.sh asks a new tego before it takes the old one's place: the person's saved
// rules files that this one would refuse for want of a part it has not, and the services that start a command it has not,
// one "refused=" line each. A "note=" line is for the person to read and asks nothing. It prints nothing where there is
// none, so an installer that gets no such line goes on, as it does with a tego that has no such command.
func cmdRefusedRules() Command {
	return Command{
		Name:    "refused-rules",
		Hidden:  true,
		Summary: "name the saved rules files this tego would refuse for a part it does not have (the installer asks)",
		Run: func(ctx context.Context, _ *flag.FlagSet, stdout, stderr io.Writer) int {
			gone, rootRuns := 0, false
			refuse := func(format string, a ...any) {
				gone++
				fmt.Fprintf(stdout, "refused="+format+"\n", a...)
			}
			if !rootLevels() {
				home, _ := os.UserHomeDir()
				var guards []string
				guards, rootRuns = lostServices(systemUnitDirs, userUnitDirs, home)
				for _, g := range guards {
					refuse("service %s: it stops, and agents that start later run without rules until you start them with tego run or tego claude", g)
				}
				if rootRuns = rootRuns || processEUID() == 0; rootRuns {
					fmt.Fprintln(stdout, "note=This version has the Basic level only: a Tego started as root now gets Basic.")
				}
				// An agent of the old tego that still runs keeps its level, and this one has no command that reaches it there.
				// The old tego itself cannot be fetched again.
				defer func() {
					if gone > 0 || rootRuns {
						fmt.Fprintln(stdout, "note=End the agents that run at Plus or Max, and those that tego adopt took over, before you go on: this version cannot tighten or release them.")
						fmt.Fprintln(stdout, "note=The versions with Plus and Max are outdated and no longer offered: after this update you cannot go back to yours.")
					}
				}()
			}
			m, _, err := loadMachine(config.TrustWarn)
			if err != nil {
				message(stderr, "", 0, 0, "tego refused-rules: "+err.Error(), codeIO)
				return identity.ExitError
			}
			places, rerr := registryPlaces(m)
			if rerr != nil {
				message(stderr, "", 0, 0, "tego refused-rules: "+rerr.Error(), codeIO)
				return identity.ExitError
			}
			if t := backend.Tier(m.Tier.Value.String()); m.Tier.Bounded && rootTierGone(t) {
				refuse("rules that name no tier (%s asks for tier: %s)", record.Printable(m.Tier.Source.String()), t)
			}
			places.Dir = "" // the person's own registry; a project's rules are found where the project is
			entries, _ := places.CatalogContext(ctx)
			for _, e := range entries {
				if e.Err != nil {
					continue
				}
				if lacks := lacksHere(m, e.Path, e.Data); len(lacks) != 0 {
					refuse("%s (%s)", e.Name, strings.Join(lacks, ", "))
				}
			}
			return identity.ExitOK
		},
	}
}

// rootTierGone reports a tier above Basic in a tego that has Basic alone.
func rootTierGone(t backend.Tier) bool {
	return !rootLevels() && (t == backend.TierCgroup || t == backend.TierBPFLSM)
}

// lacksHere names what the rules file at path asks for that this binary does not have, in the file's own words, what the
// profiles it extends ask for included. A file that does not load is read alone: it is refused for its own reasons, or
// for one of these. A tier above the machine config's own is not named: such rules run at the machine's, as they did.
func lacksHere(m *config.Machine, path string, text []byte) (lacks []string) {
	if c, _, err := agent.LoadBytes(path, text, profileSources(m)); err == nil {
		if merged, err := c.Canonical(); err == nil {
			text = merged
		}
	}
	type section struct{ Assurance string }
	var c struct {
		Tier string
		Live struct{ Mode string }
		// Models' routes are counted, never read.
		Models []struct{ Routes []yaml.Node }
		FS     section
		Net    section
		Exec   section
	}
	if yaml.Unmarshal(text, &c) != nil {
		return nil // refused for its own reasons, by the tego that is installed too
	}
	if held := m.Tier.Bounded && m.Tier.Value.Tier == string(backend.TierLandlock); !held && rootTierGone(backend.Tier(c.Tier)) {
		lacks = append(lacks, "tier: "+c.Tier)
	}
	if !rootLevels() {
		if agent.LiveMode(c.Live.Mode) == agent.LiveAdjustable {
			lacks = append(lacks, "live.mode: adjustable")
		}
		// What only the kernel programs promise.
		if c.FS.Assurance == string(agent.FSAssuranceKernel) {
			lacks = append(lacks, "fs.assurance: kernel")
		}
		if c.Net.Assurance == string(agent.NetAssuranceKernel) {
			lacks = append(lacks, "net.assurance: kernel")
		}
		if c.Exec.Assurance == string(agent.ExecAssuranceKernel) {
			lacks = append(lacks, "exec.assurance: kernel")
		}
	}
	if !agent.LiveModelRoutes && slices.ContainsFunc(c.Models, func(m struct{ Routes []yaml.Node }) bool { return len(m.Routes) != 0 }) {
		lacks = append(lacks, "models: routes:")
	}
	return lacks
}
