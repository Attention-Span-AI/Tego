// SPDX-License-Identifier: AGPL-3.0-only

package cli

import (
	"context"
	"io"
	"slices"

	"github.com/attention-span-ai/tego/internal/runtime/enforce"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/identity"
)

// rootLevels reports whether this binary carries tiers cgroup and bpflsm, Plus and Max. Everything this package offers
// or leaves out for want of them asks here, and here asks the one place that knows (enforce.Buildable). Tests describe
// either build through it.
var rootLevels = builtRootLevels

func builtRootLevels() bool { return enforce.Buildable(backend.TierCgroup) == nil }

// codeNotBuilt is a command, or a flag's value, that this binary does not carry.
const codeNotBuilt = "not-built"

// adjustableNeeds is why everything that loosens a running session is out of reach of a build with Basic alone, and what
// works there instead.
const adjustableNeeds = "loosening the rules of a running session (live.mode: adjustable) needs Plus or Max, and this tego has " +
	"Basic only: change the rules file and start the session again. tego block and tego session pause work on a running session here"

// needRootLevels are the commands that do nothing in a run at Basic, each with the sentence a person who types one gets.
// A build without the levels leaves them out of its help.
var needRootLevels = map[string]string{
	"adopt": "taking in an agent that is already running needs Plus or Max, and this tego has Basic only: start the agent " +
		"under its rules instead, with tego run",
	"agents": "watching for agents to take in belongs to Plus and Max, and this tego has Basic only: tego scan lists the " +
		"agents running now",
	"grant":   adjustableNeeds,
	"lift":    adjustableNeeds,
	"restore": adjustableNeeds,
}

// absentCommands are the commands a source tree may leave out as a whole, each with the sentence a person who
// types one then gets. A command that is registered never reads it.
var absentCommands = map[string]string{
	"route": "changing the model server of a running session is not in this edition of Tego: name the server you want under " +
		"models: in the rules file and start the session again",
}

// tierChoices is the tiers a flag's help offers.
func tierChoices() string {
	if rootLevels() {
		return "auto|landlock|cgroup|bpflsm"
	}
	return "auto|landlock"
}

// inThisBuild is c as this build has it: c itself, or a command that says why it is not here and does nothing else.
func inThisBuild(c Command) Command {
	why, needs := needRootLevels[c.Name]
	if !needs || rootLevels() {
		return c
	}
	return refusedCommand(c.Name, why)
}

// offeredVerbs are the verbs the noun's page lists. `tego machine warm` readies the first run at Plus or Max, so a build
// with Basic alone does not list it. It still runs there and says that there is nothing to keep, because a boot unit
// written for another build calls it.
func offeredVerbs(n noun) []verb {
	if n.name != "machine" || rootLevels() {
		return n.verbs
	}
	return slices.DeleteFunc(slices.Clone(n.verbs), func(v verb) bool { return v.name == "warm" })
}

func refusedCommand(name, why string) Command {
	return Command{Name: name, Hidden: true, Raw: func(_ context.Context, _ []string, _, stderr io.Writer) int {
		message(stderr, "", 0, 0, "tego "+name+": "+why, codeNotBuilt)
		return identity.ExitError // R25: nothing was started, and no other words would start it
	}}
}
