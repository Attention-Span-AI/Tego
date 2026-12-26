// SPDX-License-Identifier: AGPL-3.0-only

package profilesrc

import (
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/config"
	"github.com/attention-span-ai/tego/pkg/spec/presets"
)

// Chain is the one profile source every load site reads `extends:` through, in tego and in tego-control: an
// agent.ProfileChain holding the machine config's profiles directory, which serves every name outside tego/, and the
// built-in sources, which alone serve the names under it. A package that ships built-in profiles registers its
// source here by one call line, `c.WithBuiltin(<source>)`, and nowhere else, so the dashboard's compile never drifts
// from the engine's; the presets (pkg/spec/presets, ADR 0068) are registered. internal/cli's
// TestOneProfileSourceConstructor fails for a load site that builds its own, and
// TestProfileSourcesIsTheSharedChain for a source registered in internal/cli's profileSources instead of here. A
// built-in source must not import the engine (.golangci.yml linked-into-control-never-imports-engine).
// An explicit caller fixes the profile trust uid before crossing a helper boundary.
func Chain(m *config.Machine, caller ...config.CallerContext) agent.ProfileSource {
	return ChainWith(slot.prefix, slot.source, m, caller...)
}

// ChainWith is Chain with source in the slot of SetSlot, for a preview of what the slot would serve; nil leaves it empty.
func ChainWith(prefix string, source Source, m *config.Machine, caller ...config.CallerContext) agent.ProfileSource {
	c := &agent.ProfileChain{}
	c.WithBuiltin(presets.Source{})
	root := ""
	if m != nil {
		root = m.Profiles.Value
	}
	d := Dir{Root: root}
	if len(caller) > 0 {
		d.UID = &caller[0].UID
	}
	if source != nil && root != "" {
		c.WithDir(slotNames{source(m, d.uid()), prefix})
	}
	c.WithDir(d)
	return c
}
