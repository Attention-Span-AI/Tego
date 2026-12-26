// SPDX-License-Identifier: AGPL-3.0-only

package offlinecompile

import (
	"context"
	"time"

	"github.com/attention-span-ai/tego/internal/agentknow"
	"github.com/attention-span-ai/tego/pkg/spec/agent"
	"github.com/attention-span-ai/tego/pkg/spec/backend"
	"github.com/attention-span-ai/tego/pkg/spec/config"
)

// Inputs is what an offline compile is given besides the contract and the machine. Every field is optional: a caller
// that does not know a fact leaves it empty, and the compiler's own default stands.
type Inputs struct {
	// Ctx cancels the compile's lookups (none are made: Resolver answers at once) and the compile itself.
	Ctx context.Context
	// Resolver answers every lookup. It must return at once: an offline compile never waits on DNS. Its error is a
	// warning in the compile's diagnostics, so its words are the caller's own.
	Resolver agent.Resolver
	// Cwd is the directory relative fs and exec entries are read from.
	Cwd string
	// Home is the invoking user's home; "" leaves the compiler's default.
	Home string
	// ChainAnchor is the chain.log the compile keeps out of every write entry; "" for the default.
	ChainAnchor string
	// OwnBinary is the running tego (agent.WithOwnBinaries); "" where it cannot be named. It is always passed: the
	// compile then knows binaries and keeps them out of every write entry.
	OwnBinary string
	// PlannedDirectories are directories a setup preview makes before the contract is published.
	PlannedDirectories []string
	// RuntimeDirs are the bases under which the invoking user's runs keep their private directories. Caller's own bases
	// join them in Options.
	RuntimeDirs []string
	// Environ is the caller's environment names (never values); nil for none.
	Environ []string
	// Caller is the process context an offline helper was handed; its clock is the compile's clock.
	Caller *config.CallerContext
	// MountInfo is a mountinfo file read instead of the compiler's default, for a deterministic check.
	MountInfo *string
	// Now overrides the compile's clock, for a deterministic check.
	Now *time.Time
	// RunCommand is the exec rule the run's command line added; only a context that recreates a run sets it.
	RunCommand string
	// Tiers is what tier: auto resolves among; empty leaves the compiler's default.
	Tiers []backend.Tier
}

// Options is the compile options for in on a compile whose launcher PATH is path. Offline and the machine's resolver
// seam are always in it.
func Options(in Inputs, path string) []agent.CompileOption {
	ctx := in.Ctx
	if ctx == nil {
		ctx = context.Background()
	}
	opts := []agent.CompileOption{agent.WithContext(ctx), agent.Offline(), agent.WithResolver(in.Resolver),
		agent.WithOwnBinaries(in.OwnBinary), agent.WithPlannedDirectories(in.PlannedDirectories),
		agent.WithRuntimeDir(in.RuntimeDirs...), agent.WithCwd(in.Cwd), agent.WithPATH(path),
		agent.WithMadeAtStart(agentknow.MadeAtStart)}
	if in.Environ != nil {
		opts = append(opts, agent.WithEnviron(in.Environ))
	}
	if in.Caller != nil {
		checked := in.Caller.CheckedAt
		// The caller's runtime bases are joined here and not by whoever fills Inputs: the catalog joined them and the rule
		// write paths left it to each of their callers, so the two could compile different built-in entries.
		opts = append(opts, agent.WithCallerContext(*in.Caller), agent.WithRuntimeDir(in.Caller.RuntimeDirs...),
			agent.WithClock(func() time.Time { return checked }))
	}
	if in.Now != nil {
		now := *in.Now
		opts = append(opts, agent.WithClock(func() time.Time { return now }))
	}
	if in.Home != "" {
		opts = append(opts, agent.WithHome(in.Home))
	}
	if in.ChainAnchor != "" {
		opts = append(opts, agent.WithChainAnchor(in.ChainAnchor))
	}
	if in.MountInfo != nil {
		opts = append(opts, agent.WithMountInfo(*in.MountInfo))
	}
	if in.RunCommand != "" {
		opts = append(opts, agent.WithRunCommand(in.RunCommand))
	}
	if len(in.Tiers) > 0 {
		opts = append(opts, agent.WithTiers(in.Tiers...))
	}
	return opts
}
