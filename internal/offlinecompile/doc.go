// SPDX-License-Identifier: AGPL-3.0-only

// Package offlinecompile is the one definition of an offline compile of a contract: the options every check that
// compiles without starting a run passes to agent.Compile. Offline means no DNS (a host name is resolved at run start),
// the caller's own facts (working directory, home, PATH, chain anchor, runtime bases, clock) given explicitly, and the
// tiers the caller can name. Two paths make such a compile: nextrun.Compile, which the rule write paths run in the
// context of the next run, and internal/contracts, the dashboard's and the CLI's catalog of today's sources. Each fills
// Inputs with what it knows and takes Options, so an option added for one is a field here and the other either sets it
// or leaves it empty on purpose (TestOfflineOptionsAreOnlyBuiltHere holds that no other package spells agent.Offline()).
//
// Imports: the standard library, internal/agentknow, pkg/spec/agent, pkg/spec/backend, pkg/spec/config.
// Must not import: internal/runtime, internal/policy, internal/bpf, internal/cli, internal/control.
package offlinecompile
