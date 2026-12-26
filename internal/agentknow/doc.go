// SPDX-License-Identifier: AGPL-3.0-only

// Package agentknow is the one table of what Tego knows about particular AI agents: where each keeps its own
// folders, which of its files hold a login or run code later, and what a run of it needs under a restrictive preset.
// The dashboard's severity and file kinds (internal/control), the setup's agent grants (internal/setup) and the
// learned proposal's env.keep (internal/check/learn) read it; a new agent is a new row here and nowhere else. The
// table is data, so no reader names an agent.
//
// The engine's own lists (the built-in deny_read and deny_write sets in pkg/spec/agent) are a separate thing, the
// ones a contract enforces; TestLaterFilesHoldTheEngineSet in internal/control/ledgerview holds the two together.
//
// Imports: the standard library only.
// Must not import: anything of this module.
package agentknow
