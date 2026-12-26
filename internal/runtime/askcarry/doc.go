// SPDX-License-Identifier: AGPL-3.0-only

// Package askcarry reads the standing ask answers an agent's newest earlier run passes on, for a contract whose
// ask.remember keeps a person's "always" across the agent's restarts (ADR 0175).
//
// The only source is the run_end line of one run, proved by its digest against chain.log's head for the run. The run is
// chosen by chain.log's line order, never by the run id's time, which is the wall clock's at the run's start (a clock that
// stepped back would otherwise bring back an answer a person took back in a run that sorts earlier), and only when its own
// closing line names the run of the agent that was before it in chain.log: a line appended late or twice, or a run that ended
// beside it, makes the order unproved and nothing carries. Every run with a line after it must have a readable directory whose first line names another agent, and no run of this agent may be
// unanchored: any doubt, a missing, unreadable or undecodable directory included, carries nothing and the run asks.
// Nothing here widens: an answer carries only when the summary's facts equal this run's (agent, contract, tier, user,
// host, program, folder, tego build), each answer only until its time, and a refusal is read as strictly as an approval.
//
// Imports: internal/ledger, internal/runtime/ask, internal/runtime/budgetwindow, pkg/spec/record
// Must not import: internal/runtime
package askcarry
